// In-code ignore comments (PLAN-appsec-precision Phase 2, founder decisions D2 + D5).
//
//   // shadowspan-ignore js-weak-hash-md5: shard key from the org id, never a security value
//   # shadowspan-ignore DS-0026, DS-0002: Cloud Run ignores Docker HEALTHCHECK; it probes the port
//
// On the finding's own line or the line above it — or, for a finding with no line (about the whole
// file, like DS-0026), anywhere in the file's leading comment block. A rule id and a reason (10+ characters) are both
// required; there is no blanket or file-wide form. An ignored finding is NEVER dropped: it is kept,
// marked `inlineIgnore` with the reason and the commit that added the comment (git blame), left out
// of the gate, and shown on the platform under "Ignored in code", where an admin can reject it.
//
// Only SAST and IaC findings can be ignored this way. Secrets and malware cannot: a comment next to
// a live key would hide it. Secrets use the platform's "test credential" decision instead (D5).
//
// The second half of this file closes a hole that existed before any of the above: ast-grep itself
// honours `ast-grep-ignore` comments and silently drops the findings they cover — a bare one on the
// first line of a file hides the whole file — and `ast-grep scan` has no flag to turn that off
// (https://ast-grep.github.io/guide/project/severity.html,
//  https://ast-grep.github.io/reference/cli/scan.html). So every such comment is reported as a
// finding of its own. It cannot be done with an ast-grep rule: a same-line `// ast-grep-ignore`
// suppresses the rule that would report it (verified against ast-grep 0.45.2, 2026-10-12).
import { execFile } from 'node:child_process';
import { readFile, readdir, stat } from 'node:fs/promises';
import path from 'node:path';
import { promisify } from 'node:util';
import { FINDING_TYPES, buildIdentityKey, AST_GREP_IGNORE_RULE } from './normalize.js';
import { parseBlamePorcelain } from './git-blame.js';

const execFileAsync = promisify(execFile);

export const INLINE_IGNORABLE_TYPES = Object.freeze([FINDING_TYPES.SAST, FINDING_TYPES.IAC]);
export const MIN_REASON_LENGTH = 10;
const MAX_REASON_LENGTH = 500;

// A comment opener, then the keyword. Covers //, #, /* and * (block-comment body), --, <!--, ;
const DIRECTIVE = /(?:\/\/|#|\/\*+|^\s*\*|--|<!--|;)\s*shadowspan-ignore\b(.*)$/i;
const RULE_ID = /^[A-Za-z0-9_.:/-]+$/;

/**
 * Parse one source line. Returns null when it holds no directive, otherwise
 * { ruleIds: string[], reason: string, problem: string|null }.
 */
export function parseDirective(lineText) {
  const m = String(lineText || '').match(DIRECTIVE);
  if (!m) return null;
  // Strip a closing */ or --> and surrounding space.
  const rest = m[1].replace(/\s*(\*\/|-->)\s*$/, '').trim();
  const colon = rest.indexOf(':');
  const idsPart = (colon === -1 ? rest : rest.slice(0, colon)).trim();
  const reason = colon === -1 ? '' : rest.slice(colon + 1).trim().slice(0, MAX_REASON_LENGTH);
  const ruleIds = idsPart ? idsPart.split(/\s*,\s*/).filter(Boolean) : [];
  let problem = null;
  if (!ruleIds.length || !ruleIds.every((id) => RULE_ID.test(id))) {
    problem = 'names no rule id — write `shadowspan-ignore <rule-id>: <reason>`';
  } else if (reason.length < MIN_REASON_LENGTH) {
    problem = `the reason must be at least ${MIN_REASON_LENGTH} characters`;
  }
  return { ruleIds, reason, problem };
}

function safeResolve(repoRoot, rel) {
  const root = path.resolve(repoRoot);
  const abs = path.resolve(root, rel);
  // Same guard as code-context.js: a bare startsWith(root) also admits a sibling directory.
  return abs !== root && abs.startsWith(root + path.sep) ? abs : null;
}

// One `git blame` per FILE, cached, then looked up per directive line (QA M4: one process per directive
// could add minutes on a repo with many). Same approach as git-blame.js#attachBlame.
async function blameFile(repoRoot, file) {
  try {
    const { stdout } = await execFileAsync('git', ['-C', repoRoot, 'blame', '--porcelain', '--', file],
      { timeout: 60_000, maxBuffer: 64 * 1024 * 1024 });
    return parseBlamePorcelain(stdout);
  } catch {
    return null; // not a git checkout, or the file is untracked
  }
}

function blameLine(parsed, line) {
  if (!parsed) return null;
  const { byLine, meta } = parsed;
  const sha = byLine[line];
  if (!sha || /^0+$/.test(sha)) return null; // not committed yet
  const m = meta[sha] || {};
  return {
    sha,
    shortSha: sha.slice(0, 8),
    author: m.author || null,
    date: Number.isFinite(m.authorTime) ? new Date(m.authorTime * 1000).toISOString() : null,
  };
}

/**
 * Mutates SAST/IaC findings in place. A finding covered by a valid directive gets
 * `inlineIgnore: { reason, line, ruleIds, commit }`; one covered by a directive that names its rule
 * but is malformed keeps `inlineIgnore: null` and gets `evidence.inlineIgnoreProblem` explaining why
 * it was not honoured. Everything else gets `inlineIgnore: null`.
 */
export async function applyInlineIgnores(findings, repoRoot) {
  const files = new Map(); // rel -> string[] | null
  const blames = new Map(); // file -> parsed blame | null
  for (const f of findings || []) {
    if (!f) continue;
    f.inlineIgnore = null;
    if (!INLINE_IGNORABLE_TYPES.includes(f.type) || !f.file) continue;
    // A finding with no line is about the WHOLE file (e.g. DS-0026 "No HEALTHCHECK": the problem is an
    // instruction that is absent, so there is no line to point at). Before 2026-12-10 these could never
    // be ignored in code — the header example above did not work. They are matched against the file's
    // leading comment block instead. Still per rule and with a reason: a header directive covers ONLY
    // file-level findings of the rules it names, never a finding that has a line.
    const fileLevel = f.line == null;
    if (!fileLevel && (!Number.isInteger(f.line) || f.line < 1)) continue;
    // The ast-grep-ignore report cannot itself be ignored: hiding it would re-create the blanket,
    // every-rule ignore it exists to expose (QA H1, 2026-10-12).
    if (f.ruleId === AST_GREP_IGNORE_RULE) continue;
    let lines = files.get(f.file);
    if (lines === undefined) {
      const abs = safeResolve(repoRoot, f.file);
      try { lines = abs ? (await readFile(abs, 'utf8')).split('\n') : null; } catch { lines = null; }
      files.set(f.file, lines);
    }
    if (!lines) continue;
    for (const n of fileLevel ? leadingCommentLines(lines) : [f.line, f.line - 1]) {
      if (n < 1) continue;
      const d = parseDirective(lines[n - 1]);
      if (!d || !d.ruleIds.some((id) => id.toLowerCase() === String(f.ruleId).toLowerCase())) continue;
      if (d.problem) {
        f.evidence = { ...(f.evidence || {}), inlineIgnoreProblem: { line: n, problem: d.problem } };
        break;
      }
      if (!blames.has(f.file)) blames.set(f.file, await blameFile(repoRoot, f.file));
      f.inlineIgnore = { reason: d.reason, line: n, ruleIds: d.ruleIds, commit: blameLine(blames.get(f.file), n) };
      break;
    }
  }
  return findings;
}

// Line numbers (1-based) of the file's leading comment block: every line before the first one that is
// neither blank nor a comment. Comment openers are the ones DIRECTIVE accepts.
const COMMENT_LINE = /^\s*(?:\/\/|#|\/\*|\*|--|<!--|;)/;
export function leadingCommentLines(lines) {
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const l = lines[i];
    if (!l.trim()) continue;
    if (!COMMENT_LINE.test(l)) break;
    out.push(i + 1);
  }
  return out;
}

// ── Reporting the ast-grep suppression comments ───────────────────────────
// (This header once began `// ── ast-grep-ignore …`. Its first alphabetic text was the keyword, so it WAS
// a live suppression, and the detector below caught it — the reason the grammar note below exists.)

export { AST_GREP_IGNORE_RULE };
// ast-grep's grammar: `ast-grep-ignore` must be the FIRST alphabetic text in the comment. So look only
// at the line's first comment opener, after blanking string and template literals (a URL's `//`, or a
// mention in backticks like `// ast-grep-ignore` mid-comment, is not an opener).
const LITERALS = /"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`/g;
// Comment openers per language: `#` opens a comment in Python but is code in JS (private fields) and C
// (preprocessor) — treating it as an opener there hid real directives after it (QA M1).
const OPENER_HASH = /#/;
const OPENER_C = /\/\/|\/\*+|^\s*\*/;
const openerFor = (file) => (/\.pyi?$/i.test(file) ? OPENER_HASH : OPENER_C);
const KEYWORD_FIRST = /^[^A-Za-z\n]*ast-grep-ignore(?![\w-])(.*)$/;
function astGrepIgnoreDirective(raw, file) {
  const code = raw.replace(LITERALS, (m) => ' '.repeat(m.length));
  const open = code.match(openerFor(file));
  if (!open) return null;
  const at = open.index + open[0].length;
  const m = raw.slice(at).match(KEYWORD_FIRST);
  return m ? { index: open.index, rest: m[1] } : null;
}
// The languages our rule packs cover (rules/sast/*.yml), by the extensions ast-grep maps to them.
const SCANNED_EXT = new Set(['.c', '.h', '.cc', '.cpp', '.cxx', '.hpp', '.hh', '.cs', '.go', '.java',
  '.js', '.mjs', '.cjs', '.jsx', '.ts', '.mts', '.cts', '.tsx', '.py', '.pyi']);
const SKIP_DIRS = new Set(['.git', 'node_modules', 'bower_components', 'site-packages', '.venv', 'venv', 'Pods']);
// ast-grep scans big files too, so a low cap here let a padded file hide a directive (QA M1). Only a
// substring search runs over a file this size.
const MAX_FILE_BYTES = 64 * 1024 * 1024;

async function listSourceFiles(repoRoot) {
  // Prefer git's view (tracked + untracked-but-not-ignored): it honours .gitignore the way ast-grep
  // does, so a comment in a build artefact ast-grep never scans is not reported.
  try {
    const { stdout } = await execFileAsync('git', ['-C', repoRoot, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'],
      { timeout: 60_000, maxBuffer: 256 * 1024 * 1024 });
    return stdout.split('\0').filter((p) => p && SCANNED_EXT.has(path.extname(p).toLowerCase()));
  } catch { /* not a git checkout — walk instead */ }
  const out = [];
  async function walk(rel) {
    let entries;
    try { entries = await readdir(path.join(repoRoot, rel), { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const child = rel ? `${rel}/${e.name}` : e.name;
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) await walk(child); }
      else if (e.isFile() && SCANNED_EXT.has(path.extname(e.name).toLowerCase())) out.push(child);
    }
  }
  await walk('');
  return out;
}

/** One SAST finding per `ast-grep-ignore` comment in the files the SAST engine scans. */
export async function findAstGrepIgnoreComments(repoRoot) {
  const findings = [];
  for (const rel of await listSourceFiles(repoRoot)) {
    const abs = safeResolve(repoRoot, rel);
    if (!abs) continue;
    let text;
    try {
      if ((await stat(abs)).size > MAX_FILE_BYTES) continue;
      text = await readFile(abs, 'utf8');
    } catch { continue; }
    if (!text.includes('ast-grep-ignore')) continue;
    const lines = text.split('\n');
    lines.forEach((raw, i) => {
      const m = astGrepIgnoreDirective(raw, rel);
      if (!m) return;
      const scope = m.rest.replace(/^\s*:\s*/, '').replace(/\s*(\*\/)\s*$/, '').trim();
      const fileWide = i === 0 && (lines[1] ?? '').trim() === '';
      const what = fileWide ? 'every finding in this file' : scope ? `findings from ${scope}` : 'every finding on this line';
      const finding = {
        type: FINDING_TYPES.SAST,
        ruleId: AST_GREP_IGNORE_RULE,
        ruleName: 'ast-grep-ignore comment hides SAST findings without a recorded reason',
        severity: 'MEDIUM',
        confidence: 'HIGH',
        file: rel,
        line: i + 1,
        column: m.index + 1,
        description: `This ast-grep-ignore comment makes the scanner skip ${what}, and nothing records who decided that or why.`,
        remediation: 'Replace it with `shadowspan-ignore <rule-id>: <reason>` for the specific rule, so the finding is kept, the reason is recorded, and an admin can review it. Remove it if the finding should be fixed instead.',
        cveId: null, packageName: null, packageEcosystem: null, packageVersion: null, fixedVersion: null,
        cwe: null,
        inlineIgnore: null,
        evidence: { engine: 'shadowspan', rule: AST_GREP_IGNORE_RULE, snippet: raw.trim().slice(0, 300), endLine: i + 1, fileWide },
      };
      finding.identityKey = buildIdentityKey(finding);
      findings.push(finding);
    });
  }
  return findings;
}
