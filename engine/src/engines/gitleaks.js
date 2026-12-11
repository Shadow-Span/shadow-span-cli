// Secrets engine — gitleaks (MIT). NOT TruffleHog — AGPL, license-blocked.
//
// Full-history scan (`--log-opts=--all`): walks every commit on every ref,
// catching deleted-but-committed secrets that a working-tree scan misses.
// Same binary as our .husky pre-commit hook, different invocation.
//
// SECURITY: `--redact` keeps secret values out of gitleaks' own logs, and the
// normalizer (src/normalize.js#normalizeGitleaksResults) drops Secret/Match
// before anything reaches the DB. Plumb-line rule: the leaked value never
// leaves the scan container.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { scannerEnv } from '../lib/scanner-env.js';
import { readRepoConfigFile } from '../lib/repo-file.js';

import { normalizeGitleaksResults, gitleaksIgnoreFileFinding } from '../normalize.js';
import { needsFileText, codeMatchReason } from '../secret-shape.js';

const execFileAsync = promisify(execFile);

// Build a gitleaks config that keeps the built-in rules (extend.useDefault) but
// adds the org's allowlist regexes — matches treated as non-secrets and never
// surfaced. Regexes containing the TOML literal delimiter are dropped (can't be
// safely embedded) rather than risk a malformed config. The allowlist applies to
// the matched secret VALUE, which we never store, so it MUST run at scan time.

// Max length for one allowlist entry. A regex longer than this is far more
// likely to be an attempt at something than a real allowlist pattern.
const MAX_ALLOWLIST_LEN = 1000;

function buildGitleaksConfig(allowlistRegexes) {
  const safe = (allowlistRegexes || [])
    .filter((r) => typeof r === 'string' && r.trim() && !r.includes("'''"))
    // TOML INJECTION (security review, 2026-09-02). The `'''…'''` literal was
    // guarded only against the delimiter itself, but a TOML multi-line literal
    // happily contains newlines — so an entry carrying one closed the `regexes`
    // array and appended arbitrary config. The payload that matters is not a
    // parse error: `[allowlist] paths = ['.*']` allowlists every file, so every
    // secret is suppressed and the scan still reports SUCCESS. Secret scanning
    // silently switched off is strictly worse than a scanner that crashes.
    //
    // Entries reach here from the platform's org settings, so this needs either a
    // compromised/spoofed server or an org admin — and an admin turning their own
    // compliance control off invisibly is precisely a thing to prevent.
    // Rejecting control characters is enough: a legitimate regex never needs one.
    // eslint-disable-next-line no-control-regex -- rejecting control chars IS the check
    .filter((r) => !/[\x00-\x1f\x7f]/.test(r))
    .filter((r) => r.length <= MAX_ALLOWLIST_LEN)
    .map((r) => `  '''${r.trim()}''',`);
  return [
    'title = "shadow-span-appsec"',
    '[extend]',
    'useDefault = true',
    // gitleaks rejects an [allowlist] with no checks ("must contain at least one check"), so the section
    // is written only when the org has entries.
    ...(safe.length ? ['[allowlist]', 'regexTarget = "match"', 'regexes = [', ...safe, ']'] : []),
    '',
  ].join('\n');
}

// Full-history scans on old repos are slow (plan risk #3) — generous ceiling,
// overridable per deployment.
const GITLEAKS_TIMEOUT_MS = parseInt(
  process.env.APPSEC_GITLEAKS_TIMEOUT_MS || `${30 * 60 * 1000}`,
  10
);

/**
 * Run gitleaks full-history against a git checkout.
 * @returns {Promise<Array>} normalized AppSecFinding-shaped rows (type=SECRET)
 */
export async function scanSecrets(repoPath, { allowlistRegexes = [], fingerprintKey = null, onDismissed = null } = {}) {
  const workDir = await mkdtemp(path.join(tmpdir(), 'appsec-gitleaks-'));
  const reportPath = path.join(workDir, 'gitleaks-report.json');
  try {
    const args = [
      'git',
      repoPath,
      '--log-opts=--all',
      '--report-format', 'json',
      '--report-path', reportPath,
      // NOT --redact (2026-10-12, QA B1). --redact also writes "REDACTED" as every Secret in the REPORT,
      // which made every key in an org fingerprint identically — one "test credential" decision would
      // have suppressed every secret. gitleaks prints no secret to stdout/stderr without -v (verified
      // against 8.30.1), and this report lives in a 0700 mkdtemp dir removed in `finally`. The
      // normalizer keeps only an HMAC of the value (normalize.js#secretFingerprint), never the value.
      '--no-banner',
      // Other tools' in-code ignores are not honoured (founder decision D6): a `gitleaks:allow` comment
      // or a committed .gitleaksignore would otherwise hide a secret with no record. A known test key is
      // handled by the platform's audited "test credential" decision instead.
      '--ignore-gitleaks-allow',
      '--gitleaks-ignore-path', workDir,
      // Leaks found is a successful scan, not a process failure.
      '--exit-code', '0',
    ];
    // ALWAYS pass our own config, even with no org allowlist (QA N1, 2026-10-12): without --config
    // gitleaks loads a .gitleaks.toml committed in the scanned repo, and its [allowlist] silently hides
    // secrets. Ours is the default rule pack plus only the org's own allowlist (D6).
    const cfgPath = path.join(workDir, 'gitleaks.toml');
    await writeFile(cfgPath, buildGitleaksConfig(allowlistRegexes), 'utf8');
    args.push('--config', cfgPath);
    await execFileAsync('gitleaks', args, {
      env: scannerEnv(), timeout: GITLEAKS_TIMEOUT_MS,
      maxBuffer: 16 * 1024 * 1024,
    }).catch((err) => {
      throw new Error(`gitleaks failed (code=${err.code}): ${truncate(err.stderr || err.message)}`);
    });

    const raw = await readFile(reportPath, 'utf8');
    const json = JSON.parse(raw);
    await judgeWithFileText(repoPath, json);
    const findings = normalizeGitleaksResults(json, { repoRoot: repoPath, fingerprintKey, onDismissed });
    // gitleaks ALWAYS honours <repo>/.gitleaksignore — no flag disables it (gitleaks v8.30.1
    // cmd/root.go:317). We cannot stop it, so we report it: every secret it hides is otherwise skipped
    // with no record of who decided or why (founder decisions D5/D6).
    // Bounded, no-follow read (lib/repo-file.js): the checkout is untrusted. A symlinked or
    // oversized ignore file is not read, but it is still REPORTED — gitleaks may honour it anyway.
    const ignoreFile = await readRepoConfigFile(repoPath, '.gitleaksignore');
    const meta = ignoreFile.status === 'ok'
      ? gitleaksIgnoreFileFinding(ignoreFile.text)
      : ignoreFile.status === 'not-regular'
        ? gitleaksIgnoreFileFinding(null, { unreadable: 'not a regular file — a symlink or device' })
        : ignoreFile.status === 'too-large'
          ? gitleaksIgnoreFileFinding(null, { unreadable: `${ignoreFile.size} bytes, over the read limit` })
          : null;
    if (meta) findings.push(meta);
    return findings;
  } finally {
    await rm(workDir, { recursive: true, force: true }).catch(() => {});
  }
}

// Some leaks can only be judged with the file they were found in (secret-shape.js#needsFileText): a key
// header that may start a real key (QA B1), or a code name that must be declared in the file. Read that
// file at the leak's commit, judge the leak there and then, and keep only the verdict (`CodeMatch`) — never
// the text — so memory stays bounded by one file however many commits a full-history scan walks (QA M1).
// Any read failure leaves the leak unjudged, and an unjudged leak is reported.
const MAX_BLOB_BYTES = 4 * 1024 * 1024;
const SHA = /^[0-9a-f]{7,64}$/;
async function judgeWithFileText(repoPath, leaks) {
  if (!Array.isArray(leaks)) return;
  const byBlob = new Map();
  for (const leak of leaks) {
    if (!needsFileText(leak) || !SHA.test(String(leak.Commit || '')) || !leak.File) continue;
    const rel = path.isAbsolute(leak.File) ? path.relative(repoPath, leak.File) : leak.File;
    if (!rel || rel.startsWith('..')) continue;
    const id = `${leak.Commit}:${rel}`;
    if (!byBlob.has(id)) byBlob.set(id, []);
    byBlob.get(id).push(leak);
  }
  for (const [id, group] of byBlob) {
    // `cat-file blob` prints the stored bytes (no textconv/filters); the object id leads with a SHA, so
    // it cannot be read as an option.
    const text = await execFileAsync('git', ['-C', repoPath, 'cat-file', 'blob', id], {
      env: scannerEnv(), timeout: 30_000, maxBuffer: MAX_BLOB_BYTES,
    }).then((r) => r.stdout, () => null);
    if (typeof text !== 'string') continue;
    for (const leak of group) leak.CodeMatch = codeMatchReason({ ...leak, FileText: text });
  }
}

function truncate(s, max = 500) {
  return String(s || '').slice(0, max);
}
