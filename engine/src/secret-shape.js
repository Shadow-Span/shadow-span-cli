// Is a gitleaks match the secret it claims to be, or source code that happens to look like one?
// (plans/PLAN-appsec-secret-code-matches.md)
//
// Two of gitleaks' default rules match on SHAPE AROUND the value rather than the value's own format,
// and both fire on ordinary code:
//   - generic-api-key: a name containing api/key/token/secret/… then `=`/`:` then 10+ word characters
//     with entropy ≥ 3.5. A property `apiBase` set from the env var CI_API_V4_URL, and a GCP
//     keyAlgorithm enum value in a comment, both pass (gitlab.js:16, gcp-checks.js:906).
//   - private-key: `-----BEGIN … PRIVATE KEY-----`, 64+ characters of anything, then `KEY-----`. A
//     list of key HEADERS (a DLP detector, a parser) matches from one header to the next.
// Customers' code looks the same as ours, so this is decided here, for everyone, rather than left to
// each of them to mark by hand. Runs on the scan host: the value is read here and never stored.
//
// Narrow on purpose. Each test describes something a real secret cannot be, and gitleaks' own
// true-positive examples (v8.30.1 cmd/generate/config/rules/{generic,privatekey}.go, and the sample
// formats in utils/generate.go) all stay reported — see __tests__/secret-shape-oracle.test.js.

import { SCANNER_CLOSURE_PREFIX } from './findings.js';

// Program source only. In config formats (.env, YAML, ini, properties, shell, Dockerfile, Terraform)
// an unquoted value IS the literal, so nothing there is dismissed.
const SOURCE_EXT = /\.(?:[cm]?js|jsx|tsx?|go|py|rb|java|kt|cs|php|rs|swift|scala|c|h|cc|cpp|hpp)$/i;

// Every part of a code name reads as a WORD: lower/UPPER/camel/Pascal letters, a number, or a short
// letter+digit pair (V4, S3). gitleaks already drops a generic value with no digit at all (generic.go:44
// allowlist `^[a-zA-Z_.-]+$`), so what reaches here always has a digit — and a random key mixes digits
// into its letters (Xk9fPq2LmZ, Tr0ub4dor, A7F3), which no part of a code name does.
// Narrowed after QA H2 (2026-10-14): the first version accepted any identifier-shaped part, and
// dismissed real dotted / UPPER_SNAKE secrets written inside strings, heredocs and comments.
// A part is split into tokens at `_` and camel/number boundaries (apiKey2 → api|Key|2, CI_API_V4 →
// CI|API|V|4). It is a word only if every letter token is 2+ letters (a lone letter only in a piece like
// V4 or S3) and every token of 3+ letters has a vowel (env, KEY, RSA, URL — never rdO|AzSRH).
// Found by the 20,000-value randomized test: a looser camelCase pattern let random text through.
const TOKEN = /[A-Z]{2,}(?=[A-Z][a-z]|[0-9]|$)|[A-Z]?[a-z]+|[A-Z]+|[0-9]+/g;
function isWordPart(part) {
  if (!part) return false;
  const tokens = part.match(TOKEN) || [];
  if (tokens.join('') !== part) return false;
  // A lone letter is allowed only as a whole `_` piece of letter + 1–2 digits (V4, S3): chained lone
  // letters (K7P3M9…) are a key.
  if (tokens.length === 2 && /^[A-Za-z]$/.test(tokens[0]) && /^[0-9]{1,2}$/.test(tokens[1])) return true;
  // A number only ENDS a piece (apiKey2, RSA_1024, AES256); digits inside one (AXX6RFOL) are a key.
  if (tokens.slice(0, -1).some((t) => /^[0-9]/.test(t))) return false;
  return tokens.every((t) => /^[0-9]+$/.test(t) || isPronounceable(t));
}
// A letter token reads as a word: 2 letters, or 3+ with a vowel and no more than 3 consonants in a row
// (SHADOWSPAN, environ, URL — not AJYFXFCCAOCXOD). Random letters fail this far more often than not;
// the 20,000-value test holds it to zero.
function isPronounceable(t) {
  if (t.length < 2) return false;
  if (t.length === 2) return true;
  return /[aeiou]/i.test(t) && !/[^aeiou]{4,}/i.test(t);
}

const allWords = (part) => {
  const pieces = part.split('_').filter(Boolean);
  return pieces.length > 0 && pieces.every(isWordPart);
};

// A dotted reference: env.CI_API_V4_URL, process.env.X, os.environ.get. Never a JWT (eyJ…).
function isDottedReference(v) {
  const parts = v.split('.');
  if (parts.length < 2 || v.startsWith('eyJ')) return false;
  // The root is a language global or a real word of 3+ letters (env, config, settings) — never b195.
  const root = parts[0].replace(/^\$/, '');
  if (!GLOBAL_ROOTS.has(root) && !(root.match(TOKEN) || []).some((t) => /^[A-Za-z]{3,}$/.test(t) && isPronounceable(t))) return false;
  return parts.every((p) => /^[A-Za-z_$][\w$]*$/.test(p) && allWords(p.replace(/^\$/, '')));
}

// An UPPER_SNAKE constant: KEY_ALG_RSA_1024. A long letter+digit part (CLOJARS_34BF0E88…, A7F3_K9Q2)
// is a key, not a constant.
// A number in a constant is a code number — a size, port or year (1024, 2048, 443, 2026) — or the V4 form;
// a random key's short trailing digit (AAWG7_DKEW) is not.
function isConstantName(v) {
  if (!/^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/.test(v) || !allWords(v)) return false;
  return v.split('_').every((piece) => /^[A-Z][0-9]{1,2}$/.test(piece) || !/[0-9]/.test(piece) || /[0-9]{3,}$/.test(piece));
}

function isQuotedInMatch(match, value) {
  const i = match.lastIndexOf(value);
  if (i === -1) return true; // value not in the match → cannot tell → treat as quoted, keep it
  return i > 0 && /['"`]/.test(match[i - 1]);
}

const PEM_END = /-----END[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----\s*$/i;
const PEM_BEGIN = /^-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----/i;
// The match ran on into the NEXT key header (gitleaks' regex stops at the first `KEY-----`).
export const PEM_TRAILING_BEGIN = /-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----$/i;

/**
 * Does this text hold a key body? Either a base64 run of 40+, or — for a key split across string
 * concatenation (`"MIIE…" +\n "AASC…"`, QA 2026-10-14) — 40+ characters that are base64 once quotes,
 * `+`, commas, whitespace, `\n` escapes and END markers are removed, mixing digits with both cases.
 */
export function hasKeyBody(text) {
  const t = String(text || '');
  if (/[A-Za-z0-9+/=]{40,}/.test(t)) return true;
  const cleaned = t.replace(/-----END[ A-Z0-9_-]*/gi, '').replace(/KEY(?: BLOCK)?-----\s*$/i, '').replace(/\\[nrt]/g, '').replace(/[\s"'`+,;]/g, '');
  return cleaned.length >= 40 && /^[A-Za-z0-9+/=]+$/.test(cleaned) && /[0-9]/.test(cleaned) && /[A-Z]/.test(cleaned) && /[a-z]/.test(cleaned);
}

// Roots that are names in the language itself, never declared in the file.
const GLOBAL_ROOTS = new Set(['process', 'os', 'window', 'globalThis', 'self', 'this', 'import', 'System', 'Environment', 'ENV']);

/** Does this leak need the file's text to be judged? (The engine reads it from git only for these.) */
export function needsFileText(leak) {
  if (leak?.RuleID === 'private-key') return typeof leak.Match === 'string' && !PEM_END.test(leak.Match) && PEM_TRAILING_BEGIN.test(leak.Match);
  return leak?.RuleID === 'generic-api-key' && isCodeNameCandidate(leak);
}

function isCodeNameCandidate(leak) {
  const secret = leak?.Secret, match = leak?.Match;
  if (typeof secret !== 'string' || typeof match !== 'string') return false;
  if (!SOURCE_EXT.test(String(leak.File || ''))) return false;
  if (isQuotedInMatch(match, secret)) return false;
  return isDottedReference(secret) || isConstantName(secret);
}

function otherLines(text, start, end) {
  const lines = text.split('\n');
  if (!Number.isFinite(start)) return lines.join('\n');
  const last = Number.isFinite(end) ? end : start;
  return [...lines.slice(0, start - 1), ...lines.slice(last)].join('\n');
}

const escapeRe = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// Declarations, in code with comments and strings already blanked (codeOnly):
//   `name =` / `name :=` (not `==`)            assignment, Go short declaration
//   const|let|var|val|def|func|function|class|type|enum|struct|interface|#define name
//   a parameter — `(name` / `, name` — ONLY on a line that is a signature (function/def/func/fn/=>/method)
//   imports — `import name`, `import {… name …}`, `from x import name`; `as name` (import alias, Python with/except)
function declaresName(code, name) {
  const n = escapeRe(name);
  const B = '(?<![\\w$.])', E = '(?![\\w$])';
  const anywhere = [
    `${B}${n}${E}\\s*:?=(?!=)`,
    `\\b(?:const|let|var|val|def|func|function|class|type|enum|struct|interface)\\s+${n}${E}`,
    `#define\\s+${n}${E}`,
    `\\bas\\s+${n}${E}`, // import … as name, Python with/except … as name
  ];
  if (anywhere.some((re) => new RegExp(re, 'm').test(code))) return true;
  const param = new RegExp(`[(,]\\s*${n}${E}\\s*(?:[,)=:]|\\??:)`);
  const importLine = new RegExp(`\\bimport\\s+(?:\\*\\s+as\\s+)?${n}${E}|\\bimport\\s*\\{[^}]*${B}${n}${E}[^}]*\\}|\\bfrom\\s+\\S+\\s+import\\s+(?:[\\w, ]*,\\s*)?${n}${E}`);
  return code.split('\n').some((line) => (SIGNATURE.test(line) && param.test(line)) || importLine.test(line));
}
// A line that declares parameters: a function keyword, an arrow, or a method header `name(…) {`.
const SIGNATURE = /\b(?:function|def|func|fn)\b|=>|^\s*(?:(?:public|private|protected|static|async|override|export)\s+)*[A-Za-z_$][\w$]*\s*\([^)]*\)\s*(?::\s*[\w<>[\], ]+)?\s*\{/;

const HASH_COMMENTS = /\.(?:py|rb|php)$/i;
// Ruby and PHP quoted strings may span lines; elsewhere a newline ends an unterminated ' or ".
const MULTILINE_QUOTES = /\.(?:rb|php)$/i;
const JS_LIKE = /\.(?:[cm]?js|jsx|tsx?)$/i;
const TRIPLE = ['"'.repeat(3), "'".repeat(3)];
// String interpolation the lexer does not follow (QA, fourth delta): a quoted string in these languages
// that opens one could hold a NESTED string, and reading that as code would add evidence. Fail closed.
const INTERPOLATION = [
  [/\.rb$/i, /#\{/],
  [/\.(?:kts?|scala|php)$/i, /\$\{|\{\$/],
  [/\.swift$/i, /\\\(/],
];
// Heredocs (Ruby `<<~X` `<<-X` `<<X`, PHP `<<<X`): content the lexer does not model.
const HEREDOC = /<<[~-]?['"]?[A-Za-z_]\w*|<<<\s*['"]?[A-Za-z_]/;

/**
 * Lex `text`: comments, strings, template literals (with their `${…}` parts) and JS regex literals
 * blanked — line breaks kept, so line numbers hold — and whether the result can be TRUSTED as evidence.
 * A lexer that misreads a string can turn string content into "code", the one failure that ADDS
 * evidence (QA 2026-10-14), so what it does not model makes the result untrusted rather than guessed:
 * a heredoc, or input that ends inside an unclosed string, template or comment.
 */
export function lexSource(text, file = '') {
  const f = String(file);
  const hash = HASH_COMMENTS.test(f);
  const multiline = MULTILINE_QUOTES.test(f);
  const js = JS_LIKE.test(f);
  const go = /\.go$/i.test(f); // Go backtick strings are raw: no escapes, no interpolation
  let trusted = !HEREDOC.test(text)
    // JS: a regex literal after `)` / `}` (`if (ok) /\`/.test(s)`) is read as division here; if it holds
    // a quote that would open a fake string, fail closed. JSX: a backtick in element text likewise.
    && !(js && /[)}]\s*\/(?![/*])(?:[^/\n\\]|\\.)*['"`](?:[^/\n\\]|\\.)*\//.test(text))
    && !(/\.[jt]sx$/i.test(f) && />[^<>{}\n]*`/.test(text));
  const n = text.length;

  const interp = INTERPOLATION.find(([ext]) => ext.test(f))?.[1] || null;
  // The letters right before a quote at i are a Python string prefix holding `f` (f, F, rf, fR, …).
  const isFStringPrefix = (i) => /[fF]/.test((text.slice(Math.max(0, i - 3), i).match(/(?<![\w])[A-Za-z]{1,2}$/) || [''])[0]);
  // Index just past a quoted string starting at i (quote char q), or n if unclosed.
  function endOfQuote(i, q) {
    let j = i + 1;
    while (j < n && text[j] !== q && (multiline || text[j] !== '\n')) j += text[j] === '\\' ? 2 : 1;
    if (j >= n || text[j] !== q) { trusted = false; return Math.min(j, n); }
    const body = text.slice(i + 1, j);
    if (interp && interp.test(body)) trusted = false;
    // Python f-strings (any prefix holding f: f, rf, fr, Rf, …) and C# $"…" interpolate `{…}`.
    if (body.includes('{') && ((/\.py$/i.test(f) && isFStringPrefix(i)) || (/\.cs$/i.test(f) && /(?:\$|\$@|@\$)$/.test(text.slice(Math.max(0, i - 2), i))))) trusted = false;
    return j + 1;
  }
  // Index just past a template literal starting at i, following `${ … }` (which may hold strings and
  // further templates) by brace depth.
  function endOfTemplate(i) {
    let j = i + 1;
    while (j < n) {
      if (text[j] === '\\') { j += 2; continue; }
      if (text[j] === '`') return j + 1;
      if (text[j] === '$' && text[j + 1] === '{') { j = endOfInterpolation(j + 2); continue; }
      j += 1;
    }
    trusted = false;
    return n;
  }
  function endOfInterpolation(j) {
    let depth = 1;
    while (j < n && depth > 0) {
      const c = text[j];
      if (c === '`') { j = endOfTemplate(j); continue; }
      if (c === '"' || c === "'") { j = endOfQuote(j, c); continue; }
      if (c === '{') depth += 1;
      else if (c === '}') depth -= 1;
      j += 1;
    }
    if (depth > 0) trusted = false;
    return j;
  }
  // A `/` starts a regex literal (not division) after an operator, opener or `return`.
  function startsRegex(i, out) {
    const before = out.replace(/\s+$/, '');
    return before === '' || /[=(,:!&|?{};[+\-*%<>~^]$/.test(before) || /\b(?:return|typeof|case|in|of|delete|void|throw|yield|await)$/.test(before);
  }
  function endOfRegex(i) {
    let j = i + 1;
    let inClass = false;
    while (j < n && text[j] !== '\n') {
      const c = text[j];
      if (c === '\\') { j += 2; continue; }
      if (c === '[') inClass = true;
      else if (c === ']') inClass = false;
      else if (c === '/' && !inClass) return j + 1;
      j += 1;
    }
    return -1; // not a regex after all (no closing slash on the line) — treat `/` as an operator
  }

  const blank = (str) => str.replace(/[^\n]/g, ' ');
  let out = '';
  let i = 0;
  while (i < n) {
    const c = text[i];
    const two = text.slice(i, i + 2);
    const three = text.slice(i, i + 3);
    let stop = -1;
    if (two === '//' || (hash && c === '#')) {
      const end = text.indexOf('\n', i);
      stop = end === -1 ? n : end;
    } else if (two === '/*') {
      const end = text.indexOf('*/', i + 2);
      if (end === -1) trusted = false;
      stop = end === -1 ? n : end + 2;
    } else if (TRIPLE.includes(three)) {
      const end = text.indexOf(three, i + 3);
      if (end === -1) trusted = false;
      stop = end === -1 ? n : end + 3;
      const body = text.slice(i + 3, end === -1 ? n : end);
      if (interp && interp.test(body)) trusted = false;
      if (/\.py$/i.test(f) && isFStringPrefix(i) && body.includes('{')) trusted = false;
    } else if (c === '`' && go) {
      const end = text.indexOf('`', i + 1);
      if (end === -1) trusted = false;
      stop = end === -1 ? n : end + 1;
    } else if (c === '`') {
      stop = endOfTemplate(i);
    } else if (c === '"' || c === "'") {
      stop = endOfQuote(i, c);
    } else if (js && c === '/' && startsRegex(i, out)) {
      stop = endOfRegex(i);
    }
    if (stop > i) { out += blank(text.slice(i, stop)); i = stop; continue; }
    out += c; i += 1;
  }
  return { code: out, trusted };
}

/** Comments and string contents blanked (see lexSource). */
export function codeOnly(text, file = '') {
  return lexSource(text, file).code;
}

// The text after a private-key match, from the file it was found in.
function textAfterMatch(leak, match) {
  if (typeof leak.FileText !== 'string' || !Number.isFinite(leak.EndLine)) return null;
  const header = match.match(PEM_TRAILING_BEGIN)[0];
  const tail = leak.FileText.split('\n').slice(leak.EndLine - 1).join('\n');
  const at = tail.indexOf(header);
  return at === -1 ? null : tail.slice(at + header.length, at + header.length + 16 * 1024);
}

/**
 * Why this gitleaks leak is source code rather than a secret, or null when it should be reported.
 * Unknown or incomplete input is always null (reported) — this only ever removes a finding it can
 * positively explain.
 *
 * `FileText`: the file at the leak's commit, read from git by the engine for leaks needsFileText() names.
 *   - private-key: when the match ends on ANOTHER key header, that header may start a real key whose body
 *     gitleaks then never matches (it does not report overlapping matches) — QA B1, 2026-10-14.
 *   - generic-api-key: whether the name is used elsewhere in the file.
 * Without it the leak is reported.
 * @param {{RuleID?: string, File?: string, Secret?: string, Match?: string, StartLine?: number, EndLine?: number, FileText?: string}} leak
 * @returns {null | {reason: 'code-reference'|'no-key-body', detail: string}}
 */
export function codeMatchReason(leak) {
  const rule = leak?.RuleID;
  const secret = typeof leak?.Secret === 'string' ? leak.Secret : null;
  const match = typeof leak?.Match === 'string' ? leak.Match : null;
  if (!secret || !match) return null;

  if (rule === 'generic-api-key') {
    if (!isCodeNameCandidate(leak)) return null;
    // Shape alone cannot tell `config.apiKey2` from the passphrase `Correct.Horse.Battery.Staple9` (QA,
    // 2026-10-14). Code USES its names: the reference's root (or the constant) appears on another line
    // of the same file, or the root is a language global. Without the file's text → reported.
    if (typeof leak.FileText !== 'string') return null;
    // Evidence comes from CODE only: comments and string contents are blanked first (founder decision
    // 2026-10-14, after QA found a parenthetical, a comma list, "as X" or "X =" in a comment each passed
    // for a declaration). A mention is never evidence — a secret pasted twice is mentioned again too.
    // Lex the WHOLE file, then drop the match's lines: removing them first could drop the opening quote
    // of a string that starts on the match line, and turn that string's content into "code" (QA H1).
    const lexed = lexSource(leak.FileText, leak.File);
    if (!lexed.trusted) return null; // the lexer cannot vouch for what is code here → report
    const code = otherLines(lexed.code, leak.StartLine, leak.EndLine);
    if (isDottedReference(secret)) {
      // …the reference's root is DECLARED in code (assigned, imported, a parameter) or is a language global.
      const root = secret.split('.')[0];
      if (!GLOBAL_ROOTS.has(root) && !declaresName(code, root)) return null;
      return { reason: 'code-reference', detail: 'the value is a variable or property reference in source code' };
    }
    // …the constant is DEFINED in code.
    if (!declaresName(code, secret)) return null;
    return { reason: 'code-reference', detail: 'the value is a constant name in source code' };
  }

  if (rule === 'private-key') {
    if (PEM_END.test(match)) return null;
    if (hasKeyBody(match.replace(PEM_BEGIN, '').replace(PEM_TRAILING_BEGIN, ''))) return null;
    if (PEM_TRAILING_BEGIN.test(match)) {
      const after = textAfterMatch(leak, match);
      if (after === null) return null; // cannot see what follows → report
      if (hasKeyBody(after.split(/-----(?:BEGIN|END)/i)[0])) return null; // the trailing header starts a real key
    }
    return { reason: 'no-key-body', detail: 'the match has no key body or END marker — it is a key header written in source code' };
  }

  return null;
}

/** The text recorded on a finding the scanner closes for this reason (AppSecFinding.dismissedReason). */
export function codeMatchDismissal(why) {
  return `${SCANNER_CLOSURE_PREFIX} not a secret — ${why.detail}. Re-opens automatically if a later scan reports it again.`;
}
