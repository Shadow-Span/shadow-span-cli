// Secret redactor — masks high-confidence credential token shapes in any text
// that might be stored or transmitted (SAST/IaC code-context windows, evidence
// strings). A SAST finding's ±N-line snippet can incidentally capture a secret
// sitting on an adjacent line; without this, that secret would ride into the
// platform DB and force the customer to rotate it.
//
// Design: HIGH-CONFIDENCE patterns only (specific prefixes / structures) to keep
// false positives near zero — we're masking inside source the customer DID send
// for context, so over-redaction only costs a little readability, but a missed
// secret is a real incident. The generic key=value rule is deliberately
// conservative (requires a credential-ish key name + a quoted/long value).

const MASK = '«REDACTED»';

// ── The canonical credential pattern set ─────────────────────────────────────
//
// ONE set, shared by every place that must keep a credential from leaving the process:
//   - this module (SAST/IaC code-context windows, evidence strings, the customer CLI), and
//   - the LLM data boundary in @shadow-span/ai (packages/ai/src/data-boundary.js), which runs
//     every outbound prompt through these same entries before any model provider sees it.
// Add a new credential shape HERE, never in a caller, so both boundaries learn it at once.
//
// KEEP THIS FILE IMPORT-FREE. @shadow-span/ai reaches it by relative path from every image that
// ships the AI package (guard: scripts/lib/__tests__/dockerfile-ai-data-boundary.test.js).
//
// Each entry: { type, re, keep? }. `type` is a stable machine label — it becomes the typed
// placeholder `[REDACTED:<type>]` at the AI boundary and a per-type COUNT (never the value).
// `keep: true` means capture group 1 is a NON-secret prefix that stays (the scheme+user of a
// connection string, the word "Bearer"), so a reader still knows what was there.
// Ordered specific → generic: an earlier, more specific match wins.
export const SECRET_PATTERNS = [
  // Private key PEM blocks (whole block, then a lone header left by a truncated window). Also
  // catches the private_key of a GCP service-account JSON, whose newlines are literal "\n".
  // Body bounded at 16 KB (an 8192-bit RSA PEM is ~6.5 KB): unbounded, a text with thousands of
  // unterminated headers rescans to the end once per header.
  { type: 'private_key', re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]{0,16384}?-----END (?:RSA |EC |OPENSSH |PGP |DSA |ENCRYPTED )?PRIVATE KEY-----/g },
  { type: 'private_key', re: /-----BEGIN (?:RSA |EC |OPENSSH |PGP |DSA |ENCRYPTED )?PRIVATE KEY-----/g },
  // GitHub tokens.
  { type: 'github_token', re: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g },
  { type: 'github_token', re: /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/g },
  // Anthropic / OpenAI (incl. the project / service-account / admin key forms, which carry hyphens).
  { type: 'anthropic_key', re: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { type: 'openai_key', re: /\bsk-(?:proj|svcacct|admin)-[A-Za-z0-9_-]{20,}\b/g },
  { type: 'openai_key', re: /\bsk-[A-Za-z0-9]{20,}\b/g },
  // Stripe secret + restricted keys.
  { type: 'stripe_key', re: /\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}\b/g },
  // AWS access key id (+ STS / role / user ids).
  { type: 'aws_key', re: /\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b/g },
  // Google API key; Google OAuth access token (the shape of an ADC bearer).
  { type: 'google_api_key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { type: 'google_oauth_token', re: /\bya29\.[0-9A-Za-z_-]{20,}/g },
  // Azure Storage account key inside a connection string (AccountKey=<base64>).
  { type: 'azure_storage_key', re: /(AccountKey=)[A-Za-z0-9+/]{40,}={0,2}/g, keep: true },
  // Slack tokens + incoming-webhook URLs (the URL itself is the credential).
  { type: 'slack_token', re: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { type: 'slack_webhook', re: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/_-]{20,}/g },
  // GitLab PAT, npm token, SendGrid key.
  { type: 'gitlab_token', re: /\bglpat-[A-Za-z0-9_-]{20,}\b/g },
  { type: 'npm_token', re: /\bnpm_[A-Za-z0-9]{36}\b/g },
  { type: 'sendgrid_key', re: /\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b/g },
  // JWT (three base64url segments).
  { type: 'jwt', re: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  // Authorization-style bearer token: keep the word, drop the token. Must contain a digit, so prose
  // ("bearer authentication-scheme", "Bearer tokenFromEnvironmentVariable") is left alone.
  { type: 'bearer_token', re: /\b(Bearer\s+)(?=[A-Za-z0-9._~+/-]{0,511}\d)[A-Za-z0-9._~+/-]{20,4096}=*/gi, keep: true },
  // HTTP Basic credentials (base64 user:password) — only after an Authorization header, never on
  // the bare word "Basic".
  { type: 'basic_auth', re: /\b(Authorization:\s*Basic\s+)[A-Za-z0-9+/]{8,4096}={0,2}/gi, keep: true },
  // Connection string with an inline password: scheme://user:PASSWORD@host → keeps "scheme://user:"
  // and the "@host" (postgres, mysql, mongodb+srv, redis, amqp, …). The password runs to the LAST
  // '@' before the host, so a password that itself contains '@' is still removed whole.
  // (Scheme length bounded: "a.a.a.a…" has a word boundary at every letter, so an unbounded
  // scheme run would rescan the rest of the text from each one.)
  { type: 'db_connection_password', re: /\b([a-z][a-z0-9+.-]{0,30}:\/\/[^:@/\s]+:)[^\s/]*(?=@[^\s@/]+)/gi, keep: true },
];

// Conservative generic credential assignment: keep the key, mask the value.
//   token = "abc123…"   api_key: 'x…'   password=hunter2longvalue
// Used over SOURCE CODE, where `password hunter2…` (space-separated) is a real shape. Too loose for
// prose — see GENERIC_ASSIGN_STRICT.
export const GENERIC_ASSIGN = /\b(passwd|password|secret|token|api[_-]?key|apikey|access[_-]?key|client[_-]?secret|auth[_-]?token|bearer)\b(\s*[:=]\s*|\s+)(['"]?)([^\s'"]{8,})\3/gi;

// The same rule tightened for PROSE (the AI boundary: CVE text, compliance evidence, policies).
// GENERIC_ASSIGN would turn "password requirements" or "token: Expiration" into a redaction, which
// in a compliance prompt is a false-positive flood. So here:
//   - the separator must be ':' or '=' (never bare whitespace);
//   - the value must contain a digit or a symbol — a plain word ("Complexity", "enabled") is prose;
//   - an all-asterisk value ("********") is already masked and is left alone;
//   - the key may be the tail of an env-style name (DB_PASSWORD, AWS_SECRET_ACCESS_KEY), which a
//     leading `\b` misses because '_' is a word character;
//   - a value that is already a placeholder is skipped (no double counting).
//   - a value starting with '<' (an HTML tag: "<strong>Secret:</strong>"), a version
//     ("v1.2.3-alpha") or a date/timestamp ("2026-10-19T12:00:00Z") is prose, not a secret.
// Groups: 1 key, 2 separator, 3 optional quote, 4 value.
// EVERY quantifier is BOUNDED (key prefix {0,6} segments of ≤40, value ≤256): an unbounded
// `(?:[A-Za-z0-9]+_)*` or value lookahead is quadratic on input like "A_A_A_…" or "token:token:…"
// (QA 2026-10-19 measured 10.8 s on 240 KB), and prompts carry third-party text (vendor documents,
// CVE descriptions). A secret longer than 256 chars is still cut at 256 (the rest is not
// credential-shaped on its own). Guard: data-boundary.test.js "linear time".
export const GENERIC_ASSIGN_STRICT = /(?<![A-Za-z0-9])((?:[A-Za-z0-9]{1,40}_){0,6}(?:passwd|password|secret[_-]?access[_-]?key|secret[_-]?key|client[_-]?secret|secret|api[_-]?key|apikey|access[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|token|private[_-]?key))(["']?\s*[:=]\s*)(["']?)(?!\[REDACTED|«REDACTED|<|\*{1,256}(?:[\s'",;]|$)|v?\d{1,6}(?:\.\d{1,6}){1,4}(?:-[A-Za-z0-9.]{1,32})?(?:[\s'",;]|$)|\d{4}-\d{2}-\d{2}(?:T[\d:.]{1,18}Z?)?(?:[\s'",;]|$))((?=[^\s'",;]{0,255}[0-9!#$%&*+./<>?@^~])[^\s'",;]{8,256})\3/gi;

/**
 * Run every SECRET_PATTERNS entry over `text`, replacing each credential with
 * `replacer(secretPart, type)`. A `keep` entry's prefix (group 1) is preserved verbatim.
 */
export function applySecretPatterns(text, replacer) {
  let out = text;
  for (const p of SECRET_PATTERNS) {
    out = out.replace(p.re, (m, ...g) => (p.keep ? g[0] + replacer(m.slice(g[0].length), p.type) : replacer(m, p.type)));
  }
  return out;
}

/**
 * Mask credential tokens in a string. Returns the input unchanged if no match.
 * @param {string} text
 * @returns {string}
 */
export function redactSecrets(text) {
  if (typeof text !== 'string' || !text) return text;
  let out = applySecretPatterns(text, () => MASK);
  out = out.replace(GENERIC_ASSIGN, (m, key, sep, q) => `${key}${sep}${q}${MASK}${q}`);
  return out;
}

/**
 * Redact a multi-line block WITHOUT changing how many lines it has.
 *
 * WHY THIS EXISTS. The PEM pattern spans a whole key block, so redacting a
 * code-context window line by line could never match it: only the
 * `-----BEGIN…-----` header line was masked and the base64 body — the actual
 * private key — passed through untouched and was uploaded in
 * `evidence.codeContext`. Found in a pre-release security review, 2026-09-02;
 * it contradicted the CLI's own promise that secret values never leave the
 * machine.
 *
 * Joining the window and calling redactSecrets() fixes the masking but breaks
 * the line numbering, because a multi-line match collapses to a single token and
 * every following line shifts. So each match keeps its newline count: the
 * credential is gone, the block still occupies the same lines, and the `n` /
 * `isMatch` mapping on either side stays correct.
 *
 * @param {string} text  a block of text (typically a joined code-context window)
 * @returns {string}     same line count, credentials masked
 */
export function redactSecretsPreservingLines(text) {
  if (typeof text !== 'string' || !text) return text;
  // Mark EVERY line of a multi-line match, not just the first. A code-context
  // window is a SLICE of the file, so a block whose mask landed on a line outside
  // the window rendered as blank lines — no leak, but a reviewer reading the
  // snippet sees nothing and cannot tell redaction from an empty file.
  const keepLines = (m) => {
    const newlines = (m.match(/\n/g) || []).length;
    return newlines ? Array(newlines + 1).fill(MASK).join('\n') : MASK;
  };
  let out = applySecretPatterns(text, keepLines);
  out = out.replace(GENERIC_ASSIGN, (m, key, sep, q) => `${key}${sep}${q}${MASK}${q}`);
  return out;
}

/**
 * Deep-redact every string in an arbitrary JSON-ish value (objects/arrays/strings).
 * Used server-side as defense-in-depth over untrusted evidence.
 */
export function redactDeep(value) {
  if (typeof value === 'string') return redactSecrets(value);
  if (Array.isArray(value)) return value.map(redactDeep);
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) out[k] = redactDeep(v);
    return out;
  }
  return value;
}

/**
 * Make untrusted text safe to print on ONE terminal line.
 *
 * A suppression `reason` is attacker-controlled — it comes from a file in the
 * scanned repo, or from a platform rule stored with only trim+slice. Printed
 * raw, a trailing carriage return plus padding overwrites the line just written,
 * and ANSI escapes can recolour or clear it: the single log line recording that a
 * finding was suppressed can be made to vanish from CI output. Found in a
 * pre-release security review, 2026-09-02. The server already strips control
 * characters on the way IN; nothing did on the way OUT.
 *
 * Control characters (including CR/LF/ESC) become spaces, and the result is
 * clipped, so one entry can never take over the log.
 */
export function sanitizeForLog(text, max = 300) {
  if (typeof text !== 'string') return '';
  // eslint-disable-next-line no-control-regex -- stripping control chars IS the point
  const flat = text.replace(/[\u0000-\u001f\u007f-\u009f]/g, ' ').replace(/\s+/g, ' ').trim();
  return flat.length > max ? `${flat.slice(0, max)}\u2026` : flat;
}

export const _MASK = MASK;
