// Weak-hash findings, ranked by what the code around them says (PLAN-appsec-precision Phase 3, D3).
//
// MD5 and SHA-1 are a real weakness where they protect something (passwords, tokens, signatures,
// tamper checks) and harmless where they only name something (cache keys, ETags, shards, dedupe ids).
// A rule that cannot tell the two apart is mostly noise: on our own code 15 of 15 hits were IDs.
//
// NOTHING IS DROPPED. Every match is still reported and still gates; only the ranking moves:
//   HIGH   — security wording around the call (password, token, signature, salt, …). Wins over
//            everything else, so a doubtful case is never pushed down.
//   LOW    — positive evidence of an identifier: the digest is truncated, or it lands in a name
//            like cacheKey / etag / shard / dedupe, and no security wording is present.
//   MEDIUM — no evidence either way (the rule's declared level).
// Severity follows: LOW confidence → LOW severity; otherwise the rule's severity (MEDIUM).
//
// "Around the call" = the matched lines, the two lines after (chained .digest().slice()), and the
// signature of the enclosing function (nearest declaration above, within 60 lines). Measured against
// labelled corpora that were NOT written for this heuristic (packages/appsec-engine/corpus/).

export const WEAK_HASH_RULE = /(weak-hash|weak-crypto-import|hashlib-(md5|sha1|new-weak))/;

// Words, not substrings, where a substring would misfire: `crypt` alone is in every `crypto.createHash`
// call, `pass` is in bypass/compass, `auth` is in author.
const SECURITY = /pass(word|wd|phrase)|\bpwd|secret|token|signatur|\bsign(ing|ed|s)?\b|sign[A-Z_]|auth(?!or)|credential|login|session|\botp\b|nonce|salt|api_?key|private_?key|hmac|verify|integrity|tamper|htpasswd|wsse|encrypt|decrypt/i;
// Two halves on purpose: the words are case-insensitive, but the camelCase `…Id` suffix must match case —
// case-insensitively `[a-z]Id` matched the "oid" in `void` and sank every Java method (measured 2026-10-12).
// `checksum` and `fingerprint` are NOT identifier words: a checksum or certificate fingerprint is often a
// tamper check (QA H2 — both were sinking integrity/pinning hashes to LOW).
const IDENTIFIER_WORDS = /cache|etag|e_tag|shard|bucket|partition|dedup|gravatar|avatar|colou?r|uuid|guid|\bid\b|_id\b|filename|file_?name|content_?key|lookup|slug/i;
// The DIGEST is compared against something: that is verification (integrity, pinning, a stored hash),
// which the plan names as security context. It has to be the digest itself — a bare `===` nearby is not
// enough (`(h % SHARDS) === INDEX` compares a shard number). Checked before any identifier evidence.
// Comparators, including the standard constant-time ones (Java MessageDigest.isEqual, Go
// subtle.ConstantTimeCompare / hmac.Equal / bytes.Equal, Python hmac.compare_digest, Node timingSafeEqual,
// .NET FixedTimeEquals).
const COMPARE = /[!=]==?|\.(?:equals|Equals|SequenceEqual)\(|\b(?:isEqual|compare_digest|timingSafeEqual|FixedTimeEquals|ConstantTimeCompare|Equal)\(/;
const ASSIGNED = /([A-Za-z_]\w*)(?:\s*\[[^\]]*\])?\s*(?::=|=)(?!=)/;
const CALL_COMPARED = /(?:md5|sha1|sha|digest|hexdigest|ComputeHash|HashData)\b[^;\n]*\)\s*(?:[!=]==?)|(?:[!=]==?)\s*[\w.]*(?:md5|sha1|createHash|digest)\(/i;
const esc = (v) => v.replace(/[$]/g, '\\$');
function digestCompared(lines, lo) {
  const callLine = lines[lo] || '';
  if (CALL_COMPARED.test(callLine)) return true;
  const first = callLine.match(ASSIGNED)?.[1];
  if (!first) return false;
  // Follow the digest: the hasher's variable, then anything assigned from it (`d = md.digest(given)`,
  // `sum := md5.Sum(b)` → `hex.EncodeToString(sum[:])`). A truncated value is an identifier being built
  // (shard numbers, short ids), so there only a direct comparison of the variable itself counts —
  // `(h % SHARDS) === INDEX` compares a shard number, not the digest.
  const strictOnly = TRUNCATED.test(callLine);
  const vars = [first];
  const window = lines.slice(lo, Math.min(lines.length, lo + 8));
  for (const line of window) {
    if (!strictOnly) {
      const a = line.match(ASSIGNED);
      if (a && !vars.includes(a[1]) && vars.some((v) => new RegExp(`\\b${esc(v)}\\b`).test(line.slice(a.index + a[0].length)))) vars.push(a[1]);
    }
    for (const v of vars) {
      const V = `\\b${esc(v)}\\b`;
      const direct = new RegExp(`${V}[\\w.()\\[\\]:]*\\s*(?:[!=]==?)|(?:[!=]==?)\\s*[\\w.]*${V}|\\b(?:isEqual|compare_digest|timingSafeEqual|FixedTimeEquals|ConstantTimeCompare|Equal|equals|Equals|SequenceEqual)\\([^)]*${V}`).test(line);
      if (direct) return true;
      if (!strictOnly && COMPARE.test(line) && new RegExp(V).test(line)) return true;
    }
  }
  return false;
}
const IDENTIFIER_CAMEL = /[a-z]Ids?\b|\bIds?\b/;
const TRUNCATED = /\.(slice|substring|substr)\(\s*0\s*,|\[\s*:\s*\d+\s*\]|\[\s*0\s*:\s*\d+\s*\]|\.Substring\(\s*0\s*,|\[:\d+\]/;
// A declaration line in any of the rule-pack languages.
const FUNCTION_DECL = /^\s*((export\s+)?(async\s+)?function\b|def\s|func\s|(public|private|protected|internal|static)\b.*\(|.*=>\s*\{?\s*$|(const|let|var)\s+\w+\s*=\s*(async\s*)?\()/;

function contextText(lines, startLine, endLine) {
  const lo = Math.max(0, startLine - 1);
  const hi = Math.min(lines.length, (endLine || startLine) + 2);
  const near = lines.slice(lo, hi).join('\n');
  // The enclosing function's signature: the nearest declaration above that the line is actually INSIDE,
  // judged by indentation (a body is indented deeper than its declaration in every pack language). The
  // nearest declaration alone is wrong for module-level code after a function — measured on the E2E
  // repo, a top-level shard key picked up `function storePassword(password)` from two lines earlier.
  const indent = (s) => (s.match(/^[ \t]*/)[0].replace(/\t/g, '    ').length);
  const own = indent(lines[lo] || '');
  let sig = '';
  for (let i = lo - 1; i >= Math.max(0, lo - 60); i--) {
    if (FUNCTION_DECL.test(lines[i] || '') && indent(lines[i]) < own) { sig = lines[i]; break; }
  }
  return { near, sig };
}

/**
 * @param {string[]} lines   the file's lines
 * @param {{ line:number, evidence?:{endLine?:number} }} finding
 * @returns {{ confidence: 'HIGH'|'MEDIUM'|'LOW', because: string }}
 */
export function classifyWeakHash(lines, finding) {
  const { near, sig } = contextText(lines, finding.line, finding.evidence?.endLine);
  const text = `${near}\n${sig}`;
  const sec = text.match(SECURITY);
  if (sec) return { confidence: 'HIGH', because: `security wording near the call ("${sec[0]}")` };
  if (digestCompared(lines, Math.max(0, finding.line - 1))) return { confidence: 'HIGH', because: 'the digest is compared against an expected value (a verification)' };
  if (TRUNCATED.test(near)) return { confidence: 'LOW', because: 'the digest is truncated, which is how identifiers are made' };
  const id = text.match(IDENTIFIER_WORDS) || text.match(IDENTIFIER_CAMEL);
  if (id) return { confidence: 'LOW', because: `used for an identifier ("${id[0]}")` };
  return { confidence: 'MEDIUM', because: 'no evidence either way' };
}

/**
 * Mutates weak-hash SAST findings in place: confidence, severity (LOW confidence → LOW severity) and
 * evidence.weakHashContext explaining why. Other findings are untouched.
 * @param {Array} findings
 * @param {(file:string) => Promise<string[]|null>} readLines
 */
export async function rankWeakHashFindings(findings, readLines) {
  for (const f of findings || []) {
    if (!f || f.type !== 'SAST' || !WEAK_HASH_RULE.test(f.ruleId) || !f.file || !Number.isInteger(f.line)) continue;
    const lines = await readLines(f.file);
    if (!lines) continue;
    const { confidence, because } = classifyWeakHash(lines, f);
    f.confidence = confidence;
    if (confidence === 'LOW') f.severity = 'LOW';
    f.evidence = { ...(f.evidence || {}), weakHashContext: { confidence, because } };
  }
  return findings;
}
