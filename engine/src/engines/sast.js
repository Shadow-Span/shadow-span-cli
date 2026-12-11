// SAST engine — ast-grep (MIT). NOT Semgrep / OpenGrep (LGPL-2.1) or CodeQL
// (proprietary). ast-grep is a tree-sitter structural matcher; we ship OUR OWN
// rule packs (services/appsec/rules/sast/*.yml), authored using Semgrep /
// OWASP Top 10 / CWE Top 25 as a COVERAGE GUIDE — never copying rule files.
//
// v1 scope = Tier-0 structural + simple single-file sinks: eval/exec code
// injection, weak crypto, disabled TLS verification, unsafe deserialization,
// React XSS sinks. Deep inter-procedural taint (data flow across functions) is
// a deliberate v2 decision (our own engine or an optional Joern deep mode) and
// is OUT of scope here — see plans/PLAN-appsec-module.md.
//
// Invocation: `ast-grep scan --config <rules>/sgconfig.yml --json=compact <repo>`
// → JSON array of matches on stdout. ast-grep exits non-zero when error-severity
// matches exist (linter convention); that's a successful scan, not a failure —
// stdout still holds the JSON.

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { scannerEnv } from '../lib/scanner-env.js';

import { normalizeAstGrepResults } from '../normalize.js';
import { attachCodeContext } from '../code-context.js';
import { attachBlame } from '../git-blame.js';
import { applyInlineIgnores, findAstGrepIgnoreComments } from '../inline-ignore.js';
import { rankWeakHashFindings } from '../weak-hash-context.js';
import { readFile } from 'node:fs/promises';

const execFileAsync = promisify(execFile);

const SAST_TIMEOUT_MS = parseInt(process.env.APPSEC_SAST_TIMEOUT_MS || `${10 * 60 * 1000}`, 10);

// Rule pack ships beside the service: …/services/appsec/rules/sgconfig.yml
// (engines live at …/services/appsec/src/engines/ → up two dirs to the service
// root, then into rules/).
const RULES_CONFIG = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '..', '..', 'rules', 'sgconfig.yml',
);

// Binary resolution: PATH first (the Dockerfile puts node_modules/.bin on PATH,
// where @ast-grep/cli installs the `ast-grep` shim; locally `brew install
// ast-grep`). APPSEC_ASTGREP_BIN overrides.
const ASTGREP_BIN = process.env.APPSEC_ASTGREP_BIN || 'ast-grep';

/**
 * Run our ast-grep rule pack against a checked-out repo directory.
 * @returns {Promise<Array>} normalized AppSecFinding-shaped rows (type=SAST)
 */
export async function scanSast(repoPath) {
  // --include-metadata carries each rule's declared confidence into the JSON (ast-grep docs:
  // https://ast-grep.github.io/reference/cli/scan.html#include-metadata).
  const args = ['scan', '--config', RULES_CONFIG, '--json=compact', '--include-metadata', repoPath];
  let stdout = '';
  try {
    ({ stdout } = await execFileAsync(ASTGREP_BIN, args, {
      env: scannerEnv(), timeout: SAST_TIMEOUT_MS,
      maxBuffer: 32 * 1024 * 1024,
    }));
  } catch (err) {
    // Non-zero exit with findings still writes the JSON array to stdout. Only a
    // spawn failure / empty stdout is a real error worth surfacing.
    if (err.stdout && err.stdout.trim()) {
      stdout = err.stdout;
    } else {
      throw new Error(`ast-grep failed (code=${err.code}): ${truncate(err.stderr || err.message)}`);
    }
  }

  const json = stdout.trim() ? JSON.parse(stdout) : [];
  const findings = normalizeAstGrepResults(json, { repoRoot: repoPath });
  // ast-grep silently drops whatever an `ast-grep-ignore` comment covers; report each such comment
  // so nothing is hidden without a record (inline-ignore.js explains why this is not a rule).
  findings.push(...(await findAstGrepIgnoreComments(repoPath)));
  // Enrich with the ±3-line code window + the introducing commit (git blame).
  await attachCodeContext(findings, repoPath);
  await attachBlame(findings, repoPath);
  // Weak-hash findings: rank by what the surrounding code says (weak-hash-context.js). Never drops one.
  const fileCache = new Map();
  const root = path.resolve(repoPath);
  await rankWeakHashFindings(findings, async (rel) => {
    if (!fileCache.has(rel)) {
      const abs = path.resolve(root, rel);
      let lines = null;
      if (abs.startsWith(root + path.sep)) { try { lines = (await readFile(abs, 'utf8')).split('\n'); } catch { /* unreadable */ } }
      fileCache.set(rel, lines);
    }
    return fileCache.get(rel);
  });
  // `shadowspan-ignore <rule>: <reason>` comments: kept, marked, out of the gate (inline-ignore.js).
  await applyInlineIgnores(findings, repoPath);
  return findings;
}

function truncate(s, max = 500) {
  return String(s || '').slice(0, max);
}
