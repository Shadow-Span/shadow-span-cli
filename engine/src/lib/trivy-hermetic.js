// Pin trivy's configuration so the repository being scanned cannot change what trivy reports.
//
// trivy reads `./trivy.yaml` (default --config) and `./.trivyignore` (default --ignorefile) from the
// PROCESS working directory. The CLI's default target is `.`, so in a customer's CI that directory is
// the repo root, and a committed `.trivyignore` listing check IDs cleared the IaC gate with no record
// (reproduced 2026-12-11: 54 findings -> none). That is another tool's ignore mechanism, which founder
// decision D6 says we never honour (gitleaks.js refuses `.gitleaksignore` the same way). Accepted risk
// belongs in a `shadowspan-ignore` comment or `.shadowspan-suppressions.json`, which keep the finding
// and record who accepted it and why.
//
// So every trivy call passes OUR config file and an EMPTY ignore file, both in a private temp dir.
// A missing --ignorefile path makes trivy exit 1, so the empty file must exist.
import { writeFile } from 'node:fs/promises';
import path from 'node:path';
import { scannerEnv } from './scanner-env.js';

// Environment variables override a config file in trivy, so they would still shape results:
// TRIVY_SEVERITY=CRITICAL took a scan from 16 findings to 0 even with the pinned arguments, and
// TRIVY_COMPLIANCE / TRIVY_PKG_TYPES emptied the IaC scan and the SBOM (QA, 2026-12-11). In CI, code from
// an earlier step can set them via $GITHUB_ENV. Every trivy flag has a TRIVY_<FLAG> twin and the set
// grows each release, so this is an ALLOW-list: only operational settings pass — where the cache and
// databases live and come from, registry credentials and TLS, time limits, update and telemetry opt-outs.
// Anything else named TRIVY_* is dropped. Non-TRIVY variables (PATH, proxies) are untouched.
const TRIVY_ALLOWED = new Set([
  'TRIVY_CACHE_DIR', 'TRIVY_TEMP_DIR',
  'TRIVY_DB_REPOSITORY', 'TRIVY_JAVA_DB_REPOSITORY', 'TRIVY_CHECKS_BUNDLE_REPOSITORY',
  'TRIVY_SKIP_DB_UPDATE', 'TRIVY_SKIP_JAVA_DB_UPDATE', 'TRIVY_SKIP_CHECK_UPDATE',
  'TRIVY_SKIP_VEX_REPO_UPDATE', 'TRIVY_SKIP_VERSION_CHECK', 'TRIVY_DISABLE_TELEMETRY',
  'TRIVY_USERNAME', 'TRIVY_PASSWORD', 'TRIVY_REGISTRY_TOKEN', 'TRIVY_INSECURE', 'TRIVY_CACERT',
  'TRIVY_TIMEOUT', 'TRIVY_OFFLINE_SCAN', 'TRIVY_NO_PROGRESS', 'TRIVY_DEBUG',
]);

/** scannerEnv() with every TRIVY_* variable removed except the operational allow-list. */
export function trivyEnv(base = process.env, extra = {}) {
  const env = scannerEnv(base, extra);
  for (const k of Object.keys(env)) if (k.startsWith('TRIVY_') && !TRIVY_ALLOWED.has(k)) delete env[k];
  return env;
}

/**
 * @param {string} workDir  a private temp directory the caller owns and removes
 * @param {{ skipDirs?: string[], skipFiles?: string[] }} [scan]  optional trivy `scan` settings
 * @returns {Promise<string[]>} trivy arguments: --config <ours> --ignorefile <empty>
 */
export async function hermeticTrivyArgs(workDir, { skipDirs = [], skipFiles = [] } = {}) {
  const cfgPath = path.join(workDir, 'ss-trivy.yaml');
  const ignorePath = path.join(workDir, 'ss-trivyignore');
  const scan = {};
  if (skipDirs.length) scan['skip-dirs'] = skipDirs;
  if (skipFiles.length) scan['skip-files'] = skipFiles;
  // JSON is valid YAML, and JSON.stringify quotes every path safely.
  await writeFile(cfgPath, JSON.stringify(Object.keys(scan).length ? { scan } : {}));
  await writeFile(ignorePath, '');
  return ['--config', cfgPath, '--ignorefile', ignorePath];
}
