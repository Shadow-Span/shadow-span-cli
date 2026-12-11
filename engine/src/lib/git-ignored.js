// Paths git ignores under a checkout, for engines whose scanner has no .gitignore support of its own.
//
// Why: `trivy config` walks EVERY file under the target. A developer's checkout holds build output,
// cached Terraform plans and stray worktrees that are not the project — on our own repo that turned
// 78 real IaC findings into 113, with copies reported against paths like `main.tf` that do not exist
// at the root (2026-12-10). osv-scanner already honours .gitignore (engines/osv-scanner.js); this
// gives the IaC engine the same view. A fresh clone (the platform's scans) has nothing ignored, so
// this only changes local and CI runs.
//
// FAIL SAFE, never fail open: anything we cannot establish returns null and the caller scans
// everything. That includes the trap osv-scanner documents — a target that an ENCLOSING repository
// ignores looks entirely ignored ("./"), and skipping it would scan nothing and report clean.
// APPSEC_IAC_NO_IGNORE=true turns the filter off.
import { execFile } from 'node:child_process';
import { realpath } from 'node:fs/promises';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);
const MAX_ENTRIES = Number.parseInt(process.env.APPSEC_IAC_IGNORE_MAX, 10) > 0
  ? Number.parseInt(process.env.APPSEC_IAC_IGNORE_MAX, 10) : 2000; // a non-number falls back, never disables the cap

/**
 * @param {string} repoPath
 * @returns {Promise<{ dirs: string[], files: string[] } | null>} paths relative to repoPath
 *   (dirs without the trailing slash), or null when the filter must not be applied.
 */
export async function listGitIgnored(repoPath) {
  if (process.env.APPSEC_IAC_NO_IGNORE === 'true') return null;
  const git = (args) => execFileAsync('git', ['-C', repoPath, ...args], { timeout: 60_000, maxBuffer: 64 * 1024 * 1024 });
  try {
    // Only the ROOT of a checkout. A target below it can sit in a folder the enclosing repo does not
    // track, whose patterns (e.g. `*.tf`) would then skip real files with no "./" to warn us — the
    // filter hid every finding in such a folder (QA M1, reproduced 2026-12-11). Below-root => scan all.
    const { stdout: top } = await git(['rev-parse', '--show-toplevel']);
    const [a, b] = await Promise.all([realpath(top.trim()), realpath(repoPath)]);
    if (a !== b) return null;
  } catch {
    return null; // not a git checkout: nothing to honour
  }
  try {
    // `--directory` collapses a wholly ignored folder (node_modules, .next) into one entry.
    const { stdout } = await git(['ls-files', '-z', '--others', '--ignored', '--exclude-standard', '--directory']);
    const entries = stdout.split('\0').filter(Boolean);
    // The target itself is ignored (by an enclosing repo): filtering would skip everything.
    if (entries.some((e) => e === './' || e === '.' || e === '/')) return null;
    // trivy matches every walked path against every skip pattern, so a huge list (10k ignored *.pyc)
    // slows the scan toward its timeout (QA M2). Above the cap, scan everything and say so.
    if (entries.length > MAX_ENTRIES) {
      console.warn(`[iac] ${entries.length} gitignored paths (over ${MAX_ENTRIES}); scanning without the .gitignore filter`);
      return null;
    }
    const dirs = [];
    const files = [];
    for (const e of entries) (e.endsWith('/') ? dirs : files).push(e.replace(/\/+$/, ''));
    return { dirs, files };
  } catch {
    return null;
  }
}

// Trivy treats --skip-dirs / --skip-files values as glob patterns; escape glob metacharacters so a
// path is matched literally.
export function globEscape(p) {
  return String(p).replace(/[\\*?[\]{}]/g, '\\$&');
}
