// Dependency-change malware check — `shadow-span deps --staged` (pre-commit) and `--base <ref>` (PR).
// plans/PLAN-malicious-package-defense.md, phase 1.
//
// WHY A SEPARATE, NARROW CHECK. The full SCA scan is a CI job; it is too slow for every commit. But a
// worm-style package (Shai-Hulud and its copies) does its damage at INSTALL time, on the developer's
// laptop and in CI, so waiting for CI is too late. This check runs only when a commit or PR changes a
// dependency file, and only over the changed files (plus the lockfile that pins a changed manifest), so
// it costs nothing on an ordinary commit.
//
// IT NEVER INSTALLS ANYTHING AND NEVER RUNS PACKAGE CODE. The dependency files are copied out of git
// (the STAGED blob for pre-commit, so what is checked is exactly what is committed) into an empty temp
// directory, and osv-scanner reads them there with Go call analysis and dependency resolution off.
// Nothing from the repository's working tree is executed.
//
// WHAT LEAVES THE MACHINE: the package names and versions named in the files checked go to the OSV.dev
// API. Resolution is off (`--no-resolve`), so osv-scanner does not ask deps.dev for transitive
// dependencies. Source code and the files themselves never leave.
//
// FAILS CLOSED. Any file it was asked to check and could not read, an unresolvable --base, a missing
// osv-scanner or a network failure is an error (exit 2), never "nothing found".

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { scanDependencyFiles } from '../engine/src/index.js';
import {
  isDependencyFile, isUnpinnedManifest, pinsManifest, decideFromFindings, isRequirementsTxt, unpinnedRequirementLines,
  requirementIncludes, stripRequirementIncludes, pomDeclaredDependencies,
} from '../engine/src/package-decision.js';

const execFileAsync = promisify(execFile);

async function git(cwd, args, { buffer = false } = {}) {
  const { stdout } = await execFileAsync('git', ['-C', cwd, ...args], {
    maxBuffer: 64 * 1024 * 1024,
    encoding: buffer ? 'buffer' : 'utf8',
  });
  return stdout;
}

const nulList = (out) => String(out).split('\0').filter(Boolean);

/**
 * The dependency files to check for this change, as paths relative to the REPOSITORY ROOT.
 *
 * Root-relative throughout, whatever directory the command was run from. `git diff --name-only` is
 * always root-relative but `ls-files` / `ls-tree` are relative to the current directory, so mixing them
 * from a subdirectory checked the WRONG lockfile and passed (QA H1, 2026-12-14). Every git call runs at
 * the top level.
 *
 * - A changed dependency file (lockfile, go.mod, pom.xml, requirements*.txt…) is checked itself.
 * - A changed manifest that pins nothing (package.json, pyproject.toml…) is checked through the
 *   lockfile OF ITS OWN ECOSYSTEM in its directory or the nearest ancestor that has one (a workspace
 *   member is pinned by the root lockfile). None anywhere → reported as unpinned, never passed.
 *
 * @param {string} repoPath  any path inside the repository
 * @param {{ staged?: boolean, base?: string }} mode  staged → the index; base → `base...HEAD`
 */
export async function collectDependencyChange(repoPath, { staged = false, base } = {}) {
  const top = String(await git(repoPath, ['rev-parse', '--show-toplevel'])).trim();
  let changedAll;
  let tree;
  let entries; // path → { mode, oid } for every file in the index (staged) or HEAD (base)
  // A/C/M/R/T: T is a type change (a committed symlink turned into a real file is new content — QA M2).
  // D is left out: a deleted file adds nothing to install.
  if (staged) {
    changedAll = nulList(await git(top, ['diff', '--cached', '--name-only', '--diff-filter=ACMRT', '-z']));
    // "<mode> <oid> <stage>\t<path>"
    entries = new Map(nulList(await git(top, ['ls-files', '-s', '-z'])).map((rec) => {
      const tab = rec.indexOf('\t'); const [mode, oid] = rec.slice(0, tab).split(' ');
      return [rec.slice(tab + 1), { mode, oid }];
    }));
  } else {
    // Resolve first: an unresolvable base is an error, never "nothing changed" (that would pass a
    // check that never ran — the rule git-info.js#changedFiles follows for the scan gate).
    await git(top, ['rev-parse', '--verify', `${base}^{commit}`]);
    changedAll = nulList(await git(top, ['diff', '--name-only', '--diff-filter=ACMRT', '-z', `${base}...HEAD`]));
    // "<mode> <type> <oid>\t<path>"
    entries = new Map(nulList(await git(top, ['ls-tree', '-r', '-z', 'HEAD'])).map((rec) => {
      const tab = rec.indexOf('\t'); const [mode, , oid] = rec.slice(0, tab).split(' ');
      return [rec.slice(tab + 1), { mode, oid }];
    }));
  }

  tree = [...entries.keys()];
  // Blobs are read BY OBJECT ID, never through git's revision syntax: `:<path>` treats a path that
  // starts with "0:" as "stage 0 of <rest>", so a staged `0:web/package-lock.json` was read as the clean
  // `web/package-lock.json` and passed (QA H1, round 5). The id comes from the same listing as the path.
  const readBlob = (rel, opts) => git(top, ['cat-file', 'blob', entries.get(rel).oid], opts);

  // ── pip includes. `-r common.txt` pulls common.txt into requirements.txt. osv-scanner would follow it
  // only if present (a missing one is skipped without a word), and it follows `-r ../x` OUT of the temp
  // directory. So the checker expands includes ITSELF, inside the repository only: each file of an
  // include closure is checked on its own with its include lines removed, a change to an included file
  // checks it (and its includers'), and an include it will not follow is reported (QA, 2026-12-14).
  const inTree = new Set(tree);
  const reqFiles = changedAll.length ? tree.filter(isRequirementsTxt) : [];
  const includeCache = new Map();
  const includesOf = async (file) => {
    if (!includeCache.has(file)) {
      // A symlinked file is not read here (its blob is the link PATH); the checker refuses it below.
      const text = inTree.has(file) && entries.get(file).mode !== '120000' ? String(await readBlob(file)) : '';
      includeCache.set(file, requirementIncludes(text).map((t) => {
        if (/:\/\//.test(t)) return { remote: t };
        const p = path.posix.normalize(path.posix.join(path.posix.dirname(file), t));
        // Outside the repository: an absolute path, or one that climbs above the root.
        if (path.posix.isAbsolute(t) || p === '..' || p.startsWith('../')) return { outside: t };
        return { path: p, raw: t };
      }));
    }
    return includeCache.get(file);
  };
  const closures = new Map(); // requirements file → { files: Set<included path>, missing: [], remote: [] }
  for (const r of reqFiles) {
    const files = new Set(); const missing = []; const remote = []; const outside = [];
    const queue = [r];
    while (queue.length) {
      const cur = queue.shift();
      for (const inc of await includesOf(cur)) {
        if (inc.remote) { remote.push({ from: cur, raw: inc.remote }); continue; }
        if (inc.outside) { outside.push({ from: cur, raw: inc.outside }); continue; }
        if (!inTree.has(inc.path)) { missing.push({ from: cur, raw: inc.raw }); continue; }
        if (inc.path === r || files.has(inc.path)) continue;
        files.add(inc.path); queue.push(inc.path);
      }
    }
    closures.set(r, { files, missing, remote, outside });
  }
  const includedBy = (p) => [...closures].filter(([, c]) => c.files.has(p)).map(([r]) => r);

  const changed = changedAll.filter((p) => isDependencyFile(p) || isUnpinnedManifest(p) || includedBy(p).length);
  const toCheck = new Set();
  const unpinned = [];
  const depFiles = tree.filter(isDependencyFile);
  for (const p of changed) {
    for (const r of includedBy(p)) toCheck.add(r); // an included file is checked through its includer
    if (isDependencyFile(p)) { toCheck.add(p); continue; }
    if (!isUnpinnedManifest(p)) continue;
    // Walk up from the manifest's directory to the first one holding a lockfile of its ecosystem.
    // Gradle's verification metadata lives in <dir>/gradle/, so it counts for <dir>.
    let pins = null;
    for (let d = path.posix.dirname(p); ; d = path.posix.dirname(d)) {
      const here = depFiles.filter((f) => pinsManifest(p, f) && (path.posix.dirname(f) === d
        || (path.posix.basename(f) === 'verification-metadata.xml' && path.posix.dirname(path.posix.dirname(f)) === d)));
      if (here.length) { pins = here; break; }
      if (d === '.' || d === '/' || d === '') break;
    }
    if (pins) for (const f of pins) toCheck.add(f);
    else unpinned.push(p);
  }
  // Every file of a checked requirements file's include closure is checked too, on its own; includes
  // the checker will not follow are reported (deduplicated — two includers can share one).
  const includeProblems = [];
  const seenProblem = new Set();
  const problem = (file, raw, reason) => {
    const k = `${file}\0${raw}`;
    if (!seenProblem.has(k)) { seenProblem.add(k); includeProblems.push({ file, spec: `-r ${raw}`, reason }); }
  };
  for (const f of [...toCheck]) {
    const c = closures.get(f);
    if (!c) continue;
    for (const x of c.files) toCheck.add(x);
    for (const m of c.missing) problem(m.from, m.raw, 'includes a file that is not in the repository');
    for (const m of c.outside) problem(m.from, m.raw, 'includes a file outside the repository, which is never read');
    for (const m of c.remote) problem(m.from, m.raw, 'includes a remote file');
  }
  // pip-format files: requirements*.txt, and anything pulled in by an include whatever its name.
  const pipFiles = new Set([...toCheck].filter((f) => isRequirementsTxt(f) || [...closures.values()].some((c) => c.files.has(f))));
  return { top, changed, toCheck: [...toCheck].sort(), pipFiles, includeProblems, unpinned, entries, readBlob };
}

/**
 * Copy the files to check out of git into an empty temp directory, have osv-scanner read them there,
 * and decide.
 * @param {{ scan?: (dir:string, files:string[]) => Promise<{findings:Array, packages?:Array}>, beforeScan?: () => Promise<void> }} [opts]
 *   beforeScan runs only when there IS something to check (the CLI's osv-scanner preflight), so a
 *   commit that touches no dependency file never pays for it.
 */
export async function checkDependencyChange(repoPath, mode, { scan = scanDependencyFiles, beforeScan = async () => {} } = {}) {
  const { changed, toCheck, pipFiles = new Set(), includeProblems = [], unpinned, entries, readBlob } = await collectDependencyChange(repoPath, mode);
  if (toCheck.length === 0) return { decisions: [], checked: [], unpinned, unpinnedLines: [], changed };
  await beforeScan();

  const work = await mkdtemp(path.join(tmpdir(), 'shadowspan-deps-'));
  const unpinnedLines = [...includeProblems];
  // EVERY file gets a temp path the checker owns — `f<n>/<name osv-scanner recognises>` — mapped back for
  // every message. A name derived from the repo path could be collided by a file the change itself adds
  // (QA H1, round 4: a clean `common.txt.ss-included.requirements.txt` overwrote the malicious include).
  // pip files are all written as requirements.txt (an include target such as common.txt keeps its pip
  // format that way); every other file keeps its basename, which is how osv-scanner picks the parser;
  // Gradle's verification metadata keeps its gradle/ directory.
  const tempOf = new Map(toCheck.map((rel, i) => {
    const base = pipFiles.has(rel) ? 'requirements.txt'
      : (path.posix.basename(rel) === 'verification-metadata.xml' ? 'gradle/verification-metadata.xml' : path.posix.basename(rel));
    return [rel, `f${i}/${base}`];
  }));
  const tempName = (rel) => tempOf.get(rel);
  const toRel = new Map([...tempOf].map(([rel, t]) => [t, rel]));
  const back = (p) => toRel.get(p) ?? p;
  const poms = [];
  try {
    // A SYMLINKED dependency file is refused: `git show` of a link returns the link's target PATH as
    // text, which a pip reader takes for a package name, while pip installs whatever the link points at
    // (QA H2, round 4). Failing closed is the honest answer; the fix is to commit the file itself.
    const links = toCheck.filter((rel) => entries.get(rel)?.mode === '120000');
    if (links.length) throw new Error(`dependency file(s) committed as a symlink cannot be checked: ${links.join(', ')} — commit the file itself`);
    for (const rel of toCheck) {
      // Refuse anything that would land outside the temp dir. git paths are repo-relative, but a
      // checker that trusts the repository it is checking is the thing this feature exists to avoid.
      const dest = path.resolve(work, tempName(rel));
      if (!dest.startsWith(work + path.sep)) throw new Error(`refusing dependency path outside the work dir: ${rel}`);
      await mkdir(path.dirname(dest), { recursive: true });
      const blob = await readBlob(rel, { buffer: true });
      if (pipFiles.has(rel)) {
        const text = blob.toString('utf8');
        // Includes are expanded by the checker (above), never by osv-scanner: none is left in the copy.
        await writeFile(dest, stripRequirementIncludes(text));
        // A requirement not pinned to one exact version is not a version OSV can check.
        for (const spec of unpinnedRequirementLines(text)) unpinnedLines.push({ file: rel, spec, reason: 'is not pinned to one version (pin it with ==)' });
      } else {
        await writeFile(dest, blob);
        if (path.posix.basename(rel) === 'pom.xml') poms.push({ rel, declared: pomDeclaredDependencies(blob.toString('utf8')) });
      }
    }
    // Every file must be read: each is checked on its own now that no include is left in any of them.
    const { findings, packages = [] } = await scan(work, [...toRel.keys()]);
    for (const f of findings) if (f.file) f.file = back(f.file);
    for (const p of packages) p.file = back(p.file);

    // pom.xml: osv-scanner's own list is the oracle. A declared dependency it did not list WITH A
    // VERSION was not checked (it drops what it cannot resolve); a range was checked only at its lower
    // bound, while Maven installs the highest match.
    for (const { rel, declared } of poms) {
      const listed = packages.filter((p) => p.file === rel && p.version);
      for (const d of declared) {
        const hit = listed.find((p) => p.name.toLowerCase() === d.name.toLowerCase());
        if (!hit) {
          const reason = d.where === 'plugin' ? 'is a build-plugin dependency, which osv-scanner does not check'
            : d.where === 'profile' ? 'is in a build profile, which osv-scanner does not check'
              : 'has no version osv-scanner could read (a property defined outside this pom, or none)';
          unpinnedLines.push({ file: rel, spec: `${d.name}${d.version ? `:${d.version}` : ''}`, reason });
        }
        else if (d.range) unpinnedLines.push({ file: rel, spec: `${d.name}:${d.version}`, reason: `is a version range; only ${hit.version} was checked` });
      }
    }
    // Anything else osv-scanner read with NO version was not checked.
    for (const p of packages) {
      if (p.version || poms.some((x) => x.rel === p.file)) continue;
      if (!unpinnedLines.some((l) => l.file === p.file && l.spec.toLowerCase().startsWith(p.name.toLowerCase()))) unpinnedLines.push({ file: p.file, spec: p.name, reason: 'has no version' });
    }
    return { decisions: decideFromFindings(findings), checked: toCheck, unpinned, unpinnedLines, changed };
  } finally {
    await rm(work, { recursive: true, force: true }).catch(() => {});
  }
}
