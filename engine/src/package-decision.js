// Package decision — ONE answer to "may this dependency be installed?", asked by every enforcement
// point (pre-commit dependency check, the CI/PR gate, later the install wrapper and registry proxy).
// plans/PLAN-malicious-package-defense.md, Seam E.
//
// PURE over an intelligence snapshot: the same package and the same intelligence give the same
// verdict whichever enforcement point asks. A verdict that differed between the hook and CI would be
// a hole an attacker could pick.
//
// Phase 1 intelligence = OSV malicious-packages (MAL-*), which osv-scanner already returns and
// normalize.js already turns into MALWARE findings. Malware always BLOCKS and has no exception path —
// the same rule as everywhere else (never suppressible, never path-excluded, never inline-ignored).

import { FINDING_TYPES } from './normalize.js';

export const VERDICTS = Object.freeze({ ALLOW: 'allow', WARN: 'warn', BLOCK: 'block' });

/**
 * Lockfiles and manifests `osv-scanner scan source` (v2) reads, by basename. From Google's list,
 * https://google.github.io/osv-scanner/supported-languages-and-lockfiles/ (read 2026-12-14). SBOM
 * files are left out on purpose: they describe a build, they do not change what gets installed.
 */
export const DEPENDENCY_FILE_NAMES = Object.freeze(new Set([
  'conan.lock',
  'package_config.json', 'pubspec.lock',
  'mix.lock',
  'go.mod',
  'cabal.project.freeze', 'stack.yaml.lock',
  'buildscript-gradle.lockfile', 'gradle.lockfile', 'pom.xml',
  'bun.lock', 'package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock',
  'deps.json', 'packages.config', 'packages.lock.json',
  'composer.lock',
  'Pipfile.lock', 'poetry.lock', 'requirements.txt', 'pdm.lock', 'pylock.toml', 'uv.lock',
  'renv.lock',
  'Gemfile.lock', 'gems.locked',
  'Cargo.lock',
]));
// Listed by path in the same document, not by basename.
const DEPENDENCY_FILE_SUFFIXES = Object.freeze(['gradle/verification-metadata.xml']);
// The pip extractor reads more names than the document's "requirements.txt": any .txt whose name
// contains "requirements". Measured against osv-scanner 2.7.1 (2026-12-14): requirements-dev.txt,
// dev-requirements.txt and test_requirements.txt are read; reqs.txt and requirements/base.txt are not.
// Missing these let `pip install -r requirements-dev.txt` through unchecked (QA H3).
const REQUIREMENTS_TXT = /requirements[^/]*\.txt$|[^/]*requirements\.txt$/i;

/**
 * Manifests that declare dependencies but pin nothing on their own. A change to one of these with no
 * lockfile beside it cannot be checked without RESOLVING the dependencies, which means asking the
 * registry or installing — and this check never installs. Callers report that honestly instead of
 * passing it as clean.
 */
export const UNPINNED_MANIFEST_NAMES = Object.freeze(new Set([
  'package.json', 'pyproject.toml', 'Pipfile', 'setup.py', 'setup.cfg', 'Gemfile', 'Cargo.toml',
  'composer.json', 'build.gradle', 'build.gradle.kts', 'pubspec.yaml', 'mix.exs',
]));

const basename = (p) => String(p || '').split('/').pop();

/** Is this repo-relative path a dependency file osv-scanner can check? */
export function isDependencyFile(relPath) {
  const p = String(relPath || '').replace(/\\/g, '/');
  const base = basename(p);
  return DEPENDENCY_FILE_NAMES.has(base) || REQUIREMENTS_TXT.test(base)
    || DEPENDENCY_FILE_SUFFIXES.some((s) => p === s || p.endsWith(`/${s}`));
}

/**
 * Requirement lines in a requirements*.txt that are NOT pinned to one exact version — returned as
 * written, so the caller can report them as not checked.
 *
 * WHY. With dependency resolution off (`--no-resolve`, so nothing goes to deps.dev), osv-scanner
 * still lists `somepkg>=1.0` — as "somepkg 1.0", which LOOKS pinned — and a bare `other` with no
 * version (measured, osv-scanner 2.7.1, 2026-12-14). Neither says what pip will install, so neither was
 * really checked, and passing them as clean broke the rule that an unpinned dependency is reported,
 * never passed (QA H1-new). Only `==` / `===` to a literal version counts as pinned; a direct URL
 * reference (`name @ https://…`) is not a version OSV can check either.
 */
export function unpinnedRequirementLines(text) {
  const out = [];
  const logical = String(text || '').replace(/\\\r?\n/g, ' ').split(/\r?\n/);
  for (const raw of logical) {
    const line = raw.replace(/(^|\s)#.*$/, '').trim();
    if (!line) continue;
    // An editable install from a URL or VCS (`-e git+https://…`) builds code from wherever it points;
    // OSV has no version to check, so it is reported (QA M2). `-e .` / `-e ./pkg` is the project itself.
    const editable = line.match(/^(?:-e|--editable)(?:\s+|=)(\S+)/);
    if (editable) { if (/:\/\/|^git\+|^hg\+|^svn\+|^bzr\+/.test(editable[1])) out.push(line); continue; }
    if (line.startsWith('-')) continue; // other pip options (-r/-c are followed by the caller, --hash, --index-url …)
    const spec = line.split(';')[0].replace(/\s+--hash=\S+/g, '').trim(); // drop env markers and hashes
    if (!spec) continue;
    if (/^[A-Za-z0-9][A-Za-z0-9._-]*(\[[^\]]*\])?\s*===?\s*[A-Za-z0-9][A-Za-z0-9.+!_-]*$/.test(spec) && !/\*/.test(spec)) continue;
    out.push(spec);
  }
  return out;
}

/**
 * pip include lines: `-r file` / `-rfile` / `--requirement file` / `--requirement=file`, and the same for
 * `-c` / `--constraint`. One matcher, used both to FIND includes and to STRIP them, so the two can
 * never disagree about what an include is (QA H1, 2026-12-14: `-rcommon.txt` was missed by a matcher
 * that wanted a space, and osv-scanner follows it).
 */
const INCLUDE_LINE = /^(?:-r|-c)\s*(\S+)|^--(?:requirement|constraint)(?:\s+|=)(\S+)/;
const logicalLines = (text) => String(text || '').replace(/^\uFEFF/, '').replace(/\\\r?\n/g, ' ').split(/\r?\n/);
const includeTarget = (line) => {
  const m = line.replace(/(^|\s)#.*$/, '').trim().match(INCLUDE_LINE);
  return m ? (m[1] || m[2]) : null;
};

/** The files a requirements file pulls in, as written (relative to the including file's directory). */
export function requirementIncludes(text) {
  return logicalLines(text).map(includeTarget).filter(Boolean);
}

/**
 * The same requirements text with every include line removed. The checker expands includes ITSELF,
 * within the repository, and hands osv-scanner each file with no include left in it — otherwise
 * osv-scanner follows `-r ../outside.txt` out of the temp directory and reads (and sends to OSV.dev)
 * a file outside the repository (QA M1, 2026-12-14).
 */
export function stripRequirementIncludes(text) {
  return logicalLines(text).filter((l) => !includeTarget(l)).join('\n');
}

/**
 * The dependencies a pom.xml DECLARES for install, as `group:artifact` with the version text as
 * written. <dependencyManagement> entries are left out: they pin versions, they install nothing.
 *
 * This is the list osv-scanner's own output is checked AGAINST (deps.js): a declared dependency
 * osv-scanner did not list with a version was not checked. Trying instead to predict Maven's property
 * resolution with patterns kept missing cases — profiles, properties that point at other properties,
 * `<dependency >` with whitespace (QA H2, 2026-12-14). The one thing osv-scanner's list cannot show is a
 * version RANGE, which it lists as its lower bound; `range` marks those.
 *
 * @returns {Array<{ name: string, version: string|null, range: boolean, where: 'plugin'|'profile'|null }>}
 */
export function pomDeclaredDependencies(xml) {
  const src = String(xml || '').replace(/<!--[\s\S]*?-->/g, '').replace(/<dependencyManagement\b[\s\S]*?<\/dependencyManagement\s*>/g, '');
  const props = new Map();
  for (const block of src.match(/<properties\b[^>]*>[\s\S]*?<\/properties\s*>/g) || []) {
    for (const m of block.matchAll(/<([A-Za-z0-9_.-]+)\b[^>]*>\s*([^<]*?)\s*<\/\1\s*>/g)) if (!props.has(m[1])) props.set(m[1], m[2]);
  }
  const tag = (block, name) => (block.match(new RegExp(`<${name}\\b[^>]*>\\s*([^<]*?)\\s*</${name}\\s*>`)) || [])[1];
  // Where a dependency sits, only for the wording of why it was not checked (osv-scanner lists neither
  // build-plugin nor profile dependencies).
  const spans = (re) => [...src.matchAll(re)].map((m) => [m.index, m.index + m[0].length]);
  const pluginSpans = spans(/<plugins\b[\s\S]*?<\/plugins\s*>/g);
  const profileSpans = spans(/<profiles\b[\s\S]*?<\/profiles\s*>/g);
  const inside = (i, list) => list.some(([a, b]) => i >= a && i < b);
  const out = [];
  for (const m of src.matchAll(/<dependency\b[^>]*>[\s\S]*?<\/dependency\s*>/g)) {
    const dep = m[0];
    const version = tag(dep, 'version') || null;
    // Follow ${p} → value a few levels only to see whether it ends in a range; anything else is the
    // oracle's job.
    let v = version || '';
    for (let i = 0; i < 5 && /^\$\{([^}]+)\}$/.test(v); i++) v = props.get(v.slice(2, -1)) ?? v;
    const where = inside(m.index, pluginSpans) ? 'plugin' : inside(m.index, profileSpans) ? 'profile' : null;
    out.push({ name: `${tag(dep, 'groupId') || '?'}:${tag(dep, 'artifactId') || '?'}`, version, range: /^[[(]/.test(v), where });
  }
  return out;
}

/** Is this a requirements*.txt file (the pip format unpinnedRequirementLines reads)? */
export function isRequirementsTxt(relPath) {
  return REQUIREMENTS_TXT.test(basename(relPath));
}

/**
 * Which lockfiles pin a given manifest. A manifest is paired ONLY with its own ecosystem's lockfiles:
 * a root requirements.txt says nothing about web/package.json, and treating it as the pin hid the
 * "not checked" warning (QA M1, 2026-12-14).
 */
const PINS = [
  [/^package\.json$/, /^(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/],
  [/^(pyproject\.toml|Pipfile|setup\.py|setup\.cfg)$/, /^(Pipfile\.lock|poetry\.lock|pdm\.lock|uv\.lock|pylock\.toml)$|requirements[^/]*\.txt$|[^/]*requirements\.txt$/i],
  [/^Gemfile$/, /^(Gemfile\.lock|gems\.locked)$/],
  [/^Cargo\.toml$/, /^Cargo\.lock$/],
  [/^composer\.json$/, /^composer\.lock$/],
  [/^build\.gradle(\.kts)?$/, /^(gradle\.lockfile|buildscript-gradle\.lockfile|verification-metadata\.xml)$/],
  [/^pubspec\.yaml$/, /^pubspec\.lock$/],
  [/^mix\.exs$/, /^mix\.lock$/],
];
export function pinsManifest(manifestPath, lockPath) {
  const pair = PINS.find(([m]) => m.test(basename(manifestPath)));
  return Boolean(pair && isDependencyFile(lockPath) && pair[1].test(basename(lockPath)));
}

/** Is this a manifest that pins nothing by itself (see UNPINNED_MANIFEST_NAMES)? */
export function isUnpinnedManifest(relPath) {
  return UNPINNED_MANIFEST_NAMES.has(basename(relPath));
}

/**
 * Identity of one package version. Ecosystem and name are case-folded (npm and PyPI names are
 * case-insensitive in practice, and OSV's ecosystem strings are fixed); the version is kept as is.
 */
export function packageKey({ ecosystem, name, version }) {
  return `${String(ecosystem || '').toLowerCase()}|${String(name || '').toLowerCase()}|${version ?? ''}`;
}

/**
 * Build the malware intelligence snapshot from normalized findings (the MALWARE rows osv-scanner
 * produced). Map<packageKey, Array<{ id, summary, file }>>.
 */
export function malwareIntelFromFindings(findings) {
  const malware = new Map();
  for (const f of findings || []) {
    if (f?.type !== FINDING_TYPES.MALWARE) continue;
    const key = packageKey({ ecosystem: f.packageEcosystem, name: f.packageName, version: f.packageVersion });
    const list = malware.get(key) || [];
    if (!list.some((a) => a.id === f.ruleId)) list.push({ id: f.ruleId, summary: f.ruleName || f.description || f.ruleId, file: f.file || null });
    malware.set(key, list);
  }
  return { malware };
}

/**
 * The decision.
 * @param {{ ecosystem: string, name: string, version?: string }} pkg
 * @param {{ malware?: Map<string, Array<{id:string, summary:string}>> }} intel
 * @returns {{ verdict: 'allow'|'warn'|'block', reasons: Array<{source:string, id:string, summary:string}>, sources: string[] }}
 */
export function decidePackage(pkg, intel = {}) {
  const reasons = [];
  const hits = intel.malware?.get(packageKey(pkg)) || [];
  for (const h of hits) reasons.push({ source: 'osv-malicious-packages', id: h.id, summary: h.summary });
  const sources = [...new Set(reasons.map((r) => r.source))];
  // Phase 1 has one source and it blocks. Phase 2 sources (typosquat, very new version, install
  // scripts) add WARN reasons; a single BLOCK reason still decides.
  const verdict = reasons.some((r) => r.source === 'osv-malicious-packages') ? VERDICTS.BLOCK
    : reasons.length ? VERDICTS.WARN : VERDICTS.ALLOW;
  return { verdict, reasons, sources };
}

/**
 * Decide every package that has any intelligence against it, from a findings list. Returns one entry
 * per package version, block first.
 * @returns {Array<{ package: {ecosystem,name,version}, files: string[], decision: ReturnType<typeof decidePackage> }>}
 */
export function decideFromFindings(findings) {
  const intel = malwareIntelFromFindings(findings);
  const seen = new Map();
  for (const f of findings || []) {
    if (f?.type !== FINDING_TYPES.MALWARE) continue;
    const pkg = { ecosystem: f.packageEcosystem || '', name: f.packageName || '', version: f.packageVersion || '' };
    const key = packageKey(pkg);
    const entry = seen.get(key) || { package: pkg, files: [], decision: decidePackage(pkg, intel) };
    if (f.file && !entry.files.includes(f.file)) entry.files.push(f.file);
    seen.set(key, entry);
  }
  const rank = { block: 0, warn: 1, allow: 2 };
  return [...seen.values()].sort((a, b) => rank[a.decision.verdict] - rank[b.decision.verdict]
    || a.package.name.localeCompare(b.package.name));
}
