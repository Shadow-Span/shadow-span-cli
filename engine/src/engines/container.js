// Container engine — Dockerfile base-image vulnerability scanning via `trivy
// image` (Apache-2.0, binary already shipped for `trivy config`). Shift-left:
// catches vulnerable base images (node:20, python:3.11-slim, …) at commit time,
// distinct from cloud-security's runtime registry scan of deployed images.
//
// Flow: glob Dockerfiles → resolve each one's FINAL-stage external base image →
// `trivy image --scanners vuln` per UNIQUE image (Trivy pulls remotely, no
// docker daemon) → normalize to CONTAINER findings located at the Dockerfile
// FROM line. Builder-stage bases are not scanned: their OS packages never ship
// (see normalize.js#parseDockerfileRuntimeImage). They are REPORTED instead
// (opts.onBuilderImage), so the upsert can close an older finding on one as
// "builder stage, not shipped" rather than mark it REMEDIATED — nothing was fixed.
//
// Known limits: "final stage" means the LAST FROM. An image built with
// `docker build --target <non-final stage>` ships that stage instead, and is not
// covered — its base is treated as a builder. Nor can a base-tag scan see files
// COPY'd in (`COPY --from=…`) or in-Dockerfile upgrades/removals; the built-image
// scan (Cloud Security registry scan, or `trivy image` after `docker build`) is
// authoritative for what actually ships.
//
// Cost guard: image pulls are the expensive part — MAX_IMAGES cap + per-image
// timeout. Private/unauthenticated images fail-soft (logged, skipped).

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { readFile, mkdtemp, rm, lstat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { hermeticTrivyArgs, trivyEnv } from '../lib/trivy-hermetic.js';

import { parseDockerfileRuntimeImage, parseDockerfileFromImages, normalizeTrivyImageResults } from '../normalize.js';
import { findDockerfiles } from '../lib/dockerfiles.js';

const execFileAsync = promisify(execFile);

const TRIVY_BIN = process.env.APPSEC_TRIVY_BIN || 'trivy';
const IMAGE_TIMEOUT_MS = parseInt(process.env.APPSEC_CONTAINER_IMAGE_TIMEOUT_MS || `${5 * 60 * 1000}`, 10);
const MAX_IMAGES = parseInt(process.env.APPSEC_CONTAINER_MAX_IMAGES || '20', 10);
const MAX_DOCKERFILE_BYTES = 256 * 1024;

/**
 * Which runtime base images to scan, and every Dockerfile that ships on each.
 * Pure (no I/O), so the attribution contract is testable without trivy.
 *
 * Every Dockerfile using an image is credited, not only the first one walked:
 * the old first-wins map put all `node:26-alpine` findings on
 * apps/docs/Dockerfile (on its builder stage, at that) while the other services
 * that ship on that image went unnamed. Locations are sorted by path so the
 * primary `file` is stable across scans instead of following readdir order.
 *
 * @param {Array<{file: string, text: string}>} dockerfiles
 * @returns {Map<string, Array<{file: string, line: number}>>} image → locations
 */
export function collectRuntimeImages(dockerfiles) {
  const byImage = new Map();
  for (const { file, text } of dockerfiles) {
    const rt = parseDockerfileRuntimeImage(text);
    if (!rt) continue;
    if (!byImage.has(rt.image)) byImage.set(rt.image, []);
    byImage.get(rt.image).push({ file, line: rt.line });
  }
  for (const locs of byImage.values()) locs.sort(byFile);
  return byImage;
}

const byFile = (a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : 0);

/**
 * External images used ONLY as builder stages — a FROM that is not the final stage's base in any
 * Dockerfile of this scan. An image that is a builder in one Dockerfile and the runtime base of
 * another is scanned (it ships there), so it is not listed. Pure, like collectRuntimeImages.
 * A Dockerfile whose final stage does not resolve (`FROM ${BASE}`, scratch, flags) is skipped entirely:
 * we cannot tell which of its FROMs ships, so none of them may be closed as "only a builder stage" —
 * its old rows fall back to the ordinary REMEDIATED sweep instead of carrying a false reason.
 *
 * @param {Array<{file: string, text: string}>} dockerfiles
 * @param {Map<string, Array>} runtimeImages  collectRuntimeImages() result
 * @returns {Map<string, Array<{file: string, line: number}>>} image → builder FROM locations
 */
export function collectBuilderImages(dockerfiles, runtimeImages) {
  const byImage = new Map();
  for (const { file, text } of dockerfiles) {
    if (!parseDockerfileRuntimeImage(text)) continue;
    for (const { image, line } of parseDockerfileFromImages(text)) {
      if (runtimeImages.has(image)) continue;
      if (!byImage.has(image)) byImage.set(image, []);
      byImage.get(image).push({ file, line });
    }
  }
  for (const locs of byImage.values()) locs.sort(byFile);
  return byImage;
}

/**
 * Scan a repo's Dockerfile base images.
 * @param {string} repoPath
 * @param {object} [opts]
 * @param {(b: {image: string, locations: Array<{file: string, line: number}>}) => void} [opts.onBuilderImage]
 *   told about each builder-only image that was deliberately NOT scanned
 * @returns {Promise<Array>} normalized AppSecFinding rows (type=CONTAINER)
 */
export async function scanContainer(repoPath, { onBuilderImage } = {}) {
  const dockerfiles = await findDockerfiles(repoPath);
  if (!dockerfiles.length) return [];

  const texts = [];
  for (const rel of dockerfiles) {
    const full = path.join(repoPath, rel);
    try {
      const st = await lstat(full);
      if (!st.isFile() || st.size > MAX_DOCKERFILE_BYTES) continue;
      texts.push({ file: rel, text: await readFile(full, 'utf8') });
    } catch (err) {
      console.warn(`[APPSEC] container: skipped ${rel}: ${err.message}`);
    }
  }
  const imageLoc = collectRuntimeImages(texts);
  if (typeof onBuilderImage === 'function') {
    for (const [image, locations] of collectBuilderImages(texts, imageLoc)) onBuilderImage({ image, locations });
  }

  // Sorted so the MAX_IMAGES cap drops the same images every run, not whichever
  // readdir happened to reach last.
  const images = [...imageLoc.keys()].sort();
  if (images.length > MAX_IMAGES) {
    console.warn(`[APPSEC] container: ${images.length} base images found, capping at ${MAX_IMAGES}`);
  }

  const findings = [];
  for (const image of images.slice(0, MAX_IMAGES)) {
    const locations = imageLoc.get(image);
    const { file: dockerfile, line } = locations[0];
    try {
      const report = await scanImage(image);
      findings.push(...normalizeTrivyImageResults(report, { image, dockerfile, line, locations }));
    } catch (err) {
      // Private registries / pull failures / timeouts must not fail the whole
      // scan — log and move on (fault isolation, same posture as the SCA path).
      console.warn(`[APPSEC] container: trivy image ${image} failed: ${err.message}`);
    }
  }
  return findings;
}

/** Run `trivy image` for one ref and return the parsed JSON report. */
async function scanImage(image) {
  const reportDir = await mkdtemp(path.join(tmpdir(), 'appsec-trivy-img-'));
  const reportPath = path.join(reportDir, 'image.json');
  try {
    const args = [
      'image',
      '--scanners', 'vuln',         // vuln only — secrets/config covered by other engines
      '--severity', 'CRITICAL,HIGH,MEDIUM,LOW',
      '--format', 'json',
      '--output', reportPath,
      '--quiet',
      '--timeout', `${Math.floor(IMAGE_TIMEOUT_MS / 1000)}s`,
      // Pinned config + empty ignore file: a committed .trivyignore listing CVE IDs must not hide image
      // vulnerabilities, nor a trivy.yaml change what is reported (trivy-hermetic.js).
      ...await hermeticTrivyArgs(reportDir),
      // `--` ends flag parsing. Trivy uses cobra/pflag, which otherwise accepts
      // flags AFTER positionals, so an image name beginning with `-` — and the
      // name comes from a FROM line in a repository we do not trust — was parsed
      // as a trivy flag rather than as an image. `--config=<repo file>` then gave
      // the scanned repo control of server.addr, module.dir (WASM), registry
      // credentials and insecure. parseDockerfileRuntimeImage (like
      // parseDockerfileFromImages) also rejects leading dashes; both layers stay, because either alone is one refactor away
      // from being the only one.
      '--',
      image,
    ];
    try {
      await execFileAsync(TRIVY_BIN, args, { env: trivyEnv(), timeout: IMAGE_TIMEOUT_MS, maxBuffer: 64 * 1024 * 1024 });
    } catch (err) {
      // Trivy exits 0 on found-vulns. A non-zero exit with a written report is
      // still usable; otherwise it's a real failure (pull error, bad ref).
      let wrote = false;
      try { await readFile(reportPath); wrote = true; } catch { /* not written */ }
      if (!wrote) throw new Error(`code=${err.code}: ${String(err.stderr || err.message).slice(0, 300)}`);
    }
    const raw = await readFile(reportPath, 'utf8');
    return raw.trim() ? JSON.parse(raw) : {};
  } finally {
    await rm(reportDir, { recursive: true, force: true }).catch(() => {});
  }
}
