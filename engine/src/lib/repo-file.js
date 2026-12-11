// Bounded read of a small config file at a fixed path inside an UNTRUSTED checkout.
//
// The checkout is attacker-controlled: a committed `.shadowspan-suppressions.json` or
// `.gitleaksignore` can be a symlink (to /proc/self/environ, a credential file on the runner, a
// FIFO that blocks the read forever) or a multi-GB file. readFile() follows the link and reads it
// all. So: lstat (never follows), regular files only, and a size cap — the pattern the workflow and
// Dockerfile walkers already use (engines/cicd.js, engines/container.js) — plus O_NOFOLLOW and an
// fstat on the opened handle, so a swap between the lstat and the open cannot reintroduce a link.

import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import path from 'node:path';

/** These files are a handful of lines; 64 KB is far past any real one. */
export const MAX_REPO_CONFIG_BYTES = 64 * 1024;

// O_NOFOLLOW / O_NONBLOCK are POSIX; on Windows they are undefined and the lstat check stands alone.
const OPEN_FLAGS = constants.O_RDONLY | (constants.O_NOFOLLOW || 0) | (constants.O_NONBLOCK || 0);

/**
 * @returns {Promise<{status: 'absent'|'ok'|'not-regular'|'too-large'|'error', text?: string, size?: number, error?: string}>}
 */
export async function readRepoConfigFile(repoPath, rel, { maxBytes = MAX_REPO_CONFIG_BYTES } = {}) {
  const full = path.join(repoPath, rel);
  let st;
  try {
    st = await lstat(full);
  } catch (e) {
    if (e.code === 'ENOENT' || e.code === 'ENOTDIR') return { status: 'absent' };
    return { status: 'error', error: e.message };
  }
  if (!st.isFile()) return { status: 'not-regular' }; // symlink, dir, FIFO, device …
  if (st.size > maxBytes) return { status: 'too-large', size: st.size };

  let fh;
  try {
    fh = await open(full, OPEN_FLAGS);
  } catch (e) {
    if (e.code === 'ELOOP') return { status: 'not-regular' }; // became a symlink after the lstat
    return { status: 'error', error: e.message };
  }
  try {
    const fst = await fh.stat();
    if (!fst.isFile()) return { status: 'not-regular' };
    // Read at most one byte past the cap: the file can grow after the stat.
    const buf = Buffer.alloc(maxBytes + 1);
    const { bytesRead } = await fh.read(buf, 0, buf.length, 0);
    if (bytesRead > maxBytes) return { status: 'too-large', size: Math.max(fst.size, bytesRead) };
    return { status: 'ok', text: buf.subarray(0, bytesRead).toString('utf8') };
  } catch (e) {
    return { status: 'error', error: e.message };
  } finally {
    await fh.close().catch(() => {});
  }
}
