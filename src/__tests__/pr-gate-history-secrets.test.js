import { describe, it, expect, beforeAll, afterAll } from 'vitest';
import { execFileSync, spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * The PR gate judges a SECRET by the commit it was found in, not just its file (2026-10-16).
 *
 * gitleaks walks every commit, so it reports a secret-shaped string at the line it had in the commit
 * that introduced it. Gating by file alone failed PR #323 on a comment committed to main two months
 * earlier (a key-algorithm name assigned a long constant, gitleaks' generic-api-key rule) only because the PR touched
 * that file — and reported it at line 906, the OLD commit's line, while today's file had it at 1174.
 *
 * Runs the real CLI + gitleaks against a throwaway repo, so it asserts the contract, not a literal.
 * Skipped where gitleaks is not installed.
 */
const CLI = path.join(path.dirname(fileURLToPath(import.meta.url)), '../../bin/shadow-span.js');
const hasGitleaks = (() => { try { execFileSync('gitleaks', ['version'], { stdio: 'ignore' }); return true; } catch { return false; } })();
// Secret-SHAPED values, not real credentials. Assembled at RUN time so this source file itself holds
// nothing gitleaks would flag — otherwise the repo's own pre-commit hook and PR gate would fire on it.
const join = (...p) => p.join('');
const SHAPED = `// keys.create with ${join('key', 'Algorithm')}=${join('KEY_ALG_', 'RSA_1024')} succeeded against the demo project\n`;
const FAKE_KEY_LINE = (where) => `// ${where} ${join('api', 'KeyValue')}=${join('AKZX9QW2', 'LP7MN4RT', '8VB3')} enabled\n`;

let repo;
const git = (...a) => execFileSync('git', a, { cwd: repo, stdio: 'pipe', env: { ...process.env, GIT_AUTHOR_NAME: 't', GIT_AUTHOR_EMAIL: 't@t', GIT_COMMITTER_NAME: 't', GIT_COMMITTER_EMAIL: 't@t' } }).toString();
// stdout carries the findings, stderr the gate notes — both are the user's view.
const scan = () => {
  const r = spawnSync('node', [CLI, 'scan', repo, '--engines', 'secret', '--no-report', '--fail-on', 'critical', '--diff-base', 'main'],
    { encoding: 'utf8', env: { ...process.env, GITHUB_BASE_REF: '' } });
  return { code: r.status, out: `${r.stdout}${r.stderr}` };
};

describe.skipIf(!hasGitleaks)('PR gate: secrets found in history', () => {
  beforeAll(() => {
    repo = fs.mkdtempSync(path.join(os.tmpdir(), 'ss-prgate-'));
    git('init', '-q', '-b', 'main');
    fs.writeFileSync(path.join(repo, 'checks.js'), `const a = 1;\n${SHAPED}const b = 2;\n`);
    git('add', '.'); git('commit', '-qm', 'base: secret-shaped comment on main');
  });
  afterAll(() => fs.rmSync(repo, { recursive: true, force: true }));

  it('a branch that only touches the file does NOT fail on a secret committed to the base before it', () => {
    git('checkout', '-qb', 'feature');
    fs.writeFileSync(path.join(repo, 'checks.js'), `const a = 1;\nconst b = 3;\n`); // even removes it
    git('commit', '-qam', 'feature: unrelated edit');
    const r = scan();
    expect(r.out).toMatch(/committed before this branch — reported, not gated/);
    expect(r.out).toMatch(/Gate passed/);
    expect(r.out).toMatch(/\(in commit [0-9a-f]{8}\)/); // still reported, with the commit its line belongs to
    expect(r.code).toBe(0);
  });

  it('a branch that ADDS a secret-shaped value still fails the gate', () => {
    git('checkout', '-qb', 'leaky', 'main');
    fs.appendFileSync(path.join(repo, 'checks.js'), FAKE_KEY_LINE('widget'));
    git('commit', '-qam', 'leaky: adds one');
    const r = scan();
    expect(r.out).toMatch(/Gate failed/);
    expect(r.code).not.toBe(0);
  });

  it('a secret the branch adds and then DELETES still fails the gate (QA H2) — it stays in history', () => {
    git('checkout', '-qb', 'add-then-delete', 'main');
    fs.writeFileSync(path.join(repo, 'leak.js'), FAKE_KEY_LINE('service'));
    git('add', 'leak.js'); git('commit', '-qm', 'adds a leak');
    git('rm', '-q', 'leak.js'); git('commit', '-qm', 'deletes it');
    fs.appendFileSync(path.join(repo, 'checks.js'), 'const c = 4;\n');
    git('commit', '-qam', 'unrelated');
    const r = scan();
    expect(r.out).toMatch(/Gate failed/);
    expect(r.code).not.toBe(0);
  });
});
