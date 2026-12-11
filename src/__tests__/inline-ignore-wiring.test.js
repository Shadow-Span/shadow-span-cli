// CLI wiring for in-code ignores (PLAN-appsec-precision Phase 2) and --min-confidence (D7):
// an ignored finding leaves the gate but is still reported (SARIF `inSource` suppression), an
// ignore an admin rejected on the platform gates again, and a bad --min-confidence is refused.
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { mkdtemp, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';

let ENGINE_FINDINGS = [];
let SETTINGS = null;

vi.mock('../scan.js', async (orig) => ({
  ...(await orig()),
  runEngines: vi.fn(async () => ({ findings: ENGINE_FINDINGS, errors: [] })),
}));
vi.mock('../../engine/src/index.js', async (orig) => ({
  ...(await orig()),
  preflight: vi.fn(async () => ({ ok: true, missing: [] })),
}));
vi.mock('../settings.js', async (orig) => ({
  ...(await orig()),
  fetchAppSecSettings: vi.fn(async () => SETTINGS),
}));

const { run } = await import('../cli.js');

const io = () => { const out = [], err = []; return { log: (m) => out.push(m), error: (m) => err.push(m), out, err }; };
const REASON = 'shard key from the org id, not a secret';
const ignored = {
  type: 'SAST', ruleId: 'js-weak-hash-md5', ruleName: 'MD5', severity: 'HIGH', confidence: 'LOW',
  file: 'a.js', line: 5, description: 'x', identityKey: 'SAST:js-weak-hash-md5:a.js:5',
  inlineIgnore: { reason: REASON, line: 4, ruleIds: ['js-weak-hash-md5'], commit: { author: 'Dev Eloper' } },
};

let dir;
beforeEach(async () => {
  ENGINE_FINDINGS = [];
  SETTINGS = null;
  dir = await mkdtemp(path.join(tmpdir(), 'cli-inline-'));
  return () => rm(dir, { recursive: true, force: true });
});

describe('CLI — in-code ignores', () => {
  it('an ignored finding does not fail the gate, is listed, and is a SARIF inSource suppression', async () => {
    ENGINE_FINDINGS = [ignored];
    const sarif = path.join(dir, 'out.sarif');
    const o = io();
    expect(await run(['scan', '--engines', 'sast', '--no-report', '--sarif', sarif, dir], o)).toBe(0);
    expect(o.err.join('\n')).toMatch(/1 finding\(s\) ignored in code/);
    expect(o.err.join('\n')).toMatch(/added by Dev Eloper/);
    const doc = JSON.parse(await readFile(sarif, 'utf8'));
    const result = doc.runs[0].results.find((r) => r.ruleId === 'js-weak-hash-md5');
    expect(result.suppressions).toEqual([{ kind: 'inSource', justification: REASON }]);
    expect(doc.runs[0].tool.driver.rules.find((r) => r.id === 'js-weak-hash-md5').properties.precision).toBe('low');
  });

  it('an ignore an admin rejected on the platform gates again', async () => {
    ENGINE_FINDINGS = [ignored];
    SETTINGS = { secretAllowlist: [], pathExclusions: [], suppressionRules: [],
      rejectedInlineIgnores: [{ identityKey: ignored.identityKey, reason: REASON }] };
    process.env.SHADOWSPAN_API_KEY = 'ss_test_key';
    try {
      const o = io();
      expect(await run(['scan', '--engines', 'sast', '--no-report', dir], o)).toBe(1);
      expect(o.err.join('\n')).toMatch(/rejected on the platform and still gate/);
    } finally { delete process.env.SHADOWSPAN_API_KEY; }
  });
});

describe('CLI — --min-confidence', () => {
  it('refuses an unknown level rather than guessing', async () => {
    const o = io();
    expect(await run(['scan', '--no-report', '--min-confidence', 'certain', dir], o)).toBe(2);
    expect(o.err.join('\n')).toMatch(/Invalid --min-confidence/);
  });

  it('leaves low-confidence findings out of the gate when asked, and says so', async () => {
    ENGINE_FINDINGS = [{ ...ignored, inlineIgnore: undefined }];
    const o = io();
    expect(await run(['scan', '--engines', 'sast', '--no-report', '--min-confidence', 'medium', dir], o)).toBe(0);
    expect(o.out.join('\n')).toMatch(/1 finding\(s\) at or above 'high' are below it and did not gate/);
    expect(await run(['scan', '--engines', 'sast', '--no-report', dir], io())).toBe(1); // default: it gates
  });
});
