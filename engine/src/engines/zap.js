// OWASP ZAP DAST engine (active + passive). Shells out to `zap.sh` (the ZAP
// install) on PATH or at ZAP_PATH — present only in the ZAP Docker images
// (services/appsec/Dockerfile.zap{,-browser} + the appsec-zap-scan Action), NOT
// in the repo-scan image or the CLI host. Gracefully returns [] if ZAP is
// absent, mirroring scanDast (nuclei).
//
// Browser tier (opts.browser): uses the AJAX spider (Chrome) to crawl SPAs. The
// ZAP browser image bakes --no-sandbox into Chrome at the canonical binary path,
// so NO chrome flags are needed here — the engine is identical either way.
//
// SAFETY: ZAP active scanning is intrusive — only ever invoked for an authorized,
// domain-verified target (the dast-runner / ingest gate enforces this). The URL
// is validated + normalized here before it reaches the automation plan, so a
// malicious target string can't inject YAML or shell args.

import { execFile } from 'node:child_process';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';
import { scannerEnv } from '../lib/scanner-env.js';

import { normalizeZapResults } from '../normalize.js';
import { headerName, headerValue } from './nuclei.js';

const execFileAsync = promisify(execFile);

const ZAP_BIN = process.env.ZAP_PATH || 'zap.sh';
// Whole-scan wall clock (spider + active). Active scanning is slow; default 20m,
// override for big apps / tight CI windows.
const ZAP_WALL_CLOCK_MS = Math.max(60_000, Number(process.env.APPSEC_ZAP_WALL_CLOCK_MS) || 20 * 60 * 1000);

// Request-rate ceiling for EVERYTHING ZAP sends (spider, AJAX-spider browser traffic proxied through
// ZAP, spec import, active scan). Default 20 req/s; a target's rateLimitRps may lower or raise it
// within [1, 50]. Measured 2026-10-19 against a local request logger with ZAP 2.16.1 (2 vCPU, the
// Cloud Run job's size): uncapped, the active scan averaged ~208 req/s and peaked at 1,050 in one
// second; with this cap at 10 it held 10 per second (12 in the worst sliding 1-second window, the
// limiter's first-request allowance).
export const ZAP_DEFAULT_RPS = 20;
export const ZAP_MAX_RPS = 50;
// Concurrency caps (documented automation-framework job parameters). Defence in depth under the rate
// ceiling — they bound how many slow requests can be outstanding at once on the target.
//   activeScan.threadPerHost (default 2 x cores):
//     https://www.zaproxy.org/docs/desktop/addons/automation-framework/job-ascan/
//   spider.threadCount (default 2 x cores):
//     https://www.zaproxy.org/docs/desktop/addons/spider/automation/
const ZAP_THREADS_PER_HOST = 2;
const ZAP_SPIDER_THREADS = 2;

/** Requests/second ceiling for a scan: opts.rateLimitRps clamped to [1, ZAP_MAX_RPS]. */
export function zapRateLimitRps(opts = {}) {
  return clampInt(opts.rateLimitRps, 1, ZAP_MAX_RPS, ZAP_DEFAULT_RPS);
}

/**
 * ZAP command line for a scan. The rate ceiling is the Network add-on's Rate Limit rule
 * (https://www.zaproxy.org/docs/desktop/addons/network/options/ratelimit/ — "The maximum number of
 * requests per second", applied to HTTP/HTTPS traffic), set with ZAP's documented `-config` option
 * (https://www.zaproxy.org/docs/desktop/cmdline/). The automation framework has no job for it, so it
 * cannot live in the plan. Keys are the add-on's own config keys, from RateLimitOptions.java at the
 * network-v0.21.0 tag (the version bundled with ZAP 2.16.1):
 *   https://github.com/zaproxy/zap-extensions/blob/network-v0.21.0/addOns/network/src/main/java/org/zaproxy/addon/network/internal/ratelimit/RateLimitOptions.java
 * One rule, regex `.*`, groupBy RULE: every host ZAP contacts shares one budget, so an API spec
 * hosted elsewhere or a redirect off-host cannot add to the rate. RateLimitRule.appliesToInitiator
 * returns true for every initiator (same tag). Verified by measurement, not just by reading: see
 * ZAP_DEFAULT_RPS above. Every value is a constant or a clamped integer and execFile runs no shell.
 */
export function buildZapArgs(planPath, opts = {}) {
  const rps = zapRateLimitRps(opts);
  const rule = 'network.ratelimit.rules.rule(0)';
  return [
    '-cmd',
    '-config', `${rule}.description=shadow-span-scan-rate`,
    '-config', `${rule}.enabled=true`,
    '-config', `${rule}.regex=true`,
    '-config', `${rule}.matchStr=.*`,
    '-config', `${rule}.reqsPerSec=${rps}`,
    '-config', `${rule}.groupBy=RULE`,
    '-autorun', planPath,
  ];
}

export async function isZapAvailable() {
  try {
    await execFileAsync(ZAP_BIN, ['-version'], { env: scannerEnv(), timeout: 15_000 });
    return true;
  } catch {
    return false;
  }
}

/**
 * Build the ZAP automation-framework plan (YAML) for a scan. Pure + exported so
 * the discovery-strategy branches are unit-testable without a live ZAP.
 *   - opts.apiSpec { format: openapi|graphql|soap, url } → import the spec (no crawl)
 *   - opts.browser → AJAX spider (Chrome, SPA) instead of the traditional spider
 *   - opts.active=false → passive baseline only (no activeScan)
 *   - opts.headers { Name: value } → a `replacer` job, FIRST, that sets each header on every request
 *     ZAP sends (spiders, AJAX-spider browser traffic proxied through ZAP, active scan). A req_header
 *     rule "will be added" when the header is absent. No `initiators` = every initiator (verified by
 *     running ZAP against a header-logging server, see the test).
 *       https://www.zaproxy.org/docs/desktop/addons/replacer/automation/
 *       https://www.zaproxy.org/docs/desktop/addons/replacer/
 *   - concurrency: spider threadCount + activeScan threadPerHost are fixed small numbers. The
 *     request-RATE ceiling is not in the plan — it is a -config on the command line (buildZapArgs).
 * @param {string} safeUrl  already-validated http(s) URL
 */
export function buildZapPlan(safeUrl, opts = {}, { reportDir = '.', reportName = 'zap' } = {}) {
  const browser = Boolean(opts.browser);
  const active = opts.active !== false;
  const maxSpiderMins = clampInt(opts.maxSpiderMins, 1, 30, 3);
  const maxScanMins = clampInt(opts.maxScanMins, 1, 60, 10);
  const apiSpec = opts.apiSpec && opts.apiSpec.url ? opts.apiSpec : null;

  // Discovery: spec import (API) OR crawl (WEB_APP). AJAX spider needs Chrome —
  // only valid on the browser image; the trigger routes spaMode there.
  let discoveryJob;
  if (apiSpec) {
    let su;
    try { su = new URL(apiSpec.url); } catch { throw new Error(`buildZapPlan: invalid apiSpec.url: ${apiSpec.url}`); }
    if (su.protocol !== 'http:' && su.protocol !== 'https:') throw new Error('buildZapPlan: apiSpec.url must be http:// or https://');
    const safeSpec = su.href;
    const fmt = String(apiSpec.format || 'openapi').toLowerCase();
    if (fmt === 'graphql') {
      discoveryJob = `  - type: graphql
    parameters: { endpoint: "${safeUrl}", schemaUrl: "${safeSpec}" }`;
    } else if (fmt === 'soap') {
      discoveryJob = `  - type: soap
    parameters: { wsdlUrl: "${safeSpec}" }`;
    } else {
      discoveryJob = `  - type: openapi
    parameters: { apiUrl: "${safeSpec}", targetUrl: "${safeUrl}", context: ctx }`;
    }
  } else {
    discoveryJob = browser
      ? `  - type: spiderAjax
    parameters: { context: ctx, url: "${safeUrl}", maxDuration: ${maxSpiderMins}, browserId: chrome-headless, numberOfBrowsers: 2 }`
      : `  - type: spider
    parameters: { context: ctx, url: "${safeUrl}", maxDuration: ${maxSpiderMins}, threadCount: ${ZAP_SPIDER_THREADS} }`;
  }
  // JSON strings are valid YAML double-quoted scalars, so JSON.stringify escapes safely.
  const headers = Object.entries(opts.headers || {});
  const replacerJob = headers.length
    ? `  - type: replacer
    parameters: { deleteAllRules: true }
    rules:
${headers.map(([k, v]) => `      - { description: ${JSON.stringify(`identity ${headerName(k)}`)}, matchType: req_header, matchString: ${JSON.stringify(headerName(k))}, matchRegex: false, replacementString: ${JSON.stringify(headerValue(v))}, tokenProcessing: false }`).join('\n')}`
    : '';
  const activeJob = active
    ? `  - type: activeScan
    parameters: { context: ctx, maxScanDurationInMins: ${maxScanMins}, threadPerHost: ${ZAP_THREADS_PER_HOST}, policy: "Default Policy" }`
    : '';

  return `env:
  contexts:
    - name: ctx
      urls: [ "${safeUrl}" ]
  parameters: { failOnError: false, failOnWarning: false, progressToStdout: true }
jobs:
${replacerJob ? replacerJob + '\n' : ''}${discoveryJob}
  - type: passiveScan-wait
    parameters: { maxDuration: 5 }
${activeJob ? activeJob + '\n' : ''}  - type: report
    parameters: { template: traditional-json, reportDir: "${reportDir}", reportFile: "${reportName}" }
`;
}

/**
 * Active (or passive) DAST scan of a running app with OWASP ZAP.
 * @param {string} targetUrl  http(s) URL to scan (must be authorized/owned)
 * @param {object} [opts]
 * @param {boolean} [opts.browser=false]  AJAX spider (Chrome) for SPAs — needs the browser image
 * @param {boolean} [opts.active=true]    run the active scanner (injection). false = passive baseline only
 * @param {object}  [opts.apiSpec]        API target: { format: 'openapi'|'graphql'|'soap', url } — import the spec instead of crawling
 * @param {number}  [opts.maxSpiderMins=3]
 * @param {number}  [opts.maxScanMins=10]
 * @param {object}  [opts.headers]        set on every request (replacer job); the server passes SCANNER_HEADERS
 * @param {number}  [opts.rateLimitRps=20] ceiling on requests/second for the whole scan, clamped to [1, 50]
 * @returns {Promise<Array>} normalized type=DAST findings
 */
export async function scanZap(targetUrl, opts = {}) {
  // Validate + normalize the URL — `u.href` percent-encodes quotes/spaces, so the
  // value is safe to interpolate into the YAML plan.
  let u;
  try {
    u = new URL(targetUrl);
  } catch {
    throw new Error(`scanZap: invalid URL: ${targetUrl}`);
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error('scanZap: URL must be http:// or https://');
  }
  const safeUrl = u.href;

  const workDir = await mkdtemp(path.join(tmpdir(), 'appsec-zap-'));
  const planPath = path.join(workDir, 'plan.yaml');
  const reportName = 'zap';
  const reportPath = path.join(workDir, `${reportName}.json`);

  const plan = buildZapPlan(safeUrl, opts, { reportDir: workDir, reportName });

  try {
    await writeFile(planPath, plan, 'utf8');
    try {
      await execFileAsync(ZAP_BIN, buildZapArgs(planPath, opts), {
        env: scannerEnv(), timeout: ZAP_WALL_CLOCK_MS,
        maxBuffer: 64 * 1024 * 1024,
      });
    } catch (err) {
      if (err.code === 'ENOENT') return []; // ZAP not installed — graceful, mirrors nuclei
      // A timeout or non-zero exit may still leave a partial report — fall through.
    }
    let raw = '';
    try {
      raw = await readFile(reportPath, 'utf8');
    } catch {
      return []; // no report at all
    }
    let report;
    try {
      report = JSON.parse(raw);
    } catch {
      return [];
    }
    return normalizeZapResults(report, { target: safeUrl });
  } finally {
    await rm(workDir, { recursive: true, force: true }).catch(() => {});
  }
}

function clampInt(v, min, max, dflt) {
  const n = Number(v);
  if (!Number.isFinite(n)) return dflt;
  return Math.min(max, Math.max(min, Math.round(n)));
}
