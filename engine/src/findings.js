// AppSecFinding upsert + diff — the idempotent write path.
//
// Mirrors the posture-runner contract: identityKey is the stable upsert key
// (@@unique([orgId, repositoryId, identityKey])), and the diff against the
// previous scan determines which rows are NEW (alertable), RE-OBSERVED
// (silent lastSeenAt bump) or CLOSED (re-scan no longer sees them →
// REMEDIATED + fixedAt). Analyst-driven states (FALSE_POSITIVE /
// ACCEPTED_RISK) are never touched by the scanner.

const CHUNK = 200;
// Every reason the scanner itself writes starts with this (secret-shape.js#codeMatchDismissal).
export const SCANNER_CLOSURE_PREFIX = 'Closed by Shadow Span:';

/** The reason stored on a CONTAINER finding closed because its image is a builder stage. */
export function builderStageDismissal({ image, locations = [] }) {
  const where = locations.length
    ? `${locations[0].file}:${locations[0].line ?? '?'}${locations.length > 1 ? ` (+${locations.length - 1} more)` : ''}`
    : 'a Dockerfile';
  return `${SCANNER_CLOSURE_PREFIX} ${image} is only a builder stage (${where}), not in the shipped image. `
    + 'Re-opens automatically if a later scan reports it again.';
}

/**
 * [identityKey, reason] pairs for existing CONTAINER rows whose image is a builder-only image of
 * this scan and that the scan did not report. The image is recovered by rebuilding the row's key
 * from its own ruleId/packageName — the CONTAINER shape in normalize.js#buildIdentityKey,
 * `CONTAINER:<ruleId>:<image>:<package>` — so an image containing ':' cannot be mis-split.
 * (Not imported from normalize.js: normalize → secret-shape → this file would be a cycle.)
 */
export function builderImageDismissals(existing, builderImages, incomingKeys = new Set()) {
  const out = [];
  if (!Array.isArray(builderImages) || !builderImages.length) return out;
  const byImage = new Map(builderImages.filter((b) => b?.image).map((b) => [b.image, b]));
  for (const e of existing) {
    if (e.type !== 'CONTAINER' || incomingKeys.has(e.identityKey)) continue;
    const head = `CONTAINER:${e.ruleId}:`;
    const tail = `:${e.packageName || ''}`;
    const key = String(e.identityKey || '');
    if (!key.startsWith(head) || !key.endsWith(tail) || key.length < head.length + tail.length) continue;
    const b = byImage.get(key.slice(head.length, key.length - tail.length));
    if (b) out.push([e.identityKey, builderStageDismissal(b)]);
  }
  return out;
}

function chunk(arr, size = CHUNK) {
  const out = [];
  for (let i = 0; i < arr.length; i += size) out.push(arr.slice(i, i + size));
  return out;
}

/**
 * Idempotent upsert + diff, scoped to EITHER a repo (repositoryId) OR a DAST
 * target (targetId). Exactly one scope is passed; the other stays null on the
 * row, and the matching scope-specific @@unique constraint dedups.
 *
 * @param {object} prisma  @shadow-span/db client
 * @param {object} args
 * @param {string} args.orgId
 * @param {string} [args.repositoryId]  repo scope (SAST/SCA/IAC/SECRET)
 * @param {string} [args.targetId]      DAST scope (AppSecDastTarget.id)
 * @param {string} [args.assetId]       optional Asset link for DAST findings
 * @param {string} args.scanId
 * @param {Array}  args.findings  normalized rows from src/normalize.js
 * @returns {Promise<{created:number, reobserved:number, closed:number, newFindings:Array}>}
 */
/**
 * Is a finding ignored in code right now? Only when the scan saw a `shadowspan-ignore` comment AND an
 * admin has not rejected that same reason. Rewording the reason re-opens the question on purpose:
 * the admin rejected a reason, not the whole idea of ignoring the finding.
 */
// Only these types can be ignored in code; anything else (SECRET, MALWARE, …) never is, whatever it
// carries (defence in depth: the engine and ingest already refuse them).
const IGNORABLE_IN_CODE = new Set(['SAST', 'IAC']);

export function effectiveInlineIgnored(inlineIgnore, review) {
  if (!inlineIgnore || typeof inlineIgnore !== 'object' || !inlineIgnore.reason) return false;
  return !(review && review.decision === 'REJECTED' && review.reason === inlineIgnore.reason);
}

/**
 * `dismissed` — [{identityKey, dismissedReason}] for matches the engine decided are not findings at
 * all (secret-shape.js: source code that looks like a secret). A row an earlier scan made for one is
 * closed as CLOSED with that reason — never REMEDIATED, which would count it as a fix — so it heals
 * without anyone acting on it. Positive evidence, so it applies to partial scans too. Analyst
 * decisions are untouched, and a later scan that reports the finding re-opens it.
 *
 * `builderImages` — [{image, locations:[{file,line}]}] from the container engine: images used only
 * as builder stages in this scan's Dockerfiles, deliberately not scanned. Existing CONTAINER rows on
 * them close the same way as `dismissed` (see builderImageDismissals).
 */
export async function upsertAppSecFindings(prisma, { orgId, repositoryId, targetId, assetId, scanId, findings, closeStale = true, dismissed = [], builderImages = [] }) {
  const scopeWhere = repositoryId ? { repositoryId } : { targetId };
  // Loaded here, not at the top of the file: the CLI vendors this engine without @prisma/client and
  // never calls this function, so a top-level import would break every CLI command.
  const { Prisma } = await import('@prisma/client');
  const DbNull = Prisma.DbNull;

  // Dedup incoming by identityKey (e.g. the same OSV id from two lockfiles —
  // identityKey excludes the lockfile path for SCA, so collisions are expected).
  const byKey = new Map();
  for (const f of findings) {
    if (!byKey.has(f.identityKey)) byKey.set(f.identityKey, f);
  }
  const incoming = [...byKey.values()];

  const existing = await prisma.appSecFinding.findMany({
    where: { orgId, ...scopeWhere },
    select: { id: true, identityKey: true, status: true, inlineIgnoreReview: true, type: true, ruleId: true, packageName: true },
  });
  const existingByKey = new Map(existing.map((e) => [e.identityKey, e]));

  const now = new Date();
  const toCreate = [];
  const reobservedKeys = [];
  for (const f of incoming) {
    const prior = existingByKey.get(f.identityKey);
    if (!prior) {
      toCreate.push({
        orgId,
        repositoryId: repositoryId ?? null,
        targetId: targetId ?? null,
        targetUrl: f.targetUrl ?? null,
        assetId: assetId ?? null,
        scanId,
        type: f.type,
        ruleId: f.ruleId,
        ruleName: f.ruleName,
        severity: f.severity,
        confidence: f.confidence ?? null,
        inlineIgnore: f.inlineIgnore ?? undefined,
        inlineIgnored: IGNORABLE_IN_CODE.has(f.type) && effectiveInlineIgnored(f.inlineIgnore, null),
        secretFingerprint: f.secretFingerprint ?? null,
        file: f.file,
        line: f.line,
        column: f.column,
        description: f.description,
        remediation: f.remediation,
        cveId: f.cveId,
        packageName: f.packageName,
        packageEcosystem: f.packageEcosystem,
        packageVersion: f.packageVersion,
        fixedVersion: f.fixedVersion,
        cwe: f.cwe,
        reachability: f.reachability ?? null,
        dependencyDepth: f.dependencyDepth ?? null,
        identityKey: f.identityKey,
        evidence: f.evidence ?? undefined,
        firstSeenAt: now,
        lastSeenAt: now,
      });
    } else {
      reobservedKeys.push(f.identityKey);
    }
  }

  // CLOSE: previously OPEN rows the re-scan did not re-observe. Only
  // scanner-owned statuses flip — analyst decisions are sticky.
  //
  // closeStale=false for PARTIAL scans (a CLI --diff / --staged run, or any
  // engine-subset run): the scan only saw a subset of the repo, so absence of
  // a finding is NOT evidence it's fixed. Partial scans only add/reopen; a FULL
  // scan (server runner, or CLI full `scan`) is authoritative for closure.
  const incomingKeys = new Set(incoming.map((f) => f.identityKey));
  // A key the scan both reported and dismissed is reported: the finding wins.
  const dismissedByKey = new Map(
    (Array.isArray(dismissed) ? dismissed : [])
      .filter((d) => d?.identityKey && d.dismissedReason && !incomingKeys.has(d.identityKey))
      .map((d) => [d.identityKey, d.dismissedReason])
  );
  // Builder-stage images. The container engine stopped scanning them (their OS packages never
  // ship), so their older rows are simply absent from this scan, and the sweep below would mark
  // them REMEDIATED with a fixedAt — a fix nobody made. The engine reports which images it skipped
  // as builder-only, and a row on one of those closes through the dismissed channel instead.
  // Rows for an image no Dockerfile references any more are not listed and stay REMEDIATED.
  for (const [key, reason] of builderImageDismissals(existing, builderImages, incomingKeys)) {
    if (!dismissedByKey.has(key)) dismissedByKey.set(key, reason);
  }
  const closedKeys = closeStale
    ? existing
        .filter((e) => (e.status === 'OPEN' || e.status === 'IN_PROGRESS') && !incomingKeys.has(e.identityKey) && !dismissedByKey.has(e.identityKey))
        .map((e) => e.identityKey)
    : [];

  for (const keys of chunk(toCreate)) {
    await prisma.appSecFinding.createMany({ data: keys, skipDuplicates: true });
  }
  let reobserved = 0;
  // Per-row update (not updateMany) so each re-observed finding gets its CURRENT
  // scanner-owned payload — evidence (code-context window + suggested fix),
  // severity, message, remediation. Without this, a finding created by an older
  // scanner build keeps stale evidence forever (e.g. no codeContext/fix), and an
  // improved rule message never reaches existing rows. Analyst fields (status,
  // dismissedReason) are untouched here.
  //
  // file/line are NOT always part of the identity: only the default
  // type:ruleId:file:line shape pins them. CONTAINER (image+package), SCA/SBOM
  // (ecosystem+package) and DAST (url+matcher) keys are location-free, so the
  // location is refreshed like any other scanner-owned field — see below.
  const incomingByKey = new Map(incoming.map((f) => [f.identityKey, f]));
  const reobservedRows = reobservedKeys
    .map((k) => ({ id: existingByKey.get(k)?.id, review: existingByKey.get(k)?.inlineIgnoreReview, f: incomingByKey.get(k) }))
    .filter((r) => r.id && r.f);
  // Smaller batches than CHUNK: each row is its own UPDATE, so cap concurrent
  // connections taken from the pg pool.
  for (const batch of chunk(reobservedRows, 25)) {
    await Promise.all(
      batch.map(({ id, review, f }) =>
        prisma.appSecFinding.update({
          where: { orgId_id: { orgId, id } },
          data: {
            lastSeenAt: now,
            scanId,
            fixedAt: null,
            severity: f.severity,
            // Follows the rule, like severity: a re-tuned rule re-rates the findings it already made.
            // An older CLI that sends none writes null (unknown) rather than keeping a stale level.
            confidence: f.confidence ?? null,
            // The comment can appear, change or disappear between scans; the admin's review stays.
            // A removed comment must clear the column, and Prisma clears a Json column only with
            // Prisma.DbNull (a plain null is rejected).
            inlineIgnore: f.inlineIgnore ?? DbNull,
            inlineIgnored: IGNORABLE_IN_CODE.has(f.type) && effectiveInlineIgnored(f.inlineIgnore, review),
            // Kept when a scan could not compute one (no key): losing it would orphan a test-credential
            // decision until the next keyed scan.
            ...(f.secretFingerprint ? { secretFingerprint: f.secretFingerprint } : {}),
            ruleName: f.ruleName,
            description: f.description,
            remediation: f.remediation,
            cwe: f.cwe,
            // Location. A no-op for the default identity shape (file+line ARE the key), but for the
            // location-free keys it is the only thing that keeps the row pointing at real code: a
            // CONTAINER finding keyed on image+package stayed on actions/appsec-dast-lite/Dockerfile:28
            // after the FROM moved to :38, and on a Dockerfile that no longer used the image at all.
            // targetUrl is the matched URL WITH its query; the DAST key strips the query.
            file: f.file ?? null,
            line: f.line ?? null,
            column: f.column,
            ...(f.targetUrl !== undefined ? { targetUrl: f.targetUrl } : {}),
            reachability: f.reachability ?? null,
            // Depth is manifest-derived and CHANGES when a dependency is promoted from transitive to
            // declared (or dropped to indirect). Freezing it at create time would keep reporting an
            // "unused direct dependency" that is no longer direct.
            dependencyDepth: f.dependencyDepth ?? null,
            evidence: f.evidence ?? undefined,
            // packageVersion (installed) + fixedVersion are scanner-owned AND mutable AND NOT pinned by
            // identityKey (SCA/SBOM/CONTAINER identity = type:ruleId:ecosystem:package, version-free — see
            // buildIdentityKey). They CAN legitimately drift on a re-observe: a dependency bump changes the
            // installed version; an advisory update or a fix to the extractor changes the fixed version.
            // Omitting them froze the row at CREATE-time values — e.g. a corrected fixedVersion (7.29.6)
            // showed in `remediation` text but the `fixedVersion` COLUMN kept the stale 8.0.0-rc.6, and the
            // AVR resolver (planSafeUpgrade reads BOTH columns) still mis-routed to a backport. Refresh them.
            packageVersion: f.packageVersion,
            fixedVersion: f.fixedVersion,
          },
        })
      )
    );
    reobserved += batch.length;
  }
  // A re-observed finding that was previously auto-closed must re-open —
  // but never resurrect FALSE_POSITIVE / ACCEPTED_RISK.
  //
  // CLOSED is included alongside REMEDIATED: closeFindingsForInactiveRepos uses CLOSED when a
  // repository stops being tracked, and re-observing it means the repository is BACK (token
  // restored, repo re-added). Without this the deactivation would be a one-way door — the finding
  // would sit CLOSED forever while the scanner kept seeing it every run.
  for (const keys of chunk(reobservedKeys)) {
    // A scanner closure carries the scanner's reason ("not a secret"); once the finding is reported
    // again that reason is wrong, so it goes with the closure. A person's reason (dismissedByUserId set)
    // is theirs and stays.
    await prisma.appSecFinding.updateMany({
      where: { orgId, ...scopeWhere, identityKey: { in: keys }, status: 'CLOSED', dismissedByUserId: null, dismissedReason: { startsWith: SCANNER_CLOSURE_PREFIX } },
      data: { dismissedReason: null },
    });
    await prisma.appSecFinding.updateMany({
      where: { orgId, ...scopeWhere, identityKey: { in: keys }, status: { in: ['REMEDIATED', 'CLOSED'] } },
      data: { status: 'OPEN', fixedAt: null },
    });
  }
  let closed = 0;
  for (const keys of chunk(closedKeys)) {
    const r = await prisma.appSecFinding.updateMany({
      where: { orgId, ...scopeWhere, identityKey: { in: keys }, status: { in: ['OPEN', 'IN_PROGRESS'] } },
      data: { status: 'REMEDIATED', fixedAt: now },
    });
    closed += r.count;
  }
  // REMEDIATED is included: a full CLI ingest (which does not send dismissals) or a scan before this
  // existed closed some of these as "fixed"; nothing was fixed, so the record is corrected.
  const keysByReason = new Map();
  for (const [key, reason] of dismissedByKey) keysByReason.set(reason, [...(keysByReason.get(reason) || []), key]);
  let dismissedClosed = 0;
  for (const [reason, reasonKeys] of keysByReason) {
    for (const keys of chunk(reasonKeys)) {
      const r = await prisma.appSecFinding.updateMany({
        where: { orgId, ...scopeWhere, identityKey: { in: keys }, status: { in: ['OPEN', 'IN_PROGRESS', 'REMEDIATED'] } },
        data: { status: 'CLOSED', fixedAt: null, dismissedReason: reason, dismissedByUserId: null },
      });
      dismissedClosed += r.count;
    }
  }

  return {
    created: toCreate.length,
    reobserved,
    closed,
    dismissedClosed,
    newFindings: toCreate,
    // identityKeys that are ignored in code after this write (comment present, not rejected). The
    // ingest gate leaves exactly these out, so it agrees with what the dashboard shows.
    inlineIgnoredKeys: new Set([
      ...toCreate.filter((r) => r.inlineIgnored).map((r) => r.identityKey),
      ...reobservedRows.filter(({ review, f }) => IGNORABLE_IN_CODE.has(f.type) && effectiveInlineIgnored(f.inlineIgnore, review)).map(({ f }) => f.identityKey),
    ]),
  };
}

/**
 * Idempotent SBOM upsert — dedup on (orgId, repositoryId, purl). New packages
 * are created; re-observed packages get lastSeenAt + license/version refreshed;
 * stale packages (a re-scan no longer lists them) are DELETED (the SBOM is a
 * point-in-time inventory, not a workflow surface — no analyst state to keep).
 *
 * @param {object} prisma  @shadow-span/db client
 * @param {object} args
 * @param {string} args.orgId
 * @param {string} args.repositoryId
 * @param {Array}  args.packages  rows from normalize.js#parseCycloneDxComponents
 * @param {boolean} [args.pruneStale=true]  delete packages not in this scan
 * @returns {Promise<{created:number, reobserved:number, removed:number, total:number}>}
 */
export async function upsertRepoPackages(prisma, { orgId, repositoryId, packages, pruneStale = true }) {
  // Dedup incoming by purl (a package can appear in two lockfiles).
  const byPurl = new Map();
  for (const p of packages) {
    if (p?.purl && !byPurl.has(p.purl)) byPurl.set(p.purl, p);
  }
  const incoming = [...byPurl.values()];

  const existing = await prisma.appSecRepoPackage.findMany({
    where: { orgId, repositoryId },
    select: { id: true, purl: true },
  });
  const existingByPurl = new Map(existing.map((e) => [e.purl, e]));

  const now = new Date();
  const toCreate = [];
  const reobservedRows = [];
  for (const p of incoming) {
    const prior = existingByPurl.get(p.purl);
    if (!prior) {
      toCreate.push({
        orgId,
        repositoryId,
        purl: p.purl,
        name: p.name,
        version: p.version ?? null,
        ecosystem: p.ecosystem ?? null,
        license: p.license ?? null,
        firstSeenAt: now,
        lastSeenAt: now,
      });
    } else {
      reobservedRows.push({ id: prior.id, p });
    }
  }

  const incomingPurls = new Set(incoming.map((p) => p.purl));
  const staleIds = pruneStale
    ? existing.filter((e) => !incomingPurls.has(e.purl)).map((e) => e.id)
    : [];

  for (const keys of chunk(toCreate)) {
    await prisma.appSecRepoPackage.createMany({ data: keys, skipDuplicates: true });
  }
  let reobserved = 0;
  for (const batch of chunk(reobservedRows, 25)) {
    await Promise.all(
      batch.map(({ id, p }) =>
        prisma.appSecRepoPackage.update({
          where: { orgId_id: { orgId, id } },
          // STICKY license: only overwrite when THIS scan resolved one. The
          // deps.dev license backfill (osv-scanner --licenses) returns slightly
          // different package subsets per run; without this guard a run that
          // missed a gem would null out a license a prior run already resolved.
          data: {
            lastSeenAt: now,
            version: p.version ?? null,
            ecosystem: p.ecosystem ?? null,
            ...(p.license ? { license: p.license } : {}),
          },
        })
      )
    );
    reobserved += batch.length;
  }
  let removed = 0;
  for (const ids of chunk(staleIds)) {
    const r = await prisma.appSecRepoPackage.deleteMany({ where: { orgId, repositoryId, id: { in: ids } } });
    removed += r.count;
  }

  return { created: toCreate.length, reobserved, removed, total: incoming.length };
}

/**
 * Close the findings of repositories that are no longer tracked.
 *
 * THE RULE: if the SOURCE is not active, its findings are not active. A repository the SCM token can
 * no longer see is gone — deleted, transferred, or access revoked — and an OPEN finding on it is not
 * something anyone can act on. Leaving them open inflates the open count, skews any time-to-remediate
 * metric, and grows without bound as repositories churn.
 *
 * FOUND 2026-08-08. Discovery already marked such repositories `isActive=false` ("kept for history"),
 * and nothing downstream honoured it: /api/appsec/findings filters on orgId alone, with no isActive
 * predicate in the route or in lib/appsec/repo-filter.js. The repositories LIST route DID filter, so
 * the repo itself vanished from the UI while its findings stayed visible and counted — which is
 * exactly why nobody noticed. Measured on prod: 31 of 2,267 OPEN findings (1.4%) belonged to
 * shadow-span-deletion_scheduled-83523634, deactivated three weeks earlier.
 *
 * WHY `CLOSED` AND NOT `REMEDIATED`. The scanner's own stale-sweep uses REMEDIATED, which asserts the
 * problem was FIXED. Nothing was fixed here — we simply stopped being able to see it. CLOSED is the
 * neutral scanner-owned terminal state and was previously unused; this gives it its meaning.
 *
 * REVERSIBLE BY CONSTRUCTION. Analyst decisions are never touched (FALSE_POSITIVE / ACCEPTED_RISK
 * stay put), and upsertAppSecFindings now re-opens a re-observed CLOSED finding exactly as it does a
 * REMEDIATED one — so restoring a token or re-adding a repository brings its findings back on the
 * next scan rather than burying them for good.
 *
 * A RECONCILIATION SWEEP, not a hook on the deactivation event. Both discovery paths (GitHub App and
 * the shared GitLab/Bitbucket core) return only a COUNT of deactivated repos, and wiring IDs through
 * both would mean two places to remember. Sweeping instead is idempotent, costs one indexed query,
 * and — the reason it matters — heals repositories that were deactivated BEFORE this existed. The 31
 * prod findings above were three weeks stale; an event hook would never have touched them.
 *
 * @param {object} prisma
 * @param {{orgId: string}} args
 * @returns {Promise<{closed:number, repos:number}>}
 */
export async function closeFindingsForInactiveRepos(prisma, { orgId }) {
  if (!orgId) return { closed: 0, repos: 0 };
  const inactive = await prisma.sourceRepository.findMany({
    where: { organizationId: orgId, isActive: false },
    select: { id: true },
  });
  if (inactive.length === 0) return { closed: 0, repos: 0 };
  let closed = 0;
  for (const ids of chunk(inactive.map((r) => r.id))) {
    const r = await prisma.appSecFinding.updateMany({
      // Analyst decisions are untouched: FALSE_POSITIVE and ACCEPTED_RISK are deliberate verdicts
      // about the finding itself and survive the repository going away.
      where: { orgId, repositoryId: { in: ids }, status: { in: ['OPEN', 'IN_PROGRESS'] } },
      data: { status: 'CLOSED', fixedAt: new Date() },
    });
    closed += r.count;
  }
  return { closed, repos: inactive.length };
}
