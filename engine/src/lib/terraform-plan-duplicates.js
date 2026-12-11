/**
 * Drop Terraform findings that Trivy reports twice - once from the source files and once from a
 * plan snapshot.
 *
 * WHAT HAPPENS. Scanning a tree that contains both Terraform source and a cached plan (anything
 * under a `.terraform/` directory) makes Trivy run two scanners over the same infrastructure and
 * emit both sets of results:
 *
 *   Type=terraform                Target=terraform-prod/ct-log-ingester.tf   line=223
 *   Type=terraformplan-snapshot   Target=ct-log-ingester.tf                  line=223
 *
 * Same rule, same resource, same line, two findings. Worse than the double count is the SECOND
 * path: it is relative to the plan's own module root, so it does not resolve from the repository
 * root. Everything downstream that opens the file therefore fails on it - the code-context window,
 * git blame, the "open at line" link, and inline PR comments, which cannot anchor to a file the
 * forge cannot find. Half of a customer's Terraform findings arrive unusable, and their counts are
 * inflated by the same half.
 *
 * MEASURED (Trivy 0.74.0, 2026-09-08): one `trivy config` run over `infra/` returned GCP-0031 for
 * `google_compute_instance.ct_log_ingester` twice, once per scanner type, exactly as above.
 *
 * WHY DROP THE PLAN ONE. The source result is strictly better: same finding, resolvable path, and
 * it points at the code someone edits to fix it. A plan snapshot is a build artifact - usually not
 * even committed - so it can only ever restate what the source already said.
 *
 * CONSERVATIVE. A plan-snapshot finding is dropped ONLY when a source finding with the same rule
 * and line exists. A plan-only finding - which would mean the source scan missed something - is
 * KEPT, because that one is telling us something new.
 */

const PLAN_TYPES = new Set(['terraformplan-snapshot', 'terraformplan-json']);

const isPlan = (f) => PLAN_TYPES.has(f?.evidence?.configType);

/**
 * Do these two paths name the same file? The plan's path is the module-relative TAIL of the
 * source's repo-relative path, so the test is a path-boundary suffix.
 *
 * Comparing bare basenames instead would be wrong in the common case: `main.tf` is the most
 * frequent filename in any Terraform repo, so `infra/moduleA/main.tf` would have masked a plan
 * finding for `moduleB/main.tf` at the same rule and line - dropping a UNIQUE finding. Keeping the
 * module prefix in the comparison is what prevents that.
 */
function sameFile(sourcePath, planPath) {
  const a = String(sourcePath || '');
  const b = String(planPath || '');
  if (!a || !b) return false;
  return a === b || a.endsWith(`/${b}`);
}

/**
 * @param {Array<object>} findings normalized Trivy-config findings
 * @returns {Array<object>} the same list minus plan-snapshot duplicates
 */
export function dropDuplicatePlanFindings(findings) {
  if (!Array.isArray(findings)) return findings;

  const sources = findings.filter((f) => !isPlan(f));

  return findings.filter((f) => {
    if (!isPlan(f)) return true;
    return !sources.some((s) => s.ruleId === f.ruleId && s.line === f.line && sameFile(s.file, f.file));
  });
}
