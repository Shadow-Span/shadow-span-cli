/**
 * Corrections for checks that Trivy cannot evaluate on CloudFormation, and therefore reports as
 * FAILED no matter what the template says.
 *
 * WHY THIS EXISTS. Trivy's misconfiguration checks run against an internal model that each parser
 * populates. Where the CloudFormation parser leaves a field unset that the Terraform parser fills,
 * the check sees "absent" and fails — permanently, for every user, with no template edit that can
 * satisfy it. That is the worst failure mode a security scanner has: not a missed finding, but a
 * finding the user cannot ever clear, which teaches them to stop reading the output.
 *
 * MEASURED, NOT INFERRED (Trivy 0.74.0, 2026-09-08). AWS-0015 "CloudTrail should use Customer
 * managed keys to encrypt the logs" fires on `AWS::CloudTrail::Trail` even when `KMSKeyId` is set:
 *
 *   KMSKeyId: !GetAtt TrailKey.Arn                                  -> AWS-0015 FAILS
 *   KMSKeyId: !Ref TrailKey                                         -> AWS-0015 FAILS
 *   KMSKeyId: arn:aws:kms:us-east-1:1111...:key/abcd-1234 (literal) -> AWS-0015 FAILS
 *
 * The literal case is what rules out intrinsic-function resolution as the cause: the adapter does
 * not read the property at all. The identical configuration in Terraform (`kms_key_id` on
 * `aws_cloudtrail`) PASSES, which is what isolates it to the CloudFormation adapter rather than the
 * check's logic. Our own infra/aws-base/org-stackset/shadowspan-cis-monitoring.yaml — a template
 * CUSTOMERS deploy into their AWS organisation — is encrypted with a rotating CMK and was being
 * reported HIGH for the absence of the thing it has.
 *
 * CONSERVATIVE BY CONSTRUCTION. The correction only drops the finding when the template PROVES the
 * property is set: the file must declare at least one CloudTrail resource, and EVERY one of them
 * must carry a non-empty KMSKeyId. A template with two trails where one is unencrypted keeps the
 * finding, because that finding is then true. A file we cannot parse keeps the finding. Silently
 * suppressing a real finding is strictly worse than the false positive this removes, so every path
 * that is not a proof falls through to "report it".
 *
 * REMOVE THIS when the upstream adapter populates the field — re-run the three cases above against
 * the new Trivy and delete the entry if they pass on their own.
 */

/** Trivy ids for "CloudTrail logs are not encrypted with a customer-managed key". */
export const CLOUDTRAIL_KMS_CHECK_IDS = new Set(['AWS-0015', 'AVD-AWS-0015']);

// `!If` / `Fn::If` / an explicit AWS::NoValue anywhere in the value means the key is optional.
const CONDITIONAL_RE = /(^|[\s[{,])(?:!If\b|["']?Fn::If["']?\s*:)|AWS::NoValue/;

const TRAIL_TYPE_RE = /^\s*(?:"?Type"?)\s*:\s*['"]?AWS::CloudTrail::Trail['"]?/;

/** Indentation width of a line, or -1 for blank/comment lines (which never close a block). */
function indentOf(line) {
  if (!line.trim() || /^\s*#/.test(line)) return -1;
  return line.length - line.trimStart().length;
}

/**
 * Is this KMSKeyId value non-empty? Handles both the same-line form (`KMSKeyId: !Ref K`) and the
 * nested form, where the value sits on following, more-indented lines:
 *     KMSKeyId:
 *       Fn::GetAtt: [TrailKey, Arn]
 */
function keyValueIsPresent(lines, i, keyIndent) {
  const sameLine = lines[i].slice(lines[i].indexOf(':') + 1).trim().replace(/,\s*$/, '');
  // A CONDITIONAL value is not proof. `KMSKeyId: !If [UseCmk, !Ref K, !Ref 'AWS::NoValue']`
  // deploys WITHOUT a key on the false branch, so treating the property's presence as encryption
  // would hide a genuinely unencrypted trail. We cannot evaluate the condition, so we decline to
  // call it proven and the finding stands.
  if (CONDITIONAL_RE.test(sameLine)) return false;
  if (sameLine && sameLine !== "''" && sameLine !== '""' && sameLine !== 'null' && sameLine !== '~') return true;
  // Nested form: the value sits on the following, more-indented lines. Collect that block and
  // apply the same conditional test to it, or `KMSKeyId:\n  Fn::If: [...]` would slip past the
  // same-line check above.
  const nested = [];
  for (let j = i + 1; j < lines.length; j += 1) {
    const ind = indentOf(lines[j]);
    if (ind === -1) continue;
    if (ind <= keyIndent) break;
    nested.push(lines[j]);
  }
  if (!nested.length) return false;
  return !CONDITIONAL_RE.test(nested.join('\n'));
}

/**
 * True only if the text declares >= 1 AWS::CloudTrail::Trail and every one sets a non-empty
 * KMSKeyId. Works on YAML and JSON templates without a YAML parser — CloudFormation's `!GetAtt`
 * style tags are not standard YAML and would need a custom schema, and the CLI stays dependency
 * -light. The scan is textual and block-scoped, the same trade-off `finalStageImage` makes.
 *
 * @param {string} text raw template contents
 * @returns {boolean}
 */
export function everyTrailSetsKmsKey(text) {
  const raw = String(text || '');

  // A JSON template can be parsed exactly, so do that rather than scan it — in JSON the whole
  // Properties object may sit on one line, which no line-oriented scan can read.
  const trimmed = raw.trim();
  if (trimmed.startsWith('{')) {
    try {
      const doc = JSON.parse(trimmed);
      const resources = Object.values(doc?.Resources || {});
      const found = resources.filter((r) => r?.Type === 'AWS::CloudTrail::Trail');
      if (!found.length) return false;
      return found.every((r) => {
        const v = r?.Properties?.KMSKeyId;
        if (v == null) return false;
        if (typeof v === 'string') return v.trim() !== '' && !CONDITIONAL_RE.test(v);
        if (typeof v !== 'object' || !Object.keys(v).length) return false;
        // Same rule as the YAML path: a conditional value is not proof of a key.
        return !CONDITIONAL_RE.test(JSON.stringify(v));
      });
    } catch { return false; } // unparseable -> not a proof -> keep the finding
  }

  const lines = raw.split('\n');
  let trails = 0;

  for (let i = 0; i < lines.length; i += 1) {
    if (!TRAIL_TYPE_RE.test(lines[i])) continue;
    trails += 1;
    const typeIndent = indentOf(lines[i]);

    // The resource block is everything at or deeper than the Type line's indentation, plus the
    // sibling property keys around it. Walk out to the enclosing resource body: start at the first
    // line above with a SMALLER indent (the resource's logical id), then run to the next line at
    // that same indent or shallower.
    let start = i;
    while (start > 0 && (indentOf(lines[start]) === -1 || indentOf(lines[start]) >= typeIndent)) start -= 1;
    const bodyIndent = indentOf(lines[start]);
    let end = i + 1;
    while (end < lines.length) {
      const ind = indentOf(lines[end]);
      if (ind !== -1 && ind <= bodyIndent) break;
      end += 1;
    }

    let found = false;
    for (let j = start; j < end; j += 1) {
      const m = /^\s*(?:"?KMSKeyId"?)\s*:/.exec(lines[j]);
      if (!m) continue;
      if (keyValueIsPresent(lines, j, indentOf(lines[j]))) { found = true; }
      break;
    }
    if (!found) return false; // this trail is genuinely unencrypted — keep the finding
  }

  return trails > 0;
}
