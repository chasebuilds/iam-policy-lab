# iam-policy-lab

An offline AWS IAM policy evaluator, auditor and privilege-escalation path finder. It reads JSON files and nothing else: it never calls AWS, never needs credentials, and never reads `~/.aws`. The runtime uses only the Python standard library.

![Overview of the HTML report](docs/report-overview.png)

What it does:

- **Parses and validates** policies with its own JSON reader, so every error and warning has a line number. Unknown condition operators get a "did you mean" hint. Duplicate keys and Sids are flagged.
- **Evaluates requests** the way the AWS docs describe and explains each decision step by step:
  - default deny, and an explicit deny anywhere wins;
  - identity and resource-based policies, including same-account and cross-account rules;
  - permissions boundaries, session policies, SCP levels and RCP levels.
  - Matching covers wildcards in actions and ARNs, `NotAction`/`NotResource`/`NotPrincipal` and policy variables (`${aws:username}`, `${aws:PrincipalTag/team, 'default'}`, `${*}`).
  - Conditions cover every operator family, plus the `IfExists`, `ForAllValues:` and `ForAnyValue:` forms and `Null`.
- **Audits** policies against eight rules. Each rule has an id, a severity and a fix. The two heuristic rules are labeled as heuristic.
- **Finds privilege-escalation paths** over a data-file model of 20 publicly documented techniques. Every edge is checked with the evaluator, so denies, boundaries, SCPs and trust policies all count.
- **Suggests least privilege** from CloudTrail-style logs: used actions, unused grants and a narrowed policy.
- **Diffs two policies semantically**, showing which requests became allowed or denied, with an example request for each.
- **Writes reports** as text, JSON, SARIF 2.1.0, or a self-contained HTML page. The HTML page has no external requests, light and dark themes, an escalation graph and an "is this request allowed?" view.

## Install

```
python -m pip install -e ".[dev]"
```

Python 3.11 or newer. No runtime dependencies. The dev extra adds pytest and ruff.

## Usage

```
iam-policy-lab validate examples/policies/*.json
iam-policy-lab simulate examples/scenario.json
iam-policy-lab simulate --policy examples/policies/deployer.json --principal arn:aws:iam::111122223333:user/dev \
    --action iam:PassRole --resource arn:aws:iam::111122223333:role/app --context aws:MultiFactorAuthPresent=true
iam-policy-lab audit examples/policies/*.json --format sarif -o out/iam.sarif --fail-on high
iam-policy-lab audit examples/synthetic/account.json --format html -o out/report.html
iam-policy-lab escalate examples/synthetic/account.json
iam-policy-lab least-privilege --logs examples/synthetic/cloudtrail.json --account examples/synthetic/account.json \
    --principal role:reporting-01 --narrow-resources
iam-policy-lab diff examples/diff/old.json examples/diff/new.json
iam-policy-lab generate --seed 2 -o out/synthetic
python scripts/run_eval.py
```

`python -m iam_policy_lab ...` works the same way.

Exit codes:

| Code | Meaning |
|---:|---|
| 0 | OK |
| 1 | `--fail-on` threshold hit, or `validate` found errors |
| 2 | Bad input (unreadable file, JSON syntax error, invalid scenario) |
| 3 | `simulate` returned at least one deny |

Example `simulate` output:

```
arn:aws:sts::111122223333:assumed-role/app-role/run-42 -> iam:CreateUser on arn:aws:iam::111122223333:user/new-user
Decision: DENY (implicit) (decided at: boundary)
  1. [deny check] pass: no Deny statement matched in 3 layer(s)
  2. [SCP] pass: every one of 2 SCP level(s) allows
  3. [resource] skip: no resource-based policy supplied
  4. [identity] allow: identity-based policy allows
       - app-permissions / statement 1 (Allow, line 8)
  5. [boundary] implicit-deny: permissions boundary does not allow the action
```

## Input formats

**Policy files** are plain IAM JSON documents. The kind (identity, resource, trust, boundary, session, scp, rcp) is guessed from the content, or set with `--kind`.

**Scenario files** (`simulate`), see [examples/scenario.json](examples/scenario.json):

| Key | Contents |
|---|---|
| `principal` | ARN string, or `{arn, tags, service_linked}` |
| `identity_policies`, `session_policies` | Lists of policies |
| `permissions_boundary`, `resource_policy` | One policy each. Set `resource_policy_kind` to `trust` for a role trust policy. |
| `scps`, `rcps` | A list of levels, each a list of policies. A flat list is treated as one level. |
| `resource_account`, `resource_in_management_account` | Where the resource lives |
| `request` or `requests` | `{action, resource, context}` |

A policy entry is a file path (relative to the scenario), `{"file": ...}`, or `{"name": ..., "document": {...}}`.

**Account models** (`audit`, `escalate`, `report`) are one JSON file. It holds `account_id`, `managed` policies (with optional `other_versions`), `groups`, `users`, `roles` (with `trust`), `resources` (with resource policies) and `organization.scp_levels` / `rcp_levels`. [examples/synthetic/account.json](examples/synthetic/account.json) is a complete example produced by `generate`.

## Audit rules

| Id | Severity | Rule |
|---|---|---|
| IAM001 | critical | Allow with `Action: "*"` and `Resource: "*"` |
| IAM002 | high | `iam:PassRole` on every role |
| IAM003 | medium/high | `NotAction` used with Allow |
| IAM004 | high | Resource policy allows `Principal: "*"` with no condition |
| IAM005 | medium | Sensitive actions allowed to users without an MFA condition (heuristic) |
| IAM006 | high/critical | S3 open to the public, or broad rights to make buckets public |
| IAM007 | medium | `kms:Decrypt` on every key without a scoping condition |
| IAM008 | medium | Cross-account trust without `sts:ExternalId` (heuristic) |
| IAM900 | medium | Policy grammar errors from the validator |

## Escalation model

`src/iam_policy_lab/data/escalation_model.json` is a **model**, not a complete list. It encodes methods 1 to 18, 20 and 21 from the Rhino Security Labs article listed under Sources. It adds one base edge, AR00 (assume a role whose trust policy allows you).

- Method 19 (`codestar:CreateProjectFromTemplate`) is listed as not modeled.
- Each technique says which actions it needs and on which resource. The finder asks the evaluator whether each one is allowed, with identity policies, boundaries, SCPs, resource and trust policies all applied.
- Paths are shortest-first, up to four hops.
- By default the request context has `aws:SecureTransport=true` and no MFA, so MFA-guarded paths drop out.

![Escalation graph](docs/report-paths.png)

## Evaluation

> **The data is synthetic, and one author wrote both the generator and the auditor.** The numbers below show that the code finds what the generator planted. They do not show how it does on real accounts. The generated accounts use the AWS documentation placeholder account ids 111122223333 and 444455556666.

`generate` builds an account from a seed. The account has a baseline (admin, boundary, read-only and logging policies, filler users and roles), safe lookalike decoys, seeded misconfigurations for each rule and seeded escalation starts for each technique. It also writes `truth.json` (expected findings and first hops) and synthetic CloudTrail records. `--hardened` writes the same shape with the misconfigurations and paths fixed. The only planned finding left in a hardened account is the intended break-glass admin policy.

`python scripts/run_eval.py` (seeds 1, 2, 3):

| Rule | TP | FP | FN | Precision | Recall |
|---|---:|---:|---:|---:|---:|
| IAM001 admin-wildcard | 25 | 0 | 0 | 100% | 100% |
| IAM002 passrole-wildcard | 5 | 0 | 0 | 100% | 100% |
| IAM003 notaction-allow | 4 | 0 | 0 | 100% | 100% |
| IAM004 public-principal | 6 | 0 | 0 | 100% | 100% |
| IAM005 missing-mfa (heuristic) | 63 | 4 | 0 | 94% | 100% |
| IAM006 s3-public | 5 | 0 | 0 | 100% | 100% |
| IAM007 kms-decrypt-broad | 6 | 0 | 0 | 100% | 100% |
| IAM008 trust-no-external-id (heuristic) | 4 | 0 | 0 | 100% | 100% |

Escalation techniques: all 21 (PE01 to PE18, PE20, PE21, AR00) score 100% precision and recall, with 3 to 6 true positives each across the three seeds.

Hardened accounts (3 seeds): 7 findings against 3 expected, 0 escalation paths. All 4 extra findings are IAM005. The decoy users have `s3:*` on their own bucket, which includes `s3:DeleteBucket` and `s3:PutBucketPolicy`, so the MFA heuristic flags them. That is a real limitation of the heuristic, so the false positives are left in the numbers.

### Conformance set

[conformance/cases.json](conformance/cases.json) holds 78 cases taken from examples and tables in the AWS documentation pages listed under Sources. They cover condition operators, multivalued keys, IfExists, Null, variables, the deny/allow flow, boundaries, cross-account access, NotAction and RCPs. All 78 pass.

One case is marked `known_disagreement`. On the multivalued-context-keys page, the example table marks `ForAllValues:StringNotLike` with a value matching `sportsou/*` as a match. The same page defines the operator as "none of the values can match". This tool follows the written definition. The question is unresolved.

## Limits

- It does not model every service-specific condition key, every resource-type nuance, or the full AWS action list. `data/actions.json` is a sample of about 130 actions, used only for examples and least-privilege expansion.
- It does not model:
  - SCPs not applying to the management account or to service-linked roles;
  - ACLs, VPC endpoint policies, S3 Block Public Access or access points;
  - the KMS grant system;
  - `aws:SourceArn`/`aws:SourceAccount` semantics beyond plain string matching.
- Same-account resource policies follow the evaluation-logic page:
  - a grant naming the exact user or session is enough on its own;
  - a grant naming the role is still limited by the boundary and the session policies;
  - a grant naming the account delegates to identity policies.
  - S3 and KMS have service-specific extra rules. Only the KMS "key policy must allow" default is approximated.
- IAM005 and IAM008 are heuristics. The MFA-sensitive action list in `data/mfa_sensitive.json` is a judgment call, not an AWS list.
- The escalation finder checks only the techniques in its model. A clean result means "none of these 21 paths", not "no escalation possible".
- Least privilege works only from the logs you give it. Actions that are rare but needed will show as unused.

## Development

```
python -m pip install -e ".[dev]"
python -m ruff check .
python -m pytest -q
```

Tests write only to pytest's `tmp_path`. CI runs ruff and pytest on Ubuntu and Windows with Python 3.11 and 3.14.

## Sources

These are the pages read while building the evaluator, the conformance set and the escalation model.

- AWS IAM User Guide:
  - [Policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
  - [Determining whether a request is allowed or denied within an account](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic_policy-eval-denyallow.html)
  - [Cross-account policy evaluation logic](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic-cross-account.html)
  - [Permissions boundaries](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
  - [Condition operators](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_condition_operators.html)
  - [Single-valued vs. multivalued context keys](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_condition-single-vs-multi-valued-context-keys.html)
  - [Policy variables](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_variables.html)
  - [Action](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_action.html), [NotAction](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_notaction.html), [Resource](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_resource.html), [Principal](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_elements_principal.html)
  - [Third-party access with an external ID](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles_common-scenarios_third-party.html)
- AWS Organizations:
  - [Resource control policies](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps.html)
  - [RCP syntax](https://docs.aws.amazon.com/organizations/latest/userguide/orgs_manage_policies_rcps_syntax.html)
- SARIF:
  - [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
  - [the SARIF 2.1.0 JSON schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json)
- Escalation techniques: Rhino Security Labs, [AWS IAM privilege escalation methods and mitigation](https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/)

## Related projects

- [k8s-posture](https://github.com/chasebuilds/k8s-posture): offline Kubernetes manifest auditor with PSS, RBAC escalation paths and NetworkPolicy reachability.
- [tf-plan-lint](https://github.com/chasebuilds/tf-plan-lint): offline Terraform plan JSON security and change-risk auditor
- [mfa-audit](https://github.com/chasebuilds/mfa-audit): offline identity export auditor for MFA coverage and conditional access gaps
- [s3-policy-lint](https://github.com/chasebuilds/s3-policy-lint): offline S3 bucket exposure auditor

## License

MIT. See [LICENSE](LICENSE).
