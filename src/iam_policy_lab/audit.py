"""Static audit rules over policy documents.

Each rule has an id, a severity, a plain fix, and says whether it is a heuristic.
Rules look at one statement at a time (plus a policy-level mitigation check for MFA).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources as ilr

from .matching import action_matches
from .policy import Issue, Policy, Statement

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    severity: str
    title: str
    fix: str
    heuristic: bool = False


RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("IAM001", "admin-wildcard", "critical", "Allow with Action \"*\" and Resource \"*\" (full admin)",
         "Replace with the specific actions and resource ARNs the principal needs; keep full admin for a "
         "small break-glass role with MFA."),
    Rule("IAM002", "passrole-wildcard", "high", "iam:PassRole allowed on every role",
         "Scope Resource to the exact role ARNs the principal must pass and add an iam:PassedToService "
         "condition."),
    Rule("IAM003", "notaction-allow", "medium", "NotAction used with Allow",
         "List the allowed actions in Action instead. NotAction with Allow grants every action not listed, "
         "including services launched later."),
    Rule("IAM004", "public-principal", "high", "Resource policy allows Principal \"*\" with no Condition",
         "Name the intended accounts, roles or services in Principal, or add conditions such as "
         "aws:PrincipalOrgID or aws:SourceAccount."),
    Rule("IAM005", "missing-mfa", "medium", "Sensitive actions allowed to users without an MFA condition",
         "Add \"Condition\": {\"Bool\": {\"aws:MultiFactorAuthPresent\": \"true\"}} or a Deny-unless-MFA "
         "statement.", heuristic=True),
    Rule("IAM006", "s3-public", "high", "S3 access open to the public, or broad rights to make buckets public",
         "Remove the public grant, keep S3 Block Public Access on, and limit bucket-policy and ACL changes "
         "to named buckets and admins."),
    Rule("IAM007", "kms-decrypt-broad", "medium", "kms:Decrypt allowed on every key without a scoping condition",
         "Scope Resource to key ARNs, or add kms:ViaService / kms:EncryptionContext conditions."),
    Rule("IAM008", "trust-no-external-id", "medium",
         "Cross-account role trust without sts:ExternalId (or aws:PrincipalOrgID)",
         "If a third party assumes this role, require \"sts:ExternalId\" in the trust policy. If the other "
         "account is your own, aws:PrincipalOrgID is the usual guard.", heuristic=True),
    Rule("IAM900", "invalid-policy", "medium", "Policy failed validation",
         "Fix the reported grammar problem; AWS would reject or misread this document."),
]}


@dataclass
class Finding:
    rule_id: str
    severity: str
    message: str
    policy: str
    locator: str
    statement: int | None
    sid: str | None
    line: int | None
    source: str
    heuristic: bool = False
    details: dict = field(default_factory=dict)

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]

    @property
    def key(self) -> tuple[str, str]:
        return (self.rule_id, self.locator)

    def to_dict(self) -> dict:
        r = self.rule
        return {"rule_id": self.rule_id, "rule": r.name, "severity": self.severity, "title": r.title,
                "message": self.message, "fix": r.fix, "heuristic": self.heuristic, "policy": self.policy,
                "locator": self.locator, "statement": self.statement, "sid": self.sid, "line": self.line,
                "source": self.source, "details": self.details}


@lru_cache(maxsize=1)
def _data(name: str) -> dict:
    return json.loads(ilr.files("iam_policy_lab.data").joinpath(name).read_text("utf-8"))


def sensitive_actions() -> list[str]:
    return _data("mfa_sensitive.json")["actions"]


MFA_KEYS = {"aws:multifactorauthpresent", "aws:multifactorauthage"}
S3_RESTRICT_KEYS = {"aws:sourcevpce", "aws:sourcevpc", "aws:sourceip", "aws:principalorgid", "aws:principalaccount",
                    "aws:sourceaccount", "aws:principalarn", "aws:sourcearn", "aws:principalorgpaths",
                    "aws:userid", "aws:username"}
KMS_SCOPE_KEYS = {"kms:viaservice", "kms:calleraccount"}
S3_PUBLIC_CHANGE = ["s3:PutBucketPolicy", "s3:PutBucketAcl", "s3:PutObjectAcl", "s3:DeleteBucketPolicy",
                    "s3:PutBucketPublicAccessBlock", "s3:PutAccountPublicAccessBlock"]
S3_DATA = ["s3:GetObject", "s3:PutObject", "s3:ListBucket", "s3:DeleteObject"]


def covers(st: Statement, action: str) -> bool:
    if st.actions is not None:
        return any(action_matches(a, action) for a in st.actions)
    if st.not_actions is not None:
        return not any(action_matches(a, action) for a in st.not_actions)
    return False


def explicitly_covers(st: Statement, action: str) -> bool:
    """Covered by an Action entry other than the global "*" wildcard."""
    return st.actions is not None and any(a not in ("*", "*:*") and action_matches(a, action) for a in st.actions)


def _cond_keys(st: Statement) -> set[str]:
    return {c.key.lower() for c in st.conditions}


def _all_resources(st: Statement) -> bool:
    if st.not_resources is not None:
        return True
    return st.resources is not None and any(r == "*" for r in st.resources)


def _all_roles(st: Statement) -> bool:
    if _all_resources(st):
        return True
    return any(re.fullmatch(r"arn:[^:]+:iam::[^:]*:role/\*", r) for r in st.resources or [])


def _all_keys(st: Statement) -> bool:
    if _all_resources(st):
        return True
    return any(re.fullmatch(r"arn:[^:]+:kms:[^:]*:[^:]*:key/\*", r) for r in st.resources or [])


def _is_admin_stmt(st: Statement) -> bool:
    return st.effect == "Allow" and st.actions is not None and any(a in ("*", "*:*") for a in st.actions) \
        and _all_resources(st)


def _principal_accounts(st: Statement) -> set[str]:
    out = set()
    if st.principal is None:
        return out
    for v in st.principal.entries.get("AWS", []):
        m = re.fullmatch(r"(\d{12})", v) or re.fullmatch(r"arn:[^:]+:(?:iam|sts)::(\d{12}):.*", v)
        if m:
            out.add(m.group(1))
    return out


def _mfa_mitigated(policy: Policy, action: str) -> bool:
    for st in policy.statements:
        if st.effect != "Deny" or not covers(st, action):
            continue
        for c in st.conditions:
            if c.key.lower() == "aws:multifactorauthpresent" and c.operator.lower().startswith("bool") \
                    and [v.lower() for v in c.values] == ["false"]:
                return True
    return False


def audit_policy(policy: Policy, ctx: dict | None = None, owner_account: str | None = None) -> list[Finding]:
    ctx = ctx or {}
    out: list[Finding] = []

    def add(rule_id: str, st: Statement | None, message: str, severity: str | None = None, **details):
        r = RULES[rule_id]
        out.append(Finding(rule_id, severity or r.severity, message, policy.name, policy.locator,
                           None if st is None else st.index, None if st is None else st.sid,
                           policy.line if st is None else st.line, policy.source, r.heuristic, details))

    for issue in policy.errors:
        out.append(Finding("IAM900", "medium", issue.message, policy.name, policy.locator, None, None,
                           issue.line, policy.source, False, {}))

    kind = policy.kind
    if kind in ("scp", "rcp", "boundary") or ctx.get("boundary_only"):
        return out  # guardrails never grant; broad Allow there is normal
    attached = ctx.get("attached_to")
    user_facing = attached is None or "user" in attached
    is_resource = kind in ("resource", "trust")
    resource_type = ctx.get("resource_type", "")
    resource_arn = ctx.get("resource_arn", "")
    s3_policy = resource_type == "s3" or resource_arn.startswith("arn:aws:s3:::") or (
        is_resource and any(r.startswith("arn:aws:s3:::") for st in policy.statements for r in st.resources or []))

    for st in policy.statements:
        if st.effect != "Allow":
            continue
        admin = _is_admin_stmt(st)
        if admin and not is_resource:
            add("IAM001", st, f"{st.label} allows every action on every resource")
        if not is_resource and not admin and covers(st, "iam:PassRole") and _all_roles(st) and \
                explicitly_covers(st, "iam:PassRole"):
            sev = "medium" if "iam:passedtoservice" in _cond_keys(st) else None
            add("IAM002", st, f"{st.label} lets the principal pass any role to a service", sev)
        if not is_resource and st.not_actions is not None:
            add("IAM003", st, f"{st.label} allows everything except {', '.join(st.not_actions)}",
                "high" if _all_resources(st) else None)
        if is_resource:
            public = (st.principal is not None and st.principal.any) or st.not_principal is not None
            if public and not st.conditions and not s3_policy:
                add("IAM004", st, f"{st.label} grants access to any principal, including anonymous callers",
                    "critical" if kind == "trust" else None)
            if public and s3_policy and any(covers(st, a) for a in S3_DATA) and \
                    not (_cond_keys(st) & S3_RESTRICT_KEYS):
                write = any(covers(st, a) for a in ("s3:PutObject", "s3:DeleteObject"))
                add("IAM006", st, f"{st.label} makes bucket data {'writable' if write else 'readable'} "
                                  "by anyone", "critical" if write else None)
            if kind == "trust" and covers(st, "sts:AssumeRole"):
                foreign = {a for a in _principal_accounts(st) if owner_account and a != owner_account}
                keys = _cond_keys(st)
                if foreign and not ({"sts:externalid", "aws:principalorgid"} & keys):
                    add("IAM008", st, f"{st.label} trusts account(s) {', '.join(sorted(foreign))} without "
                                      "sts:ExternalId (heuristic: only needed when a third party assumes it)",
                        accounts=sorted(foreign))
            continue
        if not admin and st.not_actions is None:
            changes = [a for a in S3_PUBLIC_CHANGE if explicitly_covers(st, a)]
            if changes and _all_resources(st):
                add("IAM006", st, f"{st.label} can change public-access settings on every bucket "
                                  f"({', '.join(changes[:3])})", "medium")
            if explicitly_covers(st, "kms:Decrypt") and _all_keys(st) and not (_cond_keys(st) & KMS_SCOPE_KEYS) \
                    and not any(k.startswith("kms:encryptioncontext") for k in _cond_keys(st)):
                add("IAM007", st, f"{st.label} can decrypt with every KMS key")
        if user_facing and not admin and st.not_actions is None and not (_cond_keys(st) & MFA_KEYS):
            hit = [a for a in sensitive_actions() if covers(st, a) and not _mfa_mitigated(policy, a)]
            if hit:
                add("IAM005", st, f"{st.label} allows sensitive actions ({', '.join(hit[:3])}"
                                  f"{', ...' if len(hit) > 3 else ''}) with no MFA condition (heuristic)",
                    actions=hit)
    return out


def audit_account(model) -> list[Finding]:
    out: list[Finding] = []
    for pol, ctx in model.all_policies():
        out.extend(audit_policy(pol, ctx, owner_account=model.account_id))
    return sort_findings(out)


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(findings, key=lambda f: (-SEVERITY_ORDER.get(f.severity, 0), f.rule_id, f.locator,
                                           f.statement or 0))


def issues_to_findings(issues: list[Issue], policy_name: str, source: str) -> list[Finding]:
    return [Finding("IAM900", "medium", i.message, policy_name, policy_name, None, None, i.line, source)
            for i in issues if i.severity == "error"]
