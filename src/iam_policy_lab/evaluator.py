"""Request evaluation following the documented AWS policy evaluation logic.

Order (IAM User Guide, "How AWS enforcement code logic evaluates requests"):

1. Explicit deny in any applicable policy (RCP, SCP, resource-based, identity-based,
   permissions boundary, session policy) is final.
2. RCPs: every level of the resource owner's organization tree must allow.
3. SCPs: every level of the principal's organization tree must allow.
4. Resource-based policy. Within one account an Allow that names the IAM user, the role
   session, the federated user session, or "*" is final even if identity-based policies,
   the boundary or the session policy would implicitly deny. An Allow that names the role
   ARN (or the IAM user that federated) is still limited by the boundary and session policy.
5. Identity-based policies must allow.
6. Permissions boundary (if any) must allow.
7. Session policy (if passed for a session principal) must allow.

Cross-account requests are allowed only if both sides allow: the principal's account
(identity chain) and the resource account (resource-based policy).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources as ilr

from . import conditions as cond
from . import matching
from .policy import Policy, Principal, Statement

SESSION_TYPES = {"role-session", "federated-user"}


@lru_cache(maxsize=1)
def rcp_service_prefixes() -> frozenset[str]:
    data = json.loads(ilr.files("iam_policy_lab.data").joinpath("rcp_services.json").read_text("utf-8"))
    return frozenset(p.lower() for p in data["prefixes"])


_ASSUMED = re.compile(r"^arn:(?P<part>[^:]+):sts::(?P<acct>\d{12}):assumed-role/(?P<role>[^/]+)/(?P<sess>.+)$")
_FED = re.compile(r"^arn:(?P<part>[^:]+):sts::(?P<acct>\d{12}):federated-user/(?P<name>.+)$")
_IAM = re.compile(r"^arn:(?P<part>[^:]+):iam::(?P<acct>\d{12}):(?P<rtype>user|role|root)(?:/(?P<rest>.*))?$")


@dataclass
class PrincipalInfo:
    arn: str = ""
    type: str = "user"  # user | role-session | federated-user | root | service | anonymous
    account: str | None = None
    role_arn: str | None = None  # role sessions: the role ARN (aws:PrincipalArn)
    source_user_arn: str | None = None  # federated users: the IAM user that federated
    service: str | None = None
    tags: dict[str, str] = field(default_factory=dict)
    service_linked: bool = False

    @classmethod
    def from_arn(cls, arn: str, **kw) -> PrincipalInfo:
        if arn.endswith(".amazonaws.com") and not arn.startswith("arn:"):
            return cls(arn=arn, type="service", service=arn, **kw)
        if arn in ("*", "anonymous"):
            return cls(arn="anonymous", type="anonymous", **kw)
        m = _ASSUMED.match(arn)
        if m:
            kw.setdefault("role_arn", f"arn:{m['part']}:iam::{m['acct']}:role/{m['role']}")
            return cls(arn=arn, type="role-session", account=m["acct"], **kw)
        m = _FED.match(arn)
        if m:
            kw.setdefault("source_user_arn", f"arn:{m['part']}:iam::{m['acct']}:user/{m['name']}")
            return cls(arn=arn, type="federated-user", account=m["acct"], **kw)
        m = _IAM.match(arn)
        if m:
            ptype = {"user": "user", "root": "root", "role": "role-session"}[m["rtype"]]
            if ptype == "role-session":
                # A bare role ARN: treat as a session of that role with a generic session name
                role_arn = arn
                sess = f"arn:{m['part']}:sts::{m['acct']}:assumed-role/{m['rest'].split('/')[-1]}/session"
                kw.setdefault("role_arn", role_arn)
                return cls(arn=sess, type="role-session", account=m["acct"], **kw)
            return cls(arn=arn, type=ptype, account=m["acct"], **kw)
        return cls(arn=arn, **kw)

    @property
    def username(self) -> str | None:
        if self.type == "user":
            return self.arn.rsplit("/", 1)[-1]
        return None

    @property
    def principal_arn(self) -> str:
        return self.role_arn if self.type == "role-session" and self.role_arn else self.arn

    def base_context(self) -> dict:
        ctx: dict = {}
        if self.type == "anonymous":
            return ctx
        ctx["aws:principalarn"] = self.principal_arn
        if self.account:
            ctx["aws:principalaccount"] = self.account
        ptype = {"user": "User", "role-session": "AssumedRole", "federated-user": "FederatedUser",
                 "root": "Account"}.get(self.type)
        if ptype:
            ctx["aws:principaltype"] = ptype
        if self.username:
            ctx["aws:username"] = self.username
        if self.service:
            ctx["aws:principalservicename"] = self.service
        for k, v in self.tags.items():
            ctx[f"aws:principaltag/{k}".lower()] = v
        return ctx


@dataclass
class Request:
    principal: PrincipalInfo
    action: str
    resource: str = "*"
    context: dict = field(default_factory=dict)
    resource_account: str | None = None
    resource_in_management_account: bool = False

    def full_context(self) -> dict:
        ctx = self.principal.base_context()
        if self.resource_account:
            ctx["aws:resourceaccount"] = self.resource_account
        for k, v in self.context.items():
            ctx[k.lower()] = v
        return ctx


@dataclass
class PolicySet:
    identity: list[Policy] = field(default_factory=list)
    boundary: Policy | None = None
    session: list[Policy] | None = None  # None: no session policy passed
    scps: list[list[Policy]] = field(default_factory=list)  # one list per org level
    rcps: list[list[Policy]] = field(default_factory=list)
    resource: Policy | None = None


@dataclass
class StatementHit:
    policy: str
    layer: str
    sid: str
    effect: str
    line: int | None
    principal_kind: str | None = None
    conditions: list[str] = field(default_factory=list)

    def label(self) -> str:
        loc = f", line {self.line}" if self.line else ""
        return f"{self.policy} / {self.sid} ({self.effect}{loc})"

    def to_dict(self) -> dict:
        return {"policy": self.policy, "layer": self.layer, "sid": self.sid, "effect": self.effect,
                "line": self.line, "principal_kind": self.principal_kind, "conditions": self.conditions}


@dataclass
class Step:
    layer: str
    outcome: str  # allow | deny | implicit-deny | pass | skip
    detail: str
    hits: list[StatementHit] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"layer": self.layer, "outcome": self.outcome, "detail": self.detail,
                "statements": [h.to_dict() for h in self.hits]}


@dataclass
class Decision:
    allowed: bool
    reason: str  # allow | explicit-deny | implicit-deny
    layer: str
    steps: list[Step]
    request: Request | None = None

    @property
    def label(self) -> str:
        return "ALLOW" if self.allowed else ("DENY (explicit)" if self.reason == "explicit-deny" else
                                             "DENY (implicit)")

    def to_dict(self) -> dict:
        r = self.request
        return {
            "decision": "allow" if self.allowed else "deny",
            "reason": self.reason,
            "deciding_layer": self.layer,
            "request": None if r is None else {
                "principal": r.principal.arn, "principal_type": r.principal.type, "action": r.action,
                "resource": r.resource, "resource_account": r.resource_account,
                "context": {k: v for k, v in r.context.items()},
            },
            "steps": [s.to_dict() for s in self.steps],
        }

    def explain(self) -> str:
        lines = [f"Decision: {self.label} (decided at: {self.layer})"]
        for i, s in enumerate(self.steps, 1):
            lines.append(f"  {i}. [{s.layer}] {s.outcome}: {s.detail}")
            for h in s.hits:
                lines.append(f"       - {h.label()}")
                for c in h.conditions:
                    lines.append(f"           condition {c}")
        return "\n".join(lines)


# ---------------------------------------------------------------------------- matching

def principal_kind(p: Principal, who: PrincipalInfo) -> str | None:
    """How a Principal block names the requester. None if it does not."""
    if p.any:
        return "wildcard"
    for ptype, values in p.entries.items():
        for v in values:
            if ptype == "Service" and who.type == "service" and v == who.service:
                return "service"
            if ptype == "Federated" and v == who.arn:
                return "exact"
            if ptype != "AWS":
                continue
            if v == who.arn:
                return "exact"
            if who.type == "role-session" and v == who.role_arn:
                return "role"
            if who.type == "federated-user" and v == who.source_user_arn:
                return "federating-user"
            if who.account and (v == who.account or re.fullmatch(rf"arn:[^:]+:iam::{who.account}:root", v)):
                return "account"
    return None


def _action_ok(st: Statement, action: str) -> bool:
    if st.actions is not None:
        return any(matching.action_matches(a, action) for a in st.actions)
    if st.not_actions is not None:
        return not any(matching.action_matches(a, action) for a in st.not_actions)
    return False


def _resource_ok(st: Statement, resource: str, ctx: dict, variables: bool, implicit: bool) -> bool:
    if st.resources is not None:
        return any(matching.resource_matches(r, resource, ctx, variables) for r in st.resources)
    if st.not_resources is not None:
        return not any(matching.resource_matches(r, resource, ctx, variables) for r in st.not_resources)
    return implicit  # trust policies omit Resource: the role itself is the resource


def statement_matches(st: Statement, pol: Policy, req: Request, ctx: dict,
                      layer: str) -> StatementHit | None:
    if not _action_ok(st, req.action):
        return None
    if not _resource_ok(st, req.resource, ctx, pol.variables_enabled, implicit=pol.kind in ("trust", "resource")):
        return None
    pkind = None
    if pol.kind in ("trust", "resource"):
        if st.principal is not None:
            pkind = principal_kind(st.principal, req.principal)
            if pkind is None:
                return None
        elif st.not_principal is not None:
            if principal_kind(st.not_principal, req.principal) is not None:
                return None
            pkind = "notprincipal"
        else:
            return None
    ok, results = cond.evaluate_block(st.conditions, ctx, pol.variables_enabled)
    if not ok:
        return None
    return StatementHit(pol.name, layer, st.label, st.effect, st.line, pkind,
                        [f"{r.operator} {r.detail} -> {'true' if r.ok else 'false'}" for r in results])


def _hits(policies: list[Policy], req: Request, ctx: dict, layer: str, effect: str) -> list[StatementHit]:
    out = []
    for pol in policies:
        for st in pol.statements:
            if st.effect != effect:
                continue
            hit = statement_matches(st, pol, req, ctx, layer)
            if hit:
                out.append(hit)
    return out


_KIND_RANK = {"exact": 4, "service": 4, "wildcard": 4, "notprincipal": 4, "role": 3, "federating-user": 3,
              "account": 1}


def evaluate(req: Request, ps: PolicySet) -> Decision:
    ctx = req.full_context()
    steps: list[Step] = []
    who = req.principal
    service = req.action.split(":", 1)[0].lower()

    def done(allowed: bool, reason: str, layer: str) -> Decision:
        return Decision(allowed, reason, layer, steps, req)

    # Which layers apply
    rcp_applies = bool(ps.rcps)
    rcp_note = ""
    if rcp_applies and service not in rcp_service_prefixes():
        rcp_applies, rcp_note = False, f"RCPs do not apply to {service}: actions"
    elif rcp_applies and who.service_linked:
        rcp_applies, rcp_note = False, "RCPs do not apply to service-linked roles"
    elif rcp_applies and req.resource_in_management_account:
        rcp_applies, rcp_note = False, "RCPs do not affect resources in the management account"
    scp_applies = bool(ps.scps) and who.type not in ("service", "anonymous")
    session_applies = who.type in SESSION_TYPES and ps.session is not None
    identity_layers = [("identity", ps.identity)]
    if ps.boundary is not None:
        identity_layers.append(("boundary", [ps.boundary]))
    if session_applies:
        identity_layers.append(("session", ps.session or []))

    # 1. explicit deny everywhere
    deny_sources: list[tuple[str, list[Policy]]] = []
    if rcp_applies:
        deny_sources.append(("RCP", [p for level in ps.rcps for p in level]))
    if scp_applies:
        deny_sources.append(("SCP", [p for level in ps.scps for p in level]))
    if ps.resource is not None:
        deny_sources.append(("resource", [ps.resource]))
    deny_sources.extend(identity_layers)
    denies = [h for layer, pols in deny_sources for h in _hits(pols, req, ctx, layer, "Deny")]
    if denies:
        steps.append(Step("deny check", "deny", "an explicit Deny matched; explicit deny always wins", denies))
        return done(False, "explicit-deny", denies[0].layer)
    steps.append(Step("deny check", "pass", f"no Deny statement matched in {len(deny_sources)} layer(s)"))

    # 2. RCPs
    if ps.rcps and not rcp_applies:
        steps.append(Step("RCP", "skip", rcp_note))
    elif rcp_applies:
        for i, level in enumerate(ps.rcps):
            allows = _hits(level, req, ctx, "RCP", "Allow")
            if not allows:
                steps.append(Step("RCP", "implicit-deny", f"no RCP Allow at organization level {i + 1}"))
                return done(False, "implicit-deny", "RCP")
        steps.append(Step("RCP", "pass", f"every one of {len(ps.rcps)} RCP level(s) allows"))

    # 3. SCPs
    if scp_applies:
        for i, level in enumerate(ps.scps):
            allows = _hits(level, req, ctx, "SCP", "Allow")
            if not allows:
                steps.append(Step("SCP", "implicit-deny", f"no SCP Allow at organization level {i + 1}"))
                return done(False, "implicit-deny", "SCP")
        steps.append(Step("SCP", "pass", f"every one of {len(ps.scps)} SCP level(s) allows"))

    # identity chain
    if who.type == "root":
        id_hits: list[StatementHit] = []
        identity_ok = True
    else:
        id_hits = _hits(ps.identity, req, ctx, "identity", "Allow")
        identity_ok = bool(id_hits)
    boundary_hits = _hits([ps.boundary], req, ctx, "boundary", "Allow") if ps.boundary is not None else []
    boundary_ok = None if ps.boundary is None else bool(boundary_hits)
    session_hits = _hits(ps.session or [], req, ctx, "session", "Allow") if session_applies else []
    session_ok = None if not session_applies else bool(session_hits)

    res_hits = _hits([ps.resource], req, ctx, "resource", "Allow") if ps.resource is not None else []
    res_kind = max((h.principal_kind or "account" for h in res_hits), key=lambda k: _KIND_RANK.get(k, 0),
                   default=None)

    cross = bool(req.resource_account and who.account and req.resource_account != who.account)
    action_l = req.action.lower()
    needs_resource_policy = action_l.startswith("sts:assumerole")
    kms_default = action_l.startswith("kms:") and ps.resource is None and not cross
    if kms_default:
        res_kind, res_hits = "account", []

    def resource_step():
        if kms_default:
            steps.append(Step("resource", "pass", "no key policy supplied; assuming the default key policy that "
                                                  "delegates to the account's IAM policies"))
        elif ps.resource is None:
            steps.append(Step("resource", "skip", "no resource-based policy supplied"))
        elif res_hits:
            steps.append(Step("resource", "allow" if res_kind != "account" else "pass",
                              f"resource-based Allow names the principal as: {res_kind}", res_hits))
        else:
            steps.append(Step("resource", "pass", "resource-based policy has no matching Allow"))

    def chain_steps() -> tuple[bool, str]:
        if who.type == "root":
            steps.append(Step("identity", "allow", "account root user: identity policies are not needed"))
        elif identity_ok:
            steps.append(Step("identity", "allow", "identity-based policy allows", id_hits))
        else:
            steps.append(Step("identity", "implicit-deny", "no identity-based Allow matched"))
            return False, "identity"
        if boundary_ok is not None:
            if boundary_ok:
                steps.append(Step("boundary", "allow", "permissions boundary allows", boundary_hits))
            else:
                steps.append(Step("boundary", "implicit-deny", "permissions boundary does not allow the action"))
                return False, "boundary"
        if session_ok is not None:
            if session_ok:
                steps.append(Step("session", "allow", "session policy allows", session_hits))
            else:
                steps.append(Step("session", "implicit-deny", "session policy does not allow the action"))
                return False, "session"
        return True, "identity"

    if who.type in ("service", "anonymous"):
        resource_step()
        if res_kind in ("service", "wildcard", "notprincipal", "exact"):
            return done(True, "allow", "resource")
        steps.append(Step("result", "implicit-deny", f"a {who.type} principal needs a resource-based Allow"))
        return done(False, "implicit-deny", "resource")

    if cross:
        steps.append(Step("cross-account", "pass", f"principal account {who.account} differs from resource "
                                                   f"account {req.resource_account}: both sides must allow"))
        resource_step()
        if not res_hits and not kms_default:
            steps.append(Step("resource", "implicit-deny", "the resource account has no Allow for this principal"))
            ok, _ = chain_steps()
            return done(False, "implicit-deny", "resource")
        ok, layer = chain_steps()
        return done(ok, "allow" if ok else "implicit-deny", layer)

    # same account
    resource_step()
    if res_kind in ("exact", "wildcard", "notprincipal", "service"):
        steps.append(Step("result", "allow", "a same-account resource-based Allow that names this principal (or "
                                             "\"*\") is final; implicit denies elsewhere do not limit it"))
        return done(True, "allow", "resource")
    if res_kind in ("role", "federating-user"):
        limited = [("boundary", boundary_ok), ("session", session_ok)]
        for name, ok in limited:
            if ok is False:
                steps.append(Step(name, "implicit-deny", f"the resource policy names the {res_kind.replace('-', ' ')} "
                                                         f"ARN, which the {name} policy still limits"))
                return done(False, "implicit-deny", name)
        steps.append(Step("result", "allow", f"resource policy names the {res_kind.replace('-', ' ')} ARN and no "
                                             "boundary or session policy blocks it"))
        return done(True, "allow", "resource")
    if needs_resource_policy and not res_hits:
        steps.append(Step("resource", "implicit-deny", "sts:AssumeRole needs the role trust policy to allow "
                                                       "the principal"))
        return done(False, "implicit-deny", "resource")
    ok, layer = chain_steps()
    return done(ok, "allow" if ok else "implicit-deny", layer)


def is_allowed(req: Request, ps: PolicySet) -> bool:
    return evaluate(req, ps).allowed
