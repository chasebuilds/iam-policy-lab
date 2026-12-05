"""Least-privilege suggestions from CloudTrail-style logs, and a semantic policy diff."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources as ilr

from .evaluator import PolicySet, PrincipalInfo, Request, evaluate
from .matching import action_matches, example_for_pattern, has_wildcard, resource_matches
from .policy import Policy, Statement, parse_policy

# eventSource prefixes that differ from the IAM action prefix, and eventName aliases (small, labeled)
_SOURCE_ALIAS = {"monitoring": "cloudwatch"}
_EVENT_ALIAS = {("lambda", "Invoke"): "InvokeFunction"}


@lru_cache(maxsize=1)
def action_catalog() -> list[str]:
    return json.loads(ilr.files("iam_policy_lab.data").joinpath("actions.json").read_text("utf-8"))["actions"]


@dataclass
class Event:
    action: str
    principal: str
    resources: list[str]
    time: str
    error: str | None


def event_action(source: str, name: str) -> str:
    prefix = source.split(".", 1)[0]
    prefix = _SOURCE_ALIAS.get(prefix, prefix)
    name = re.sub(r"\d{8}$", "", name)  # versioned names such as CreateFunction20150331
    name = _EVENT_ALIAS.get((prefix, name), name)
    return f"{prefix}:{name}"


def parse_events(data) -> list[Event]:
    records = data.get("Records", []) if isinstance(data, dict) else data
    out = []
    for r in records:
        ident = r.get("userIdentity", {}) or {}
        arn = ident.get("arn", "")
        issuer = ((ident.get("sessionContext") or {}).get("sessionIssuer") or {}).get("arn")
        if ident.get("type") == "AssumedRole" and issuer:
            arn = issuer
        res = [x.get("ARN") for x in r.get("resources", []) or [] if x.get("ARN")]
        out.append(Event(event_action(r.get("eventSource", ""), r.get("eventName", "")), arn, res,
                         r.get("eventTime", ""), r.get("errorCode")))
    return out


@dataclass
class LeastPrivilegeResult:
    principal: str
    events: int
    window: tuple[str, str]
    used: list[str]
    denied: list[str]
    unused_patterns: list[dict]
    unused_examples: list[str]
    narrowed: dict
    notes: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"principal": self.principal, "events": self.events, "window": list(self.window), "used": self.used,
                "denied_in_logs": self.denied, "never_used_patterns": self.unused_patterns,
                "allowed_but_unused_examples": self.unused_examples, "narrowed_policy": self.narrowed,
                "notes": self.notes}


def _stmt_covers_event(st: Statement, ev: Event, pol: Policy) -> bool:
    if st.actions is not None and not any(action_matches(a, ev.action) for a in st.actions):
        return False
    if st.not_actions is not None and any(action_matches(a, ev.action) for a in st.not_actions):
        return False
    if not ev.resources:
        return True
    for r in ev.resources:
        if st.resources is not None and any(resource_matches(p, r, None, pol.variables_enabled)
                                            for p in st.resources):
            return True
        if st.not_resources is not None and not any(resource_matches(p, r, None, pol.variables_enabled)
                                                    for p in st.not_resources):
            return True
    return False


def least_privilege(policies: list[Policy], events: list[Event], principal_arn: str | None = None,
                    narrow_resources: bool = False) -> LeastPrivilegeResult:
    if principal_arn:
        events = [e for e in events if e.principal == principal_arn]
    ok_events = [e for e in events if not e.error]
    used = sorted({e.action for e in ok_events}, key=str.lower)
    denied = sorted({e.action for e in events if e.error and "denied" in e.error.lower()}, key=str.lower)
    times = sorted(e.time for e in events if e.time)
    unused_patterns: list[dict] = []
    unused_examples: set[str] = set()
    statements = []
    for pol in policies:
        for st in pol.statements:
            if st.effect == "Deny":
                statements.append(st.to_json())
                continue
            matched = [e for e in ok_events if _stmt_covers_event(st, e, pol)]
            m_actions = sorted({e.action for e in matched}, key=str.lower)
            for pattern in st.actions or []:
                hits = [a for a in m_actions if action_matches(pattern, a)]
                if not hits:
                    unused_patterns.append({"policy": pol.name, "statement": st.label, "pattern": pattern})
                if has_wildcard(pattern):
                    for a in action_catalog():
                        if action_matches(pattern, a) and a not in used:
                            unused_examples.add(a)
                elif pattern not in used and not hits:
                    unused_examples.add(pattern)
            if st.not_actions is not None:
                unused_patterns.append({"policy": pol.name, "statement": st.label,
                                        "pattern": f"NotAction {st.not_actions} (allows everything else)"})
                unused_examples.update(a for a in action_catalog()
                                       if not any(action_matches(p, a) for p in st.not_actions) and a not in used)
            if not m_actions:
                continue
            new = st.to_json()
            new.pop("NotAction", None)
            new["Action"] = m_actions[0] if len(m_actions) == 1 else m_actions
            if narrow_resources and (st.resources == ["*"] or st.not_resources is not None):
                arns = sorted({r for e in matched for r in e.resources})
                if arns and all(e.resources for e in matched):
                    new.pop("NotResource", None)
                    new["Resource"] = arns[0] if len(arns) == 1 else arns
            if "Sid" in new:
                new["Sid"] = re.sub(r"[^A-Za-z0-9]", "", new["Sid"]) + "Narrowed"
            statements.append(new)
    notes = [
        "Logs only show what was used in this window. Rare jobs (quarterly, break-glass) may be missing.",
        "CloudTrail does not log every action (many data events are off by default), so check before "
        "removing anything.",
        "Event names are mapped to IAM actions by name; a few services use different names.",
    ]
    narrowed = {"Version": "2012-10-17", "Statement": statements}
    return LeastPrivilegeResult(principal_arn or "(all principals in the log)", len(events),
                                (times[0] if times else "", times[-1] if times else ""), used, denied,
                                unused_patterns, sorted(unused_examples, key=str.lower), narrowed, notes)


# ---------------------------------------------------------------------------- semantic diff

@dataclass
class DiffResult:
    broader: list[dict]
    narrower: list[dict]
    checked: int
    notes: list[str]

    def to_dict(self) -> dict:
        return {"broader": self.broader, "narrower": self.narrower, "requests_checked": self.checked,
                "notes": self.notes}


def _actions_of(pols: list[Policy]) -> tuple[set[str], set[str]]:
    literal, patterns = set(), set()
    for p in pols:
        for st in p.statements:
            for a in (st.actions or []) + (st.not_actions or []):
                (patterns if has_wildcard(a) else literal).add(a)
    return literal, patterns


def _resources_of(pols: list[Policy]) -> set[str]:
    out = set()
    for p in pols:
        for st in p.statements:
            for r in (st.resources or []) + (st.not_resources or []):
                out.add(example_for_pattern(r, "example") if r != "*" else "*")
                if "${" in r:
                    out.add(re.sub(r"\$\{[^}]*\}", "example-user", r).replace("*", "example"))
    return out


def semantic_diff(old: list[Policy], new: list[Policy], context: dict | None = None,
                  account: str = "111122223333", max_examples: int = 3) -> DiffResult:
    """Compare two identity policies by evaluating concrete requests against both."""
    lit, pats = _actions_of(old + new)
    actions = set(lit)
    for a in action_catalog():
        if any(action_matches(p, a) for p in pats | lit):
            actions.add(a)
    for p in pats:
        if not any(action_matches(p, a) for a in actions):
            actions.add(example_for_pattern(p, "Example"))
    if any(st.not_actions is not None for p in old + new for st in p.statements):
        actions.update(action_catalog())
    resources = _resources_of(old + new)
    services = {a.split(":", 1)[0] for a in actions if ":" in a}
    for svc in services:
        resources.add(f"arn:aws:{svc}:us-east-1:{account}:unlisted-example")
    resources.add("*")
    who = PrincipalInfo(arn=f"arn:aws:iam::{account}:user/example-user", type="user", account=account)
    ctx = context or {}
    a_set = PolicySet(identity=[_as_identity(p) for p in old])
    b_set = PolicySet(identity=[_as_identity(p) for p in new])
    broader: dict[str, list[str]] = {}
    narrower: dict[str, list[str]] = {}
    checked = 0
    for action in sorted(actions, key=str.lower):
        for res in sorted(resources):
            checked += 1
            req = Request(who, action, res, ctx, resource_account=account)
            a_ok = evaluate(req, a_set).allowed
            b_ok = evaluate(req, b_set).allowed
            if b_ok and not a_ok:
                broader.setdefault(action, []).append(res)
            elif a_ok and not b_ok:
                narrower.setdefault(action, []).append(res)

    def pack(d: dict[str, list[str]]) -> list[dict]:
        return [{"action": a, "resources": rs[:max_examples], "more": max(0, len(rs) - max_examples),
                 "example_request": {"action": a, "resource": rs[0]}} for a, rs in sorted(d.items())]

    notes = ["Both inputs are evaluated as identity-based policies for one example user.",
             "Requests are built from the literal actions and resources in both policies, plus a small "
             "built-in action sample for wildcards; it is not the full AWS action list.",
             "Conditions are evaluated against the supplied context only (empty by default)."]
    return DiffResult(pack(broader), pack(narrower), checked, notes)


def _as_identity(p: Policy) -> Policy:
    if p.kind == "identity":
        return p
    return parse_policy(p.to_json(), name=p.name, kind="identity", source=p.source, locator=p.locator)
