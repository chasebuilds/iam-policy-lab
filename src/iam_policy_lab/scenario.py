"""Scenario files: a principal, its policies and one or more requests to evaluate."""

from __future__ import annotations

from pathlib import Path

from . import jsonloc
from .account import AccountModel
from .evaluator import Decision, PolicySet, PrincipalInfo, Request, evaluate
from .paths import resolve_ref
from .policy import Policy, PolicyError, load_policy_file, parse_policy


def _policy(ref, kind: str, base: Path, default_name: str) -> Policy:
    if isinstance(ref, str):
        ref = {"file": ref}
    if "file" in ref:
        pol = load_policy_file(resolve_ref(ref["file"], base), kind=kind)
        pol.kind = kind
        return pol
    if "document" in ref:
        return parse_policy(ref["document"], name=ref.get("name", default_name), kind=kind,
                            source=ref.get("name", default_name))
    # an inline policy document without a wrapper
    return parse_policy(ref, name=default_name, kind=kind, source=default_name)


def _levels(raw, kind: str, base: Path) -> list[list[Policy]]:
    if not raw:
        return []
    if all(isinstance(x, list) for x in raw):
        return [[_policy(p, kind, base, f"{kind}-{i}-{j}") for j, p in enumerate(level)]
                for i, level in enumerate(raw)]
    return [[_policy(p, kind, base, f"{kind}-{j}") for j, p in enumerate(raw)]]


def principal_from(raw) -> PrincipalInfo:
    if isinstance(raw, str):
        return PrincipalInfo.from_arn(raw)
    info = PrincipalInfo.from_arn(raw.get("arn", ""), tags=dict(raw.get("tags", {})),
                                  service_linked=bool(raw.get("service_linked", False)))
    if raw.get("role_arn"):
        info.role_arn = raw["role_arn"]
    if raw.get("type"):
        info.type = raw["type"]
    if raw.get("account"):
        info.account = str(raw["account"])
    return info


def build(data: dict, base: Path) -> tuple[PrincipalInfo, PolicySet, list[dict], dict]:
    who = principal_from(data.get("principal", ""))
    ps = PolicySet(
        identity=[_policy(p, "identity", base, f"identity-{i}") for i, p in enumerate(data.get("identity_policies",
                                                                                              []))],
        boundary=_policy(data["permissions_boundary"], "boundary", base, "boundary")
        if data.get("permissions_boundary") else None,
        session=None if data.get("session_policies") is None else
        [_policy(p, "session", base, f"session-{i}") for i, p in enumerate(data["session_policies"])],
        scps=_levels(data.get("scps"), "scp", base),
        rcps=_levels(data.get("rcps"), "rcp", base),
        resource=_policy(data["resource_policy"], data.get("resource_policy_kind", "resource"), base,
                         "resource-policy") if data.get("resource_policy") else None,
    )
    requests = data.get("requests") or ([data["request"]] if data.get("request") else [])
    extra = {"resource_account": data.get("resource_account"),
             "resource_in_management_account": bool(data.get("resource_in_management_account"))}
    return who, ps, requests, extra


def all_policies(ps: PolicySet) -> list[Policy]:
    out = list(ps.identity)
    out += [p for p in (ps.boundary, ps.resource) if p is not None]
    out += list(ps.session or [])
    out += [p for level in ps.scps + ps.rcps for p in level]
    return out


def run_scenario(data: dict, base: Path) -> list[Decision]:
    who, ps, requests, extra = build(data, base)
    errors = [i for p in all_policies(ps) for i in p.errors]
    if errors:
        raise PolicyError("scenario policies have validation errors", errors)
    out = []
    for r in requests:
        req = Request(who, r["action"], r.get("resource", "*"), dict(r.get("context", {})),
                      resource_account=r.get("resource_account", extra["resource_account"]),
                      resource_in_management_account=extra["resource_in_management_account"])
        out.append(evaluate(req, ps))
    return out


def load_scenario(path: Path) -> list[Decision]:
    data = jsonloc.loads(Path(path).read_text(encoding="utf-8-sig"))
    return run_scenario(data, Path(path).parent)


def account_request(model: AccountModel, node: str, action: str, resource: str, context: dict | None = None,
                    resource_account: str | None = None) -> Decision:
    """Evaluate a request for a principal in an account model, picking the resource policy automatically."""
    if node.startswith("arn:"):
        for kind, coll in (("user", model.users), ("role", model.roles)):
            for name, ent in coll.items():
                if ent.arn == node:
                    node = f"{kind}:{name}"
    res_policy = None
    if action.lower().startswith("sts:assumerole"):
        for r in model.roles.values():
            if r.arn == resource:
                res_policy = r.trust
    else:
        for res in model.resources.values():
            if res.policy is not None and (resource == res.arn or resource.startswith(res.arn + "/")):
                res_policy = res.policy
    req = Request(model.principal(node), action, resource, dict(context or {}),
                  resource_account=resource_account or model.account_id)
    return evaluate(req, model.policyset(node, res_policy))


__all__ = ["account_request", "build", "load_scenario", "run_scenario"]
