"""Privilege-escalation path finder over an offline account model.

Edges come from data/escalation_model.json, a small model of publicly documented
techniques. Whether an edge exists is decided by the evaluator, so explicit denies,
permissions boundaries, SCPs and trust policies are all respected.
"""

from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources as ilr

from .account import AccountModel
from .audit import _is_admin_stmt
from .evaluator import PolicySet, PrincipalInfo, Request, evaluate
from .policy import Policy, parse_policy

ADMIN = "ADMIN"
ADMIN_PROBES = ["iam:CreateUser", "iam:PutRolePolicy", "ec2:RunInstances", "s3:GetObject", "lambda:CreateFunction",
                "kms:Decrypt"]
_PROBE_SUFFIX = {"lambda": "function:escalation-probe", "ec2": "instance/escalation-probe",
                 "glue": "devEndpoint/escalation-probe", "cloudformation": "stack/escalation-probe/1",
                 "datapipeline": "pipeline/escalation-probe"}


@lru_cache(maxsize=1)
def load_model() -> dict:
    return json.loads(ilr.files("iam_policy_lab.data").joinpath("escalation_model.json").read_text("utf-8"))


def techniques() -> dict[str, dict]:
    return {t["id"]: t for t in load_model()["techniques"]}


@dataclass(frozen=True)
class Edge:
    src: str
    technique: str
    dst: str
    detail: str

    def to_dict(self) -> dict:
        t = techniques()[self.technique]
        return {"from": self.src, "technique": self.technique, "name": t["name"], "source_ref": t["source_ref"],
                "to": self.dst, "detail": self.detail}


@dataclass
class EscalationPath:
    start: str
    edges: list[Edge]

    @property
    def first_technique(self) -> str:
        return self.edges[0].technique

    def to_dict(self) -> dict:
        return {"start": self.start, "length": len(self.edges), "hops": [e.to_dict() for e in self.edges]}

    def describe(self) -> str:
        parts = [self.start]
        for e in self.edges:
            parts.append(f"--[{e.technique}]--> {e.dst}")
        return " ".join(parts)


@dataclass
class EscalationResult:
    admins: list[str]
    paths: list[EscalationPath]
    edges: list[Edge]
    first_hops: set[tuple[str, str]] = field(default_factory=set)

    def to_dict(self) -> dict:
        return {"model": load_model()["label"], "admins": self.admins, "paths": [p.to_dict() for p in self.paths],
                "edges": [e.to_dict() for e in self.edges],
                "first_hops": sorted([list(x) for x in self.first_hops])}


class Finder:
    def __init__(self, model: AccountModel, context: dict | None = None):
        self.m = model
        # Default request context: TLS on, no MFA (an attacker holding plain access keys)
        self.ctx = {"aws:SecureTransport": "true"}
        self.ctx.update(context or {})
        self._cache: dict = {}
        self._edges: dict[str, list[Edge]] = {}
        self._admin: dict[str, bool] = {}

    # -------------------------------------------------------------- evaluation helpers
    def can(self, node: str, action: str, resource: str, resource_policy: Policy | None = None,
            extra: dict | None = None) -> bool:
        key = (node, action, resource, resource_policy.locator if resource_policy else None,
               tuple(sorted((extra or {}).items())))
        if key not in self._cache:
            ctx = dict(self.ctx)
            ctx.update(extra or {})
            req = Request(self.m.principal(node), action, resource, ctx, resource_account=self.m.account_id)
            self._cache[key] = evaluate(req, self.m.policyset(node, resource_policy)).allowed
        return self._cache[key]

    def is_admin(self, node: str) -> bool:
        if node == ADMIN:
            return True
        if node not in self._admin:
            self._admin[node] = all(self.can(node, a, "*") for a in ADMIN_PROBES)
        return self._admin[node]

    def trust_allows_service(self, role: str, service: str) -> bool:
        r = self.m.roles[role]
        req = Request(PrincipalInfo(arn=service, type="service", service=service), "sts:AssumeRole", r.arn)
        return evaluate(req, PolicySet(resource=r.trust)).allowed

    def can_assume(self, node: str, role: str) -> bool:
        r = self.m.roles[role]
        return self.can(node, "sts:AssumeRole", r.arn, r.trust)

    def _probe(self, action: str) -> str:
        svc = action.split(":", 1)[0]
        suffix = _PROBE_SUFFIX.get(svc)
        return f"arn:{self.m.partition}:{svc}:us-east-1:{self.m.account_id}:{suffix}" if suffix else "*"

    def _attached_managed(self, node: str) -> list[str]:
        kind, name = node.split(":", 1)
        if kind == "user":
            u = self.m.users[name]
            names = list(u.managed)
            for g in u.groups:
                names += self.m.groups[g].managed
            return names
        if kind == "role":
            return list(self.m.roles[name].managed)
        return []

    # -------------------------------------------------------------- edges
    def edges(self, node: str) -> list[Edge]:
        if node in self._edges:
            return self._edges[node]
        out: list[Edge] = []
        kind, name = node.split(":", 1)
        if kind == "group":
            self._edges[node] = out
            return out
        me = self.m.node_arn(node)
        for t in techniques().values():
            tk = t["kind"]
            if tk == "self_attach" and kind == "user":
                if self.can(node, t["requires"][0], me):
                    out.append(Edge(node, t["id"], ADMIN, f"{t['requires'][0]} on own user"))
            elif tk == "group_attach" and kind == "user":
                for g in self.m.users[name].groups:
                    if self.can(node, t["requires"][0], self.m.groups[g].arn):
                        out.append(Edge(node, t["id"], ADMIN, f"{t['requires'][0]} on own group {g}"))
            elif tk == "group_join" and kind == "user":
                for g in self.m.groups:
                    if g not in self.m.users[name].groups and self.can(node, "iam:AddUserToGroup",
                                                                         self.m.groups[g].arn):
                        out.append(Edge(node, t["id"], f"group:{g}", f"iam:AddUserToGroup on {g}"))
            elif tk == "user_takeover":
                for u in self.m.users.values():
                    if f"user:{u.name}" == node:
                        continue
                    if "target_console" in t and u.console != t["target_console"]:
                        continue
                    if self.can(node, t["requires"][0], u.arn):
                        out.append(Edge(node, t["id"], f"user:{u.name}", f"{t['requires'][0]} on {u.name}"))
            elif tk == "policy_version":
                for mname in self._attached_managed(node):
                    mp = self.m.managed.get(mname)
                    if mp and self.can(node, "iam:CreatePolicyVersion", mp.arn):
                        out.append(Edge(node, t["id"], ADMIN, f"new version of attached policy {mname}"))
            elif tk == "set_default_version":
                for mname in self._attached_managed(node):
                    mp = self.m.managed.get(mname)
                    if mp and any(_is_admin_stmt(s) for v in mp.other_versions for s in v.statements) and \
                            self.can(node, "iam:SetDefaultPolicyVersion", mp.arn):
                        out.append(Edge(node, t["id"], ADMIN, f"older admin version of {mname} can be made default"))
            elif tk == "role_attach":
                for r in self.m.roles.values():
                    if r.service_linked or f"role:{r.name}" == node:
                        continue
                    if self.can(node, t["requires"][0], r.arn) and self.can_assume(node, r.name):
                        out.append(Edge(node, t["id"], ADMIN, f"{t['requires'][0]} on assumable role {r.name}"))
            elif tk == "trust_rewrite":
                for r in self.m.roles.values():
                    if r.service_linked or f"role:{r.name}" == node:
                        continue
                    if not self.can(node, "iam:UpdateAssumeRolePolicy", r.arn):
                        continue
                    me_trust = _trust_for(self.m.principal(node).principal_arn)
                    if self.can(node, "sts:AssumeRole", r.arn, me_trust):
                        out.append(Edge(node, t["id"], f"role:{r.name}", f"rewrite trust of {r.name}, then assume"))
            elif tk == "assume":
                for r in self.m.roles.values():
                    if r.service_linked or f"role:{r.name}" == node:
                        continue
                    if self.can_assume(node, r.name):
                        out.append(Edge(node, t["id"], f"role:{r.name}", f"trust policy of {r.name} allows it"))
            elif tk == "passrole_service":
                others = t["requires"][1:]
                if not all(self.can(node, a, self._probe(a)) for a in others):
                    continue
                for r in self.m.roles.values():
                    if r.service_linked or f"role:{r.name}" == node:
                        continue
                    if not self.trust_allows_service(r.name, t["service"]):
                        continue
                    if self.can(node, "iam:PassRole", r.arn, extra={"iam:PassedToService": t["service"]}):
                        out.append(Edge(node, t["id"], f"role:{r.name}", f"pass {r.name} to {t['service']}"))
            elif tk == "function_update":
                for f in self.m.functions:
                    if f.role in self.m.roles and f"role:{f.role}" != node and \
                            self.can(node, "lambda:UpdateFunctionCode", f.arn):
                        out.append(Edge(node, t["id"], f"role:{f.role}", f"replace code of {f.arn.split(':')[-1]}"))
        self._edges[node] = out
        return out

    # -------------------------------------------------------------- search
    def shortest_path(self, start: str, max_depth: int = 4) -> EscalationPath | None:
        prev: dict[str, Edge] = {}
        seen = {start}
        q = deque([(start, 0)])
        while q:
            node, depth = q.popleft()
            if depth >= max_depth:
                continue
            for e in self.edges(node):
                if e.dst in seen:
                    continue
                seen.add(e.dst)
                prev[e.dst] = e
                if self.is_admin(e.dst):
                    path = []
                    cur = e.dst
                    while cur != start:
                        path.append(prev[cur])
                        cur = prev[cur].src
                    return EscalationPath(start, list(reversed(path)))
                q.append((e.dst, depth + 1))
        return None

    def run(self, max_depth: int = 4) -> EscalationResult:
        nodes = self.m.principal_nodes()
        admins = [n for n in nodes if self.is_admin(n)]
        paths, all_edges, first_hops = [], [], set()
        reach_cache: dict[str, bool] = {}
        for n in nodes:
            if n in admins:
                continue
            p = self.shortest_path(n, max_depth)
            if p:
                paths.append(p)
            for e in self.edges(n):
                all_edges.append(e)
                if e.dst not in reach_cache:
                    reach_cache[e.dst] = self.is_admin(e.dst) or (
                        e.dst != ADMIN and self.shortest_path(e.dst, max_depth - 1) is not None)
                if reach_cache[e.dst]:
                    first_hops.add((n, e.technique))
        return EscalationResult(admins, paths, all_edges, first_hops)


def _trust_for(principal_arn: str) -> Policy:
    return parse_policy({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": principal_arn}, "Action": "sts:AssumeRole"}]},
        name="rewritten trust", kind="trust")


def find_escalations(model: AccountModel, context: dict | None = None, max_depth: int = 4) -> EscalationResult:
    return Finder(model, context).run(max_depth)
