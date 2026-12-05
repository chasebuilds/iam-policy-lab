"""Offline account model: users, groups, roles, policies and resource policies from one JSON file.

The file format is documented in README ("Account model"). Nothing here talks to AWS.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from pathlib import Path

from . import jsonloc
from .evaluator import PolicySet, PrincipalInfo
from .paths import display_path
from .policy import Issue, Policy, parse_policy


@dataclass
class ManagedPolicy:
    name: str
    arn: str
    policy: Policy
    other_versions: list[Policy] = field(default_factory=list)


@dataclass
class User:
    name: str
    arn: str
    managed: list[str]
    inline: list[Policy]
    groups: list[str]
    boundary: str | None
    tags: dict[str, str]
    console: bool


@dataclass
class Group:
    name: str
    arn: str
    managed: list[str]
    inline: list[Policy]
    members: list[str]


@dataclass
class Role:
    name: str
    arn: str
    trust: Policy
    managed: list[str]
    inline: list[Policy]
    boundary: str | None
    tags: dict[str, str]
    service_linked: bool


@dataclass
class Resource:
    arn: str
    type: str
    policy: Policy | None
    account: str


@dataclass
class Function:
    arn: str
    role: str  # role name


class AccountModel:
    def __init__(self, data: dict, source: str = "account"):
        self.source = source
        self.data = data
        self.account_id: str = str(data.get("account_id", "111122223333"))
        self.partition: str = data.get("partition", "aws")
        self.issues: list[Issue] = []
        self.synthetic = bool(data.get("synthetic", False))
        self.managed: dict[str, ManagedPolicy] = {}
        for mp in data.get("managed_policies", []):
            name = mp["name"]
            arn = mp.get("arn") or f"arn:{self.partition}:iam::{self.account_id}:policy/{name}"
            pol = self._pol(mp["document"], name, "identity", f"managed/{name}")
            others = [self._pol(v["document"], f"{name}@{v.get('id', i)}", "identity",
                                f"managed/{name}/versions/{v.get('id', i)}")
                      for i, v in enumerate(mp.get("other_versions", []))]
            self.managed[name] = ManagedPolicy(name, arn, pol, others)
        self.groups: dict[str, Group] = {}
        for g in data.get("groups", []):
            name = g["name"]
            self.groups[name] = Group(name, f"arn:{self.partition}:iam::{self.account_id}:group/{name}",
                                      list(g.get("managed", [])),
                                      [self._pol(p["document"], p["name"], "identity",
                                                 f"groups/{name}/inline/{p['name']}") for p in g.get("inline", [])],
                                      list(g.get("members", [])))
        self.users: dict[str, User] = {}
        for u in data.get("users", []):
            name = u["name"]
            groups = [g.name for g in self.groups.values() if name in g.members]
            self.users[name] = User(name, f"arn:{self.partition}:iam::{self.account_id}:user/{name}",
                                    list(u.get("managed", [])),
                                    [self._pol(p["document"], p["name"], "identity",
                                               f"users/{name}/inline/{p['name']}") for p in u.get("inline", [])],
                                    groups, u.get("boundary"), dict(u.get("tags", {})), bool(u.get("console")))
        self.roles: dict[str, Role] = {}
        for r in data.get("roles", []):
            name = r["name"]
            self.roles[name] = Role(name, f"arn:{self.partition}:iam::{self.account_id}:role/{name}",
                                    self._pol(r["trust"], f"{name} trust", "trust", f"roles/{name}/trust"),
                                    list(r.get("managed", [])),
                                    [self._pol(p["document"], p["name"], "identity",
                                               f"roles/{name}/inline/{p['name']}") for p in r.get("inline", [])],
                                    r.get("boundary"), dict(r.get("tags", {})), bool(r.get("service_linked")))
        self.resources: dict[str, Resource] = {}
        for res in data.get("resources", []):
            pol = self._pol(res["policy"], res["arn"], "resource", f"resources/{res['arn']}") \
                if res.get("policy") is not None else None
            self.resources[res["arn"]] = Resource(res["arn"], res.get("type", res["arn"].split(":")[2]), pol,
                                                  str(res.get("account", self.account_id)))
        self.functions = [Function(f["arn"], f["role"]) for f in data.get("functions", [])]
        org = data.get("organization") or {}
        self.scps = [[self._pol(p["document"], p["name"], "scp", f"scps/{p['name']}") for p in level]
                     for level in org.get("scp_levels", [])]
        self.rcps = [[self._pol(p["document"], p["name"], "rcp", f"rcps/{p['name']}") for p in level]
                     for level in org.get("rcp_levels", [])]
        for name in [u.boundary for u in self.users.values()] + [r.boundary for r in self.roles.values()]:
            if name and name not in self.managed:
                self.issues.append(Issue("error", f"boundary policy {name!r} is not in managed_policies",
                                         None, source))
        for owner in list(self.users.values()) + list(self.roles.values()) + list(self.groups.values()):
            for name in owner.managed:
                if name not in self.managed:
                    self.issues.append(Issue("error", f"{owner.arn} attaches unknown managed policy {name!r}",
                                             None, source))

    def _pol(self, doc, name: str, kind: str, locator: str) -> Policy:
        pol = parse_policy(doc, name=name, kind=kind, source=self.source, locator=locator)
        self.issues.extend(pol.issues)
        return pol

    # ------------------------------------------------------------------ queries
    @classmethod
    def load(cls, path: str | Path) -> AccountModel:
        text = Path(path).read_text(encoding="utf-8-sig")
        return cls(jsonloc.loads(text), source=display_path(path))

    def all_policies(self) -> list[tuple[Policy, dict]]:
        """Every policy with audit context: kind, attached_to, owner."""
        out: list[tuple[Policy, dict]] = []
        boundary_names = {u.boundary for u in self.users.values()} | {r.boundary for r in self.roles.values()}
        attached: dict[str, set[str]] = {}
        for u in self.users.values():
            for m in u.managed:
                attached.setdefault(m, set()).add("user")
        for g in self.groups.values():
            for m in g.managed:
                attached.setdefault(m, set()).add("user")
        for r in self.roles.values():
            for m in r.managed:
                attached.setdefault(m, set()).add("role")
        for mp in self.managed.values():
            only_boundary = mp.name in boundary_names and mp.name not in attached
            out.append((mp.policy, {"attached_to": attached.get(mp.name, set()), "boundary_only": only_boundary}))
            for v in mp.other_versions:
                out.append((v, {"attached_to": set(), "boundary_only": False, "non_default_version": True}))
        for g in self.groups.values():
            for p in g.inline:
                out.append((p, {"attached_to": {"user"}}))
        for u in self.users.values():
            for p in u.inline:
                out.append((p, {"attached_to": {"user"}}))
        for r in self.roles.values():
            out.append((r.trust, {"role": r.name}))
            for p in r.inline:
                out.append((p, {"attached_to": {"role"}}))
        for res in self.resources.values():
            if res.policy is not None:
                out.append((res.policy, {"resource_type": res.type, "resource_arn": res.arn}))
        for level in self.scps:
            for p in level:
                out.append((p, {}))
        for level in self.rcps:
            for p in level:
                out.append((p, {}))
        return out

    def _managed_policies(self, names) -> list[Policy]:
        return [self.managed[n].policy for n in names if n in self.managed]

    def user_policies(self, name: str) -> list[Policy]:
        u = self.users[name]
        pols = list(u.inline) + self._managed_policies(u.managed)
        for g in u.groups:
            grp = self.groups[g]
            pols += list(grp.inline) + self._managed_policies(grp.managed)
        return pols

    def role_policies(self, name: str) -> list[Policy]:
        r = self.roles[name]
        return list(r.inline) + self._managed_policies(r.managed)

    def group_policies(self, name: str) -> list[Policy]:
        g = self.groups[name]
        return list(g.inline) + self._managed_policies(g.managed)

    def principal(self, node: str) -> PrincipalInfo:
        kind, name = node.split(":", 1)
        if kind == "user":
            u = self.users[name]
            return PrincipalInfo(arn=u.arn, type="user", account=self.account_id, tags=dict(u.tags))
        if kind == "role":
            r = self.roles[name]
            return PrincipalInfo(arn=f"arn:{self.partition}:sts::{self.account_id}:assumed-role/{name}/session",
                                 type="role-session", account=self.account_id, role_arn=r.arn, tags=dict(r.tags),
                                 service_linked=r.service_linked)
        if kind == "group":
            # groups are not principals; evaluate their policies with a placeholder member
            return PrincipalInfo(arn=f"arn:{self.partition}:iam::{self.account_id}:user/member-of-{name}",
                                 type="user", account=self.account_id)
        raise KeyError(node)

    def policyset(self, node: str, resource_policy: Policy | None = None) -> PolicySet:
        kind, name = node.split(":", 1)
        boundary = None
        if kind == "user":
            pols = self.user_policies(name)
            bname = self.users[name].boundary
        elif kind == "role":
            pols = self.role_policies(name)
            bname = self.roles[name].boundary
        else:
            pols, bname = self.group_policies(name), None
        if bname and bname in self.managed:
            boundary = replace(self.managed[bname].policy, kind="boundary", name=f"{bname} (boundary)")
        return PolicySet(identity=pols, boundary=boundary, scps=self.scps, rcps=self.rcps,
                         resource=resource_policy)

    def principal_nodes(self) -> list[str]:
        return [f"user:{n}" for n in self.users] + [f"role:{n}" for n in self.roles]

    def node_arn(self, node: str) -> str:
        kind, name = node.split(":", 1)
        return {"user": lambda: self.users[name].arn, "role": lambda: self.roles[name].arn,
                "group": lambda: self.groups[name].arn}[kind]()
