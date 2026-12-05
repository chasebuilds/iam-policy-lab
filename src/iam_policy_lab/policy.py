"""IAM policy document model, parser and validator."""

from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import jsonloc
from .conditions import BASE_OPERATORS, parse_operator

VERSIONS = ("2012-10-17", "2008-10-17")
TOP_KEYS = {"Version", "Id", "Statement"}
STMT_KEYS = {"Sid", "Effect", "Principal", "NotPrincipal", "Action", "NotAction", "Resource",
             "NotResource", "Condition"}
PRINCIPAL_TYPES = {"AWS", "Service", "Federated", "CanonicalUser"}

# Policy kinds and what they may contain
IDENTITY_KINDS = {"identity", "boundary", "session", "scp", "rcp"}
RESOURCE_KINDS = {"resource", "trust"}
KINDS = IDENTITY_KINDS | RESOURCE_KINDS

_ACTION_RE = re.compile(r"^[A-Za-z0-9*?-]+:[A-Za-z0-9*?_-]*$")


@dataclass
class Issue:
    severity: str  # "error" | "warning"
    message: str
    line: int | None = None
    where: str = ""

    def to_dict(self) -> dict:
        return {"severity": self.severity, "message": self.message, "line": self.line, "where": self.where}


@dataclass
class Condition:
    operator: str
    key: str
    values: list[str]
    line: int | None = None

    @property
    def parsed(self):
        return parse_operator(self.operator)


@dataclass
class Principal:
    """Principal or NotPrincipal block. ``any`` is True for "*" or {"AWS": "*"}."""

    entries: dict[str, list[str]] = field(default_factory=dict)
    any: bool = False

    def to_json(self):
        if self.any and not self.entries:
            return "*"
        return {k: (v[0] if len(v) == 1 else v) for k, v in self.entries.items()}


@dataclass
class Statement:
    index: int
    effect: str
    sid: str | None = None
    actions: list[str] | None = None
    not_actions: list[str] | None = None
    resources: list[str] | None = None
    not_resources: list[str] | None = None
    principal: Principal | None = None
    not_principal: Principal | None = None
    conditions: list[Condition] = field(default_factory=list)
    line: int | None = None

    @property
    def label(self) -> str:
        return f"{self.sid}" if self.sid else f"statement {self.index}"

    def to_json(self) -> dict:
        out: dict = {}
        if self.sid:
            out["Sid"] = self.sid
        out["Effect"] = self.effect
        for key, val in (("Principal", self.principal), ("NotPrincipal", self.not_principal)):
            if val is not None:
                out[key] = val.to_json()
        for key, val in (("Action", self.actions), ("NotAction", self.not_actions),
                         ("Resource", self.resources), ("NotResource", self.not_resources)):
            if val is not None:
                out[key] = val[0] if len(val) == 1 else list(val)
        if self.conditions:
            cond: dict = {}
            for c in self.conditions:
                cond.setdefault(c.operator, {})[c.key] = c.values[0] if len(c.values) == 1 else list(c.values)
            out["Condition"] = cond
        return out


@dataclass
class Policy:
    name: str
    kind: str = "identity"
    version: str | None = None
    statements: list[Statement] = field(default_factory=list)
    id: str | None = None
    source: str = ""
    line: int | None = None
    issues: list[Issue] = field(default_factory=list)
    locator: str = ""

    @property
    def variables_enabled(self) -> bool:
        return self.version == "2012-10-17"

    @property
    def errors(self) -> list[Issue]:
        return [i for i in self.issues if i.severity == "error"]

    def to_json(self) -> dict:
        out: dict = {}
        if self.version:
            out["Version"] = self.version
        if self.id:
            out["Id"] = self.id
        out["Statement"] = [s.to_json() for s in self.statements]
        return out


class PolicyError(ValueError):
    def __init__(self, message: str, issues: list[Issue]):
        super().__init__(message)
        self.issues = issues


def _line(node, key: str | None = None) -> int | None:
    if isinstance(node, jsonloc.LocDict):
        if key is not None and key in node.key_lines:
            return node.key_lines[key]
        return node.line
    return getattr(node, "line", None)


def _str_list(value, what: str, issues: list[Issue], line: int | None, where: str) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        if not value:
            issues.append(Issue("error", f"{what} must not be an empty list", line, where))
        return list(value)
    issues.append(Issue("error", f"{what} must be a string or a list of strings", line, where))
    return []


def _cond_values(value) -> list[str]:
    vals = value if isinstance(value, list) else [value]
    out = []
    for v in vals:
        if isinstance(v, bool):
            out.append("true" if v else "false")
        elif v is None:
            out.append("null")
        else:
            out.append(str(v))
    return out


def _parse_principal(raw, issues, line, where) -> Principal:
    if raw == "*":
        return Principal(any=True)
    p = Principal()
    if not isinstance(raw, dict):
        issues.append(Issue("error", "Principal must be \"*\" or an object such as {\"AWS\": ...}", line, where))
        return p
    for ptype, val in raw.items():
        if ptype not in PRINCIPAL_TYPES:
            issues.append(Issue("error", f"unknown principal type {ptype!r}", _line(raw, ptype), where))
            continue
        vals = _str_list(val, f"Principal.{ptype}", issues, _line(raw, ptype), where)
        p.entries[ptype] = vals
        for v in vals:
            if v == "*" and ptype == "AWS":
                p.any = True
            elif "*" in v or "?" in v:
                issues.append(Issue("error", f"wildcards cannot match part of a principal ({v!r})",
                                    _line(raw, ptype), where))
            if ptype == "Service" and v == "*":
                issues.append(Issue("error", "a service principal cannot be \"*\"", _line(raw, ptype), where))
    return p


def parse_policy(data, name: str = "policy", kind: str = "identity", source: str = "",
                 locator: str = "") -> Policy:
    """Build a Policy from parsed JSON (dict or LocDict). Problems go to policy.issues."""
    if kind not in KINDS:
        raise ValueError(f"unknown policy kind {kind!r}; expected one of {sorted(KINDS)}")
    issues: list[Issue] = []
    pol = Policy(name=name, kind=kind, source=source, line=_line(data), issues=issues,
                 locator=locator or name)
    if not isinstance(data, dict):
        issues.append(Issue("error", "a policy document must be a JSON object", _line(data), name))
        return pol
    for key, kline in getattr(data, "duplicate_keys", []):
        issues.append(Issue("warning", f"duplicate key {key!r}; the last value wins here", kline, name))
    for key in data:
        if key not in TOP_KEYS:
            issues.append(Issue("error", f"unknown top-level key {key!r}", _line(data, key), name))
    version = data.get("Version")
    if version is None:
        issues.append(Issue("warning", "no Version element; policy variables are treated as literal text",
                            _line(data), name))
    elif version not in VERSIONS:
        issues.append(Issue("error", f"Version must be one of {', '.join(VERSIONS)}", _line(data, "Version"),
                            name))
    elif version == "2008-10-17":
        issues.append(Issue("warning", "Version 2008-10-17 does not support policy variables",
                            _line(data, "Version"), name))
    pol.version = version if isinstance(version, str) else None
    pol.id = data.get("Id") if isinstance(data.get("Id"), str) else None
    if "Statement" not in data:
        issues.append(Issue("error", "missing Statement", _line(data), name))
        return pol
    raw = data["Statement"]
    raw_list = [raw] if isinstance(raw, dict) else raw
    if not isinstance(raw_list, list):
        issues.append(Issue("error", "Statement must be an object or a list of objects",
                            _line(data, "Statement"), name))
        return pol
    if not raw_list:
        issues.append(Issue("warning", "Statement list is empty; the policy grants nothing",
                            _line(data, "Statement"), name))
    sids = set()
    for i, st in enumerate(raw_list):
        where = f"{name} statement {i}"
        if not isinstance(st, dict):
            issues.append(Issue("error", "each statement must be a JSON object", _line(raw_list), where))
            continue
        s = _parse_statement(st, i, kind, issues, where, pol)
        if s.sid:
            if s.sid in sids:
                issues.append(Issue("warning", f"duplicate Sid {s.sid!r}", s.line, where))
            sids.add(s.sid)
        pol.statements.append(s)
    return pol


def _parse_statement(st, i, kind, issues, where, pol) -> Statement:
    line = _line(st)
    for key, kline in getattr(st, "duplicate_keys", []):
        issues.append(Issue("warning", f"duplicate key {key!r} in statement", kline, where))
    for key in st:
        if key not in STMT_KEYS:
            issues.append(Issue("error", f"unknown statement key {key!r}", _line(st, key), where))
    effect = st.get("Effect")
    if effect not in ("Allow", "Deny"):
        issues.append(Issue("error", "Effect must be \"Allow\" or \"Deny\" (case sensitive)", _line(st, "Effect"),
                            where))
        effect = "Deny" if str(effect).lower() == "deny" else "Allow"
    s = Statement(index=i, effect=effect, line=line)
    sid = st.get("Sid")
    if sid is not None:
        if isinstance(sid, str):
            s.sid = sid
            if kind == "identity" and sid and not re.fullmatch(r"[A-Za-z0-9]+", sid):
                issues.append(Issue("warning", "IAM identity policies only accept letters and digits in Sid",
                                    _line(st, "Sid"), where))
        else:
            issues.append(Issue("error", "Sid must be a string", _line(st, "Sid"), where))

    def pair(a: str, b: str, required: bool):
        if a in st and b in st:
            issues.append(Issue("error", f"a statement cannot have both {a} and {b}", _line(st, b), where))
        if required and a not in st and b not in st:
            issues.append(Issue("error", f"a statement needs {a} or {b}", line, where))

    pair("Action", "NotAction", True)
    pair("Resource", "NotResource", kind not in RESOURCE_KINDS)
    pair("Principal", "NotPrincipal", kind in RESOURCE_KINDS)
    if kind == "rcp":
        if st.get("Principal") != "*":
            issues.append(Issue("error", "RCP statements must use \"Principal\": \"*\"", _line(st, "Principal"),
                                where))
        for key in ("NotPrincipal", "NotAction"):
            if key in st:
                issues.append(Issue("error", f"{key} is not supported in RCPs", _line(st, key), where))
        if st.get("Effect") == "Allow" and pol.name != "RCPFullAWSAccess":
            issues.append(Issue("warning", "Allow is only supported in the AWS managed RCPFullAWSAccess policy",
                                _line(st, "Effect"), where))
    elif kind in IDENTITY_KINDS:
        for key in ("Principal", "NotPrincipal"):
            if key in st:
                issues.append(Issue("error", f"{key} is not allowed in a {kind} policy", _line(st, key), where))

    for key, attr in (("Action", "actions"), ("NotAction", "not_actions")):
        if key in st:
            vals = _str_list(st[key], key, issues, _line(st, key), where)
            for v in vals:
                if v != "*" and not _ACTION_RE.match(v):
                    issues.append(Issue("error", f"{key} value {v!r} is not service:action or \"*\"",
                                        _line(st, key), where))
            setattr(s, attr, vals)
    for key, attr in (("Resource", "resources"), ("NotResource", "not_resources")):
        if key in st:
            vals = _str_list(st[key], key, issues, _line(st, key), where)
            for v in vals:
                if v != "*" and not v.startswith("arn:"):
                    issues.append(Issue("error", f"{key} value {v!r} is not an ARN or \"*\"", _line(st, key),
                                        where))
                elif v.startswith("arn:") and v.count(":") < 5:
                    issues.append(Issue("error", f"{key} value {v!r} has fewer than six ARN segments",
                                        _line(st, key), where))
                elif "${" in v:
                    head = v.split(":", 5)
                    if any("${" in part for part in head[:5]):
                        issues.append(Issue("warning", "policy variables only work in the resource part of an "
                                                       "ARN (after the fifth colon)", _line(st, key), where))
            setattr(s, attr, vals)
    for key, attr in (("Principal", "principal"), ("NotPrincipal", "not_principal")):
        if key in st and kind in RESOURCE_KINDS:
            setattr(s, attr, _parse_principal(st[key], issues, _line(st, key), where))
    if "Condition" in st:
        cond = st["Condition"]
        if not isinstance(cond, dict):
            issues.append(Issue("error", "Condition must be an object", _line(st, "Condition"), where))
        else:
            for op, block in cond.items():
                oline = _line(cond, op)
                parsed = parse_operator(op)
                if parsed is None:
                    guess = difflib.get_close_matches(op.split(":")[-1], list(BASE_OPERATORS), n=1)
                    hint = f"; did you mean {guess[0]}?" if guess else ""
                    issues.append(Issue("error", f"unknown condition operator {op!r}{hint}", oline, where))
                if not isinstance(block, dict):
                    issues.append(Issue("error", f"condition {op!r} must map keys to values", oline, where))
                    continue
                for ckey, cval in block.items():
                    if isinstance(cval, dict):
                        issues.append(Issue("error", f"condition value for {ckey!r} cannot be an object",
                                            _line(block, ckey), where))
                        continue
                    vals = _cond_values(cval)
                    if parsed is not None and parsed.base == "Null" and parsed.if_exists:
                        issues.append(Issue("error", "Null cannot take IfExists", oline, where))
                    if parsed is not None and parsed.set_op and ckey.lower() in _SINGLE_VALUED:
                        issues.append(Issue("warning", f"{parsed.set_op} used with single-valued key {ckey!r}; "
                                                       "AWS warns this can be overly permissive",
                                            _line(block, ckey), where))
                    s.conditions.append(Condition(op, ckey, vals, _line(block, ckey)))
    return s


# A few global keys the docs describe as single-valued (used for a validator warning only).
_SINGLE_VALUED = {"aws:sourceip", "aws:sourcevpce", "aws:username", "aws:principalarn", "aws:securetransport",
                  "aws:multifactorauthpresent", "aws:currenttime", "aws:principalaccount", "aws:sourcearn"}


def load_policy_text(text: str, name: str, kind: str = "identity", source: str = "") -> Policy:
    try:
        data = jsonloc.loads(text)
    except jsonloc.JsonLocError as exc:
        raise PolicyError(f"{name}: {exc}", [Issue("error", f"invalid JSON: {exc.msg}", exc.line, name)]) from exc
    return parse_policy(data, name=name, kind=kind, source=source)


def load_policy_file(path: Path, kind: str | None = None) -> Policy:
    from .paths import display_path

    text = Path(path).read_text(encoding="utf-8-sig")
    shown = display_path(path)
    try:
        data = jsonloc.loads(text)
    except jsonloc.JsonLocError as exc:
        raise PolicyError(f"{shown}: {exc}", [Issue("error", f"invalid JSON: {exc.msg}", exc.line, shown)]) from exc
    return parse_policy(data, name=Path(path).stem, kind=kind or guess_kind(data), source=shown)


def guess_kind(data) -> str:
    """identity unless a statement has Principal/NotPrincipal; trust if that grants sts:AssumeRole*."""
    if not isinstance(data, dict):
        return "identity"
    st = data.get("Statement")
    stmts = [st] if isinstance(st, dict) else st if isinstance(st, list) else []
    has_principal = any(isinstance(s, dict) and ("Principal" in s or "NotPrincipal" in s) for s in stmts)
    if not has_principal:
        return "identity"
    for s in stmts:
        if not isinstance(s, dict):
            continue
        acts = s.get("Action", [])
        acts = [acts] if isinstance(acts, str) else acts if isinstance(acts, list) else []
        if any(isinstance(a, str) and a.lower().startswith("sts:assumerole") for a in acts) and "Resource" not in s:
            return "trust"
    return "resource"


def policy_from_obj(obj, name: str, kind: str, locator: str = "", source: str = "") -> Policy:
    """Accept a dict/LocDict or a JSON string."""
    if isinstance(obj, str):
        obj = jsonloc.loads(obj)
    return parse_policy(obj, name=name, kind=kind, locator=locator, source=source)


def dumps(policy: Policy) -> str:
    return json.dumps(policy.to_json(), indent=2)
