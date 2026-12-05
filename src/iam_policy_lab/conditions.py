"""Condition operator evaluation.

Semantics follow the IAM User Guide pages "Condition operators" and "Single-valued vs.
multivalued context keys":

* Missing key: the condition is false, except negated operators (StringNotEquals,
  ArnNotLike, NotIpAddress, ...) which are true. ``...IfExists`` makes a missing key true.
* Several values for one key are OR'ed; several keys and several operators are AND'ed.
  A negated operator is true when the request value matches none of the policy values.
* ``ForAllValues``: true if every request value matches; also true when the key is
  missing or the set is empty. ``ForAnyValue``: true if at least one request value
  matches; false when the key is missing.
* ``Null``: "true" means the key is absent, "false" means it is present.
* Policy variables are resolved in String, Arn and Bool values only.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime

from . import matching

# base operator -> (family, negated, extra)
BASE_OPERATORS: dict[str, tuple[str, bool, str]] = {
    "StringEquals": ("string", False, "eq"),
    "StringNotEquals": ("string", True, "eq"),
    "StringEqualsIgnoreCase": ("string", False, "eqi"),
    "StringNotEqualsIgnoreCase": ("string", True, "eqi"),
    "StringLike": ("string", False, "like"),
    "StringNotLike": ("string", True, "like"),
    "NumericEquals": ("numeric", False, "eq"),
    "NumericNotEquals": ("numeric", True, "eq"),
    "NumericLessThan": ("numeric", False, "lt"),
    "NumericLessThanEquals": ("numeric", False, "le"),
    "NumericGreaterThan": ("numeric", False, "gt"),
    "NumericGreaterThanEquals": ("numeric", False, "ge"),
    "DateEquals": ("date", False, "eq"),
    "DateNotEquals": ("date", True, "eq"),
    "DateLessThan": ("date", False, "lt"),
    "DateLessThanEquals": ("date", False, "le"),
    "DateGreaterThan": ("date", False, "gt"),
    "DateGreaterThanEquals": ("date", False, "ge"),
    "Bool": ("bool", False, "eq"),
    "BinaryEquals": ("binary", False, "eq"),
    "IpAddress": ("ip", False, "in"),
    "NotIpAddress": ("ip", True, "in"),
    "ArnEquals": ("arn", False, "like"),
    "ArnLike": ("arn", False, "like"),
    "ArnNotEquals": ("arn", True, "like"),
    "ArnNotLike": ("arn", True, "like"),
    "Null": ("null", False, ""),
}
_LOWER = {k.lower(): k for k in BASE_OPERATORS}
_OP_RE = re.compile(r"^(?:(ForAllValues|ForAnyValue):)?([A-Za-z]+?)(IfExists)?$", re.IGNORECASE)


@dataclass(frozen=True)
class ParsedOperator:
    set_op: str | None  # "ForAllValues" | "ForAnyValue" | None
    base: str
    if_exists: bool

    @property
    def family(self) -> str:
        return BASE_OPERATORS[self.base][0]

    @property
    def negated(self) -> bool:
        return BASE_OPERATORS[self.base][1]


def parse_operator(op: str) -> ParsedOperator | None:
    m = _OP_RE.match(op)
    if not m:
        return None
    set_op, base, ife = m.groups()
    canon = _LOWER.get(base.lower())
    if canon is None:
        # "StringLikeIfExists" may have been split greedily; try with IfExists kept in base
        return None
    if set_op:
        set_op = "ForAllValues" if set_op.lower() == "forallvalues" else "ForAnyValue"
    if canon == "Null" and ife:
        return None
    return ParsedOperator(set_op, canon, bool(ife))


def _parse_date(text: str) -> float | None:
    t = str(text).strip()
    try:
        return float(t)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.timestamp()


def _num(text) -> float | None:
    try:
        return float(str(text).strip())
    except ValueError:
        return None


def _compare(cmp: str, a: float, b: float) -> bool:
    return {"eq": a == b, "lt": a < b, "le": a <= b, "gt": a > b, "ge": a >= b}[cmp]


def _positive_match(op: ParsedOperator, req_value: str, policy_value: str, ctx: dict, variables: bool) -> bool:
    """Does one request value match one policy value, ignoring negation?"""
    family, _neg, extra = BASE_OPERATORS[op.base]
    if family in ("string", "arn", "bool"):
        tokens = matching.tokenize(policy_value, ctx, variables)
        if tokens is None:  # variable with no value: matches nothing
            return False
        if family == "string":
            if extra == "like":
                return matching.like(tokens, req_value)
            pv = matching.tokens_to_literal(tokens)
            return pv.casefold() == req_value.casefold() if extra == "eqi" else pv == req_value
        if family == "arn":
            return matching.arn_condition_matches(tokens, req_value)
        return matching.tokens_to_literal(tokens).lower() == str(req_value).lower()
    if family == "numeric":
        a, b = _num(req_value), _num(policy_value)
        return a is not None and b is not None and _compare(extra, a, b)
    if family == "date":
        a, b = _parse_date(req_value), _parse_date(policy_value)
        return a is not None and b is not None and _compare(extra, a, b)
    if family == "binary":
        return req_value == policy_value
    if family == "ip":
        try:
            addr = ipaddress.ip_address(str(req_value).strip())
            net = ipaddress.ip_network(policy_value.strip(), strict=False)
        except ValueError:
            return False
        return addr.version == net.version and addr in net
    return False


def _single(op: ParsedOperator, req_value: str, values: list[str], ctx: dict, variables: bool) -> bool:
    hit = any(_positive_match(op, str(req_value), pv, ctx, variables) for pv in values)
    return not hit if op.negated else hit


def _as_values(raw) -> list[str]:
    if raw is None:
        return []
    if isinstance(raw, list | tuple | set):
        return [("true" if v is True else "false" if v is False else str(v)) for v in raw]
    if isinstance(raw, bool):
        return ["true" if raw else "false"]
    return [str(raw)]


@dataclass
class ConditionResult:
    ok: bool
    operator: str
    key: str
    detail: str


def evaluate_condition(operator: str, key: str, values: list[str], ctx: dict,
                       variables: bool = True) -> ConditionResult:
    op = parse_operator(operator)
    if op is None:
        return ConditionResult(False, operator, key, f"unknown operator {operator}: treated as no match")
    raw = matching.ctx_get(ctx, key)
    req = _as_values(raw)
    present = raw is not None and len(req) > 0
    shown = ", ".join(req) if req else "(missing)"

    if op.base == "Null":
        is_null = not present
        ok = any((v.lower() == "true") == is_null for v in values)
        return ConditionResult(ok, operator, key, f"{key} is {'absent' if is_null else 'present'}")

    if op.set_op == "ForAllValues":
        non_empty = [v for v in req if v != ""]
        if not non_empty:
            return ConditionResult(True, operator, key, f"{key} {shown}: ForAllValues is true for an empty set")
        ok = all(_single(op, v, values, ctx, variables) for v in non_empty)
        return ConditionResult(ok, operator, key, f"{key} = [{shown}] vs {values}")
    if op.set_op == "ForAnyValue":
        if not present:
            ok = op.if_exists
            why = "IfExists and key missing" if ok else "ForAnyValue is false when the key is missing"
            return ConditionResult(ok, operator, key, f"{key} {shown}: {why}")
        ok = any(_single(op, v, values, ctx, variables) for v in req)
        return ConditionResult(ok, operator, key, f"{key} = [{shown}] vs {values}")

    if not present:
        if op.if_exists:
            return ConditionResult(True, operator, key, f"{key} missing: IfExists treats it as true")
        return ConditionResult(op.negated, operator, key,
                               f"{key} missing: {'negated operator is true' if op.negated else 'no match'}")
    ok = any(_single(op, v, values, ctx, variables) for v in req)
    return ConditionResult(ok, operator, key, f"{key} = {shown} vs {values}")


def evaluate_block(conditions, ctx: dict, variables: bool = True) -> tuple[bool, list[ConditionResult]]:
    """AND across all condition entries. ``conditions`` is a list of policy.Condition."""
    results = [evaluate_condition(c.operator, c.key, c.values, ctx, variables) for c in conditions]
    return all(r.ok for r in results), results


def evaluate_condition_json(block: dict, ctx: dict, variables: bool = True) -> bool:
    """Convenience for conformance cases: a raw Condition object."""
    lowered = {k.lower(): v for k, v in ctx.items()}
    for operator, keys in block.items():
        for key, vals in keys.items():
            vals = vals if isinstance(vals, list) else [vals]
            vals = ["true" if v is True else "false" if v is False else str(v) for v in vals]
            if not evaluate_condition(operator, key, vals, lowered, variables).ok:
                return False
    return True
