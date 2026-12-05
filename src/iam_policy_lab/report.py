"""Text, JSON and SARIF 2.1.0 output."""

from __future__ import annotations

import json

from . import __version__
from .audit import RULES, SEVERITY_ORDER, Finding
from .escalation import EscalationResult

SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note"}


def text_findings(findings: list[Finding]) -> str:
    if not findings:
        return "No findings."
    lines = []
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
        loc = f"{f.source}" + (f":{f.line}" if f.line else "")
        where = f.locator + (f" #{f.statement}" if f.statement is not None else "")
        lines.append(f"[{f.severity.upper():8}] {f.rule_id} {f.rule.name}{' (heuristic)' if f.heuristic else ''}")
        lines.append(f"    {f.message}")
        lines.append(f"    at {where} ({loc})")
        lines.append(f"    fix: {f.rule.fix}")
    summary = ", ".join(f"{counts[s]} {s}" for s in sorted(counts, key=lambda s: -SEVERITY_ORDER.get(s, 0)))
    return "\n".join(lines + ["", f"{len(findings)} findings: {summary}"])


def text_escalation(res: EscalationResult) -> str:
    lines = ["Privilege-escalation paths (model of publicly documented techniques; see README)",
             f"Admin-equivalent principals: {', '.join(res.admins) or 'none'}"]
    if not res.paths:
        lines.append("No path to admin found.")
    for p in res.paths:
        lines.append(f"- {p.describe()}")
        for e in p.edges:
            lines.append(f"    {e.technique}: {e.detail}")
    return "\n".join(lines)


def json_dump(obj) -> str:
    return json.dumps(obj, indent=2, sort_keys=False) + "\n"


def sarif(findings: list[Finding], extra_results: list[dict] | None = None) -> dict:
    rule_ids = sorted(RULES)
    rules = []
    for rid in rule_ids:
        r = RULES[rid]
        rules.append({
            "id": rid,
            "name": r.name,
            "shortDescription": {"text": r.title},
            "fullDescription": {"text": r.title + (" This rule is a heuristic." if r.heuristic else "")},
            "help": {"text": r.fix},
            "defaultConfiguration": {"level": _LEVEL[r.severity]},
            "properties": {"severity": r.severity, "heuristic": r.heuristic, "tags": ["security", "iam"]},
        })
    results = []
    for f in findings:
        region = {"startLine": f.line} if f.line else None
        phys = {"artifactLocation": {"uri": f.source or f.policy}}
        if region:
            phys["region"] = region
        results.append({
            "ruleId": f.rule_id,
            "ruleIndex": rule_ids.index(f.rule_id),
            "level": _LEVEL.get(f.severity, "warning"),
            "message": {"text": f"{f.message}. Fix: {f.rule.fix}"},
            "locations": [{"physicalLocation": phys,
                           "logicalLocations": [{"name": f.locator, "kind": "object",
                                                 "fullyQualifiedName": f.locator +
                                                 (f"#{f.statement}" if f.statement is not None else "")}]}],
            "partialFingerprints": {"iamPolicyLab/v1": f"{f.rule_id}:{f.locator}:{f.statement}"},
            "properties": {"severity": f.severity, "heuristic": f.heuristic, "sid": f.sid},
        })
    results.extend(extra_results or [])
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "iam-policy-lab", "version": __version__, "rules": rules}},
            "results": results,
            "columnKind": "unicodeCodePoints",
        }],
    }
