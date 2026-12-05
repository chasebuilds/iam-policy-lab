"""Scoring harness: precision/recall per rule and per escalation technique, plus conformance."""

from __future__ import annotations

import json
from pathlib import Path

from .account import AccountModel
from .audit import RULES, audit_account
from .conditions import evaluate_condition_json
from .escalation import find_escalations, techniques
from .generate import generate
from .scenario import run_scenario


def _prf(tp: int, fp: int, fn: int) -> dict:
    p = tp / (tp + fp) if tp + fp else None
    r = tp / (tp + fn) if tp + fn else None
    return {"tp": tp, "fp": fp, "fn": fn, "precision": p, "recall": r}


def score_seeds(seeds: list[int]) -> dict:
    per_rule = {rid: [0, 0, 0] for rid in RULES if rid != "IAM900"}
    per_tech = {tid: [0, 0, 0] for tid in techniques()}
    hardened_fp: dict[str, int] = {}
    hardened_paths = 0
    hardened_findings = 0
    hardened_expected = 0
    for seed in seeds:
        account, truth, _ = generate(seed, hardened=False)
        model = AccountModel(account, source=f"seed-{seed}")
        pred = {(f.rule_id, f.locator) for f in audit_account(model) if f.rule_id != "IAM900"}
        want = {(t["rule_id"], t["locator"]) for t in truth["findings"]}
        for rid in per_rule:
            p = {x for x in pred if x[0] == rid}
            w = {x for x in want if x[0] == rid}
            per_rule[rid][0] += len(p & w)
            per_rule[rid][1] += len(p - w)
            per_rule[rid][2] += len(w - p)
        esc = find_escalations(model)
        pred_e = esc.first_hops
        want_e = {(t["start"], t["technique"]) for t in truth["escalations"]}
        for tid in per_tech:
            p = {x for x in pred_e if x[1] == tid}
            w = {x for x in want_e if x[1] == tid}
            per_tech[tid][0] += len(p & w)
            per_tech[tid][1] += len(p - w)
            per_tech[tid][2] += len(w - p)

        h_account, h_truth, _ = generate(seed, hardened=True)
        h_model = AccountModel(h_account, source=f"hardened-{seed}")
        h_pred = {(f.rule_id, f.locator) for f in audit_account(h_model) if f.rule_id != "IAM900"}
        h_want = {(t["rule_id"], t["locator"]) for t in h_truth["findings"]}
        hardened_findings += len(h_pred)
        hardened_expected += len(h_want)
        for rid, _loc in h_pred - h_want:
            hardened_fp[rid] = hardened_fp.get(rid, 0) + 1
        hardened_paths += len(find_escalations(h_model).first_hops)
    return {
        "seeds": seeds,
        "rules": {rid: {"name": RULES[rid].name, "heuristic": RULES[rid].heuristic, **_prf(*v)}
                  for rid, v in per_rule.items()},
        "escalation": {tid: {"name": techniques()[tid]["name"], **_prf(*v)} for tid, v in per_tech.items()},
        "hardened": {"findings": hardened_findings, "expected": hardened_expected,
                     "false_positives_by_rule": hardened_fp, "escalation_paths": hardened_paths},
    }


def run_conformance(path: Path) -> dict:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    results = []
    for case in data["cases"]:
        if case["type"] == "condition":
            got = evaluate_condition_json(case["condition"], case["context"])
            ok = got == case["expect"]
            got_s = str(got).lower()
        else:
            decisions = run_scenario(case["scenario"], Path(path).parent)
            got_s = "allow" if decisions[0].allowed else "deny"
            ok = got_s == case["expect"]
        results.append({"id": case["id"], "source": data["sources"][case["source"]], "expect": case["expect"],
                        "got": got_s, "pass": ok, "known_disagreement": case.get("known_disagreement")})
    passed = sum(r["pass"] for r in results)
    return {"total": len(results), "passed": passed, "failed": [r for r in results if not r["pass"]],
            "disagreements": [r for r in results if r["known_disagreement"]], "results": results}


def _pct(x) -> str:
    return "n/a" if x is None else f"{x * 100:.0f}%"


def markdown(report: dict, conf: dict | None) -> str:
    lines = [f"Seeds: {', '.join(map(str, report['seeds']))} (synthetic accounts; one author wrote the generator "
             "and the auditor)", "", "| Rule | Name | TP | FP | FN | Precision | Recall |",
             "|---|---|---:|---:|---:|---:|---:|"]
    for rid, r in report["rules"].items():
        name = r["name"] + (" (heuristic)" if r["heuristic"] else "")
        lines.append(f"| {rid} | {name} | {r['tp']} | {r['fp']} | {r['fn']} | {_pct(r['precision'])} | "
                     f"{_pct(r['recall'])} |")
    lines += ["", "| Technique | Name | TP | FP | FN | Precision | Recall |", "|---|---|---:|---:|---:|---:|---:|"]
    for tid, r in report["escalation"].items():
        lines.append(f"| {tid} | {r['name']} | {r['tp']} | {r['fp']} | {r['fn']} | {_pct(r['precision'])} | "
                     f"{_pct(r['recall'])} |")
    h = report["hardened"]
    fp = ", ".join(f"{k}: {v}" for k, v in sorted(h["false_positives_by_rule"].items())) or "none"
    lines += ["", f"Hardened accounts ({len(report['seeds'])}): {h['findings']} findings, {h['expected']} expected "
                  f"(the intended break-glass admin policy), false positives: {fp}; escalation paths: "
                  f"{h['escalation_paths']}."]
    if conf:
        lines += ["", f"Conformance: {conf['passed']}/{conf['total']} AWS documentation cases pass."]
        for r in conf["failed"]:
            lines.append(f"- FAIL {r['id']}: expected {r['expect']}, got {r['got']}")
        for r in conf["disagreements"]:
            lines.append(f"- NOTE {r['id']}: {r['known_disagreement']}")
    return "\n".join(lines)
