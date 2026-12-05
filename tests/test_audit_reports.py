from __future__ import annotations

import json
import re

from conftest import allow, pol
from iam_policy_lab.account import AccountModel
from iam_policy_lab.audit import RULES, audit_policy
from iam_policy_lab.escalation import find_escalations
from iam_policy_lab.generate import generate
from iam_policy_lab.html_report import render
from iam_policy_lab.report import sarif


def _rules(findings):
    return {f.rule_id for f in findings}


def test_admin_wildcard_and_passrole():
    findings = audit_policy(pol(allow("*"), allow("iam:PassRole")))
    assert {"IAM001", "IAM002"} <= _rules(findings)


def test_notaction_allow_flagged():
    findings = audit_policy(pol({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}))
    assert "IAM003" in _rules(findings)


def test_public_resource_policies():
    bucket = pol({"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                  "Resource": "arn:aws:s3:::amzn-s3-demo-bucket/*"}, kind="resource")
    assert "IAM006" in _rules(audit_policy(bucket))
    queue = pol({"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage",
                 "Resource": "arn:aws:sqs:us-east-1:111122223333:example-queue"}, kind="resource")
    assert "IAM004" in _rules(audit_policy(queue))


def test_scoped_policy_is_clean():
    p = pol(allow("s3:GetObject", "arn:aws:s3:::amzn-s3-demo-bucket/reports/*"))
    assert not audit_policy(p)


def test_every_rule_has_fix_and_severity():
    for rule in RULES.values():
        assert rule.fix and rule.severity in {"critical", "high", "medium", "low", "info"}


def test_sarif_shape():
    findings = audit_policy(pol(allow("*"), allow("iam:PassRole")))
    doc = sarif(findings)
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-schema-2.1.0.json")
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "iam-policy-lab"
    ids = [r["id"] for r in driver["rules"]]
    assert len(ids) == len(set(ids))
    for res in run["results"]:
        assert res["ruleId"] in ids
        assert ids[res["ruleIndex"]] == res["ruleId"]
        assert res["level"] in {"none", "note", "warning", "error"}
        assert res["message"]["text"]
        loc = res["locations"][0]
        assert "physicalLocation" in loc or "logicalLocations" in loc
    json.dumps(doc)


def _seed_model():
    account, _, _ = generate(1)
    return AccountModel(account, source="synthetic/account.json")


def test_html_report_is_self_contained():
    from iam_policy_lab.audit import audit_account

    model = _seed_model()
    page = render("Synthetic", "synthetic/account.json", audit_account(model), find_escalations(model), None, [],
                  True)
    assert page.lstrip().lower().startswith("<!doctype html>")
    # no external fetches: no http(s) src/href, no @import, no url(http...)
    assert not re.search(r'(src|href)\s*=\s*["\']https?:', page)
    assert "@import" not in page
    assert not re.search(r"url\(\s*['\"]?https?:", page)
    assert "<svg" in page
    assert "prefers-color-scheme: dark" in page
    assert chr(0x2014) not in page
