from __future__ import annotations

import json
import re

import pytest

from iam_policy_lab.account import AccountModel
from iam_policy_lab.bench import run_conformance, score_seeds
from iam_policy_lab.cli import main
from iam_policy_lab.escalation import find_escalations
from iam_policy_lab.generate import generate
from iam_policy_lab.leastpriv import parse_events

ABS_PATH = re.compile(r"(?<![A-Za-z])[A-Za-z]:[\\/]|/home/|/Users/|/tmp/|\\Users\\")


def test_generator_is_deterministic_and_uses_doc_accounts():
    a1, t1, l1 = generate(2)
    a2, t2, l2 = generate(2)
    assert json.dumps(a1, sort_keys=True) == json.dumps(a2, sort_keys=True)
    text = json.dumps([a1, l1])
    ids = set(re.findall(r"\b\d{12}\b", text))
    assert ids <= {"111122223333", "444455556666"}
    assert "AKIA" not in text.replace("AKIAIOSFODNN7EXAMPLE", "")
    assert t1["findings"] and t1["escalations"]


def test_escalation_finds_seeded_paths():
    account, truth, _ = generate(1)
    res = find_escalations(AccountModel(account, source="x"))
    want = {(t["start"], t["technique"]) for t in truth["escalations"]}
    assert want <= res.first_hops
    assert all(p.edges for p in res.paths)


def test_hardened_account_has_no_paths():
    account, _, _ = generate(3, hardened=True)
    assert not find_escalations(AccountModel(account, source="x")).first_hops


def test_bench_scores_one_seed():
    report = score_seeds([1])
    assert report["rules"]["IAM001"]["recall"] == 1.0
    assert all(r["recall"] in (1.0, None) for r in report["escalation"].values())


def test_conformance_cases_all_pass(root):
    conf = run_conformance(root / "conformance" / "cases.json")
    assert conf["total"] >= 50
    assert not conf["failed"], conf["failed"]


def test_cloudtrail_parsing():
    _, _, logs = generate(1)
    events = parse_events(logs)
    assert events and all(":" in e.action for e in events)


def _run(argv, capsys):
    code = main(argv)
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_validate_broken_policy(root, capsys):
    code, out, err = _run(["validate", str(root / "examples" / "policies" / "broken.json")], capsys)
    assert code != 0
    assert "line" in (out + err)
    assert not ABS_PATH.search(out + err)


def test_cli_simulate_scenario(root, capsys):
    code, out, _ = _run(["simulate", str(root / "examples" / "scenario.json"), "--format", "json"], capsys)
    data = json.loads(out)
    assert data and code in (0, 3)


def test_cli_generate_audit_sarif_html_in_tmp(tmp_path, capsys):
    assert main(["generate", "--seed", "2", "-o", str(tmp_path / "syn")]) == 0
    acct = tmp_path / "syn" / "account.json"
    assert acct.is_file() and (tmp_path / "syn" / "truth.json").is_file()
    sarif_out = tmp_path / "a.sarif"
    main(["audit", str(acct), "--format", "sarif", "-o", str(sarif_out)])
    doc = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert doc["runs"][0]["results"]
    html_out = tmp_path / "r.html"
    main(["audit", str(acct), "--format", "html", "-o", str(html_out)])
    page = html_out.read_text(encoding="utf-8")
    for text in (sarif_out.read_text(encoding="utf-8"), page):
        assert str(tmp_path) not in text
        assert not ABS_PATH.search(text)
    capsys.readouterr()


def test_cli_fail_on(root, capsys):
    code, _, _ = _run(["audit", str(root / "examples" / "policies" / "admin.json"), "--fail-on", "high"], capsys)
    assert code == 1


def test_cli_least_privilege_and_diff(root, tmp_path, capsys):
    syn = root / "examples" / "synthetic"
    code, out, _ = _run(["least-privilege", "--logs", str(syn / "cloudtrail.json"), "--account",
                         str(syn / "account.json"), "--principal", "role:reporting-01", "--format", "json"], capsys)
    assert code == 0 and json.loads(out)["used"]
    code, out, _ = _run(["diff", str(root / "examples" / "diff" / "old.json"),
                         str(root / "examples" / "diff" / "new.json"), "--format", "json"], capsys)
    data = json.loads(out)
    assert code == 0 and (data["broader"] or data["narrower"])


@pytest.mark.parametrize("cmd", [["--version"]])
def test_cli_version(cmd, capsys):
    with pytest.raises(SystemExit):
        main(cmd)
