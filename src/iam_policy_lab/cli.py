"""Command line interface. Every command reads local JSON files only."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__, jsonloc
from .account import AccountModel
from .audit import SEVERITY_ORDER, audit_account, audit_policy, sort_findings
from .escalation import find_escalations
from .paths import display_path
from .policy import PolicyError, load_policy_file
from .report import json_dump, sarif, text_escalation, text_findings

FORMATS = ["text", "json", "sarif", "html"]


def _write(text: str, out: str | None):
    if out:
        p = Path(out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        print(f"wrote {display_path(p)}", file=sys.stderr)
    else:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")


def _is_account(path: Path) -> bool:
    try:
        data = json.loads(path.read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return False
    return isinstance(data, dict) and ("users" in data or "roles" in data or str(data.get("schema", "")).startswith(
        "iam-policy-lab/account"))


def _context(pairs: list[str] | None) -> dict:
    ctx: dict = {}
    for pair in pairs or []:
        key, _, val = pair.partition("=")
        if "," in val:
            ctx[key] = [v for v in val.split(",") if v]
        else:
            ctx[key] = val
    return ctx


# ------------------------------------------------------------------ commands

def cmd_validate(args) -> int:
    bad = 0
    out = []
    for f in args.files:
        try:
            pol = load_policy_file(Path(f), kind=args.kind)
            issues = pol.issues
            label = f"{display_path(f)} ({pol.kind})"
        except PolicyError as exc:
            issues, label = exc.issues, display_path(f)
        errors = [i for i in issues if i.severity == "error"]
        bad += bool(errors)
        if args.format == "json":
            out.append({"file": display_path(f), "valid": not errors, "issues": [i.to_dict() for i in issues]})
        else:
            print(f"{label}: {'OK' if not errors else 'INVALID'}")
            for i in issues:
                print(f"  {i.severity}: line {i.line or '?'}: {i.message}")
    if args.format == "json":
        _write(json_dump(out), None)
    return 1 if bad else 0


def cmd_simulate(args) -> int:
    from .evaluator import PolicySet, Request, evaluate
    from .scenario import account_request, load_scenario, principal_from

    if args.scenario:
        decisions = load_scenario(Path(args.scenario))
    elif args.account:
        model = AccountModel.load(args.account)
        decisions = [account_request(model, args.principal, args.action, args.resource or "*",
                                     _context(args.context), args.resource_account)]
    else:
        if not (args.principal and args.action):
            print("simulate needs a scenario file, --account, or --policy with --principal and --action",
                  file=sys.stderr)
            return 2
        ps = PolicySet(identity=[load_policy_file(Path(p), kind="identity") for p in args.policy or []],
                       boundary=load_policy_file(Path(args.boundary), kind="boundary") if args.boundary else None,
                       resource=load_policy_file(Path(args.resource_policy), kind="resource")
                       if args.resource_policy else None,
                       scps=[[load_policy_file(Path(p), kind="scp") for p in args.scp]] if args.scp else [])
        req = Request(principal_from(args.principal), args.action, args.resource or "*", _context(args.context),
                      resource_account=args.resource_account)
        decisions = [evaluate(req, ps)]
    if args.format == "json":
        _write(json_dump([d.to_dict() for d in decisions]), args.output)
    else:
        parts = []
        for d in decisions:
            r = d.request
            parts.append(f"{r.principal.arn} -> {r.action} on {r.resource}\n{d.explain()}")
        _write("\n\n".join(parts), args.output)
    return 0 if all(d.allowed for d in decisions) else 3


def _ask_requests(model) -> list[tuple[str, str]]:
    reqs = [("iam:CreateUser", "*"), ("iam:AttachUserPolicy", f"arn:aws:iam::{model.account_id}:user/example-user"),
            ("ec2:TerminateInstances", "*"), ("kms:Decrypt", "*")]
    for res in list(model.resources.values())[:4]:
        action = {"s3": "s3:GetObject", "sqs": "sqs:SendMessage", "sns": "sns:Publish",
                  "secretsmanager": "secretsmanager:GetSecretValue"}.get(res.type, f"{res.type}:Get")
        reqs.append((action, res.arn + "/example.txt" if res.type == "s3" else res.arn))
    for r in list(model.roles.values())[:3]:
        reqs.append(("sts:AssumeRole", r.arn))
    for f in model.functions[:1]:
        reqs.append(("lambda:UpdateFunctionCode", f.arn))
    return reqs


def cmd_audit(args) -> int:
    findings = []
    model = None
    for f in args.paths:
        p = Path(f)
        if _is_account(p):
            model = AccountModel.load(p)
            findings += audit_account(model)
            continue
        try:
            pol = load_policy_file(p, kind=args.kind)
        except PolicyError as exc:
            from .audit import issues_to_findings
            findings += issues_to_findings(exc.issues, p.stem, display_path(p))
            continue
        ctx = {"attached_to": {args.attached_to}} if args.attached_to else {}
        findings += audit_policy(pol, ctx, owner_account=args.account_id)
    findings = sort_findings(findings)
    if args.min_severity:
        floor = SEVERITY_ORDER[args.min_severity]
        findings = [f for f in findings if SEVERITY_ORDER[f.severity] >= floor]
    esc = None
    if model is not None and not args.no_escalation and args.format != "sarif":
        esc = find_escalations(model)
    if args.format == "json":
        _write(json_dump({"tool": "iam-policy-lab", "version": __version__,
                          "findings": [x.to_dict() for x in findings],
                          "escalation": esc.to_dict() if esc else None}), args.output)
    elif args.format == "sarif":
        _write(json_dump(sarif(findings)), args.output)
    elif args.format == "html":
        from .html_report import build_ask, render
        from .scenario import account_request

        ask = None
        notes = _notes(model)
        if model is not None:
            principals = model.principal_nodes()[:60]
            ask = build_ask(model, principals, _ask_requests(model), account_request)
        src = ", ".join(display_path(p) for p in args.paths)
        _write(render(args.title or "Policy audit", src, findings, esc, ask, notes,
                      bool(model and model.synthetic)), args.output)
    else:
        text = text_findings(findings)
        if esc:
            text += "\n\n" + text_escalation(esc)
        _write(text, args.output)
    if args.fail_on:
        floor = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[f.severity] >= floor for f in findings):
            return 1
    return 0


def _notes(model) -> list[str]:
    notes = [
        "Offline: the tool reads JSON files and never calls AWS or reads local AWS credentials.",
        "The evaluator follows the documented order: explicit deny, RCPs, SCPs, resource-based policy, "
        "identity-based policy, permissions boundary, session policy.",
        "It does not model every service-specific condition key, resource-type nuance, or the full AWS action "
        "list. Request context values are whatever the report used (TLS on; with or without MFA).",
        "Escalation paths come from a small model of publicly documented techniques (Rhino Security Labs list). "
        "A path means the policies allow each step; real preconditions such as an existing instance profile "
        "are not checked.",
        "Heuristic rules (IAM005 MFA, IAM008 ExternalId) flag things worth a look, not proven problems.",
    ]
    if model is not None and model.synthetic:
        notes.insert(0, "This account is synthetic, made by iam-policy-lab generate. Account ids are the AWS "
                        "documentation placeholders.")
    return notes


def cmd_escalate(args) -> int:
    model = AccountModel.load(args.account)
    res = find_escalations(model, _context(args.context), args.max_depth)
    if args.format == "json":
        _write(json_dump(res.to_dict()), args.output)
    else:
        _write(text_escalation(res), args.output)
    return 0


def cmd_least(args) -> int:
    from .leastpriv import least_privilege, parse_events

    events = parse_events(jsonloc.loads(Path(args.logs).read_text(encoding="utf-8-sig")))
    principal = args.principal
    if args.account:
        model = AccountModel.load(args.account)
        node = args.principal
        if node and not node.startswith("arn:"):
            kind, name = node.split(":", 1)
            pols = model.role_policies(name) if kind == "role" else model.user_policies(name)
            principal = model.node_arn(node)
        else:
            print("--account needs --principal role:NAME or user:NAME", file=sys.stderr)
            return 2
    else:
        pols = [load_policy_file(Path(p), kind="identity") for p in args.policy]
    res = least_privilege(pols, events, principal, args.narrow_resources)
    if args.format == "json":
        _write(json_dump(res.to_dict()), args.output)
        return 0
    lines = [f"Principal: {res.principal}", f"Events: {res.events} ({res.window[0]} to {res.window[1]})",
             f"Used actions ({len(res.used)}): {', '.join(res.used) or 'none'}"]
    if res.denied:
        lines.append(f"Denied in logs: {', '.join(res.denied)}")
    lines.append("Never used patterns:")
    lines += [f"  - {u['policy']} / {u['statement']}: {u['pattern']}" for u in res.unused_patterns] or ["  (none)"]
    if res.unused_examples:
        shown = res.unused_examples[:25]
        lines.append(f"Allowed but unused (sample, {len(res.unused_examples)} total): {', '.join(shown)}")
    lines += ["", "Proposed narrowed policy:", json.dumps(res.narrowed, indent=2), ""]
    lines += [f"note: {n}" for n in res.notes]
    _write("\n".join(lines), args.output)
    return 0


def cmd_diff(args) -> int:
    from .leastpriv import semantic_diff

    old = [load_policy_file(Path(args.old))]
    new = [load_policy_file(Path(args.new))]
    res = semantic_diff(old, new, _context(args.context))
    if args.format == "json":
        _write(json_dump(res.to_dict()), args.output)
        return 0
    lines = [f"Semantic diff: {display_path(args.old)} -> {display_path(args.new)} "
             f"({res.checked} concrete requests checked)"]
    for title, rows in (("BROADER (allowed now, denied before)", res.broader),
                        ("NARROWER (denied now, allowed before)", res.narrower)):
        lines.append(f"\n{title}: {len(rows)} action(s)")
        for r in rows:
            more = f" (+{r['more']} more)" if r["more"] else ""
            lines.append(f"  {r['action']} on {', '.join(r['resources'])}{more}")
    if not res.broader and not res.narrower:
        lines.append("\nNo difference on the requests checked.")
    lines += [""] + [f"note: {n}" for n in res.notes]
    _write("\n".join(lines), args.output)
    return 0


def cmd_generate(args) -> int:
    from .generate import write

    paths = write(Path(args.output), args.seed, args.hardened)
    for p in paths:
        print(f"wrote {display_path(p)}")
    print("All data is synthetic (AWS documentation placeholder account ids).")
    return 0


def cmd_bench(args) -> int:
    from .bench import markdown, run_conformance, score_seeds

    report = score_seeds(args.seeds)
    conf = None
    cpath = Path(args.conformance) if args.conformance else Path("conformance/cases.json")
    if cpath.exists():
        conf = run_conformance(cpath)
    if args.format == "json":
        _write(json_dump({"scores": report, "conformance": conf}), args.output)
    else:
        _write(markdown(report, conf), args.output)
    return 0 if conf is None or not conf["failed"] else 1


# ------------------------------------------------------------------ parser

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="iam-policy-lab", description="Offline AWS IAM policy evaluator and auditor. "
                                "Reads JSON files only; never calls AWS.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("validate", help="parse and validate policy files")
    s.add_argument("files", nargs="+")
    s.add_argument("--kind", choices=["identity", "resource", "trust", "boundary", "session", "scp", "rcp"])
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.set_defaults(func=cmd_validate)

    s = sub.add_parser("simulate", help="evaluate requests and explain each decision")
    s.add_argument("scenario", nargs="?", help="scenario JSON file")
    s.add_argument("--account", help="account model JSON")
    s.add_argument("--policy", action="append", help="identity policy file (repeatable)")
    s.add_argument("--boundary")
    s.add_argument("--resource-policy")
    s.add_argument("--scp", action="append")
    s.add_argument("--principal", help="principal ARN, or user:NAME / role:NAME with --account")
    s.add_argument("--action")
    s.add_argument("--resource")
    s.add_argument("--resource-account")
    s.add_argument("--context", action="append", help="KEY=VALUE (comma separated for multivalued keys)")
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_simulate)

    s = sub.add_parser("audit", help="audit policy files or an account model")
    s.add_argument("paths", nargs="+")
    s.add_argument("--kind", choices=["identity", "resource", "trust", "boundary", "session", "scp", "rcp"])
    s.add_argument("--attached-to", choices=["user", "role", "group"])
    s.add_argument("--account-id", help="owner account id for standalone trust policies (IAM008)")
    s.add_argument("--format", choices=FORMATS, default="text")
    s.add_argument("--min-severity", choices=list(SEVERITY_ORDER))
    s.add_argument("--fail-on", choices=list(SEVERITY_ORDER))
    s.add_argument("--no-escalation", action="store_true")
    s.add_argument("--title")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_audit)

    s = sub.add_parser("report", help="HTML report for an account model (same as audit --format html)")
    s.add_argument("paths", nargs="+")
    s.add_argument("-o", "--output", default="out/report.html")
    s.add_argument("--title")
    s.set_defaults(func=cmd_audit, format="html", kind=None, attached_to=None, account_id=None, min_severity=None,
                   fail_on=None, no_escalation=False)

    s = sub.add_parser("escalate", help="find privilege-escalation paths in an account model")
    s.add_argument("account")
    s.add_argument("--context", action="append")
    s.add_argument("--max-depth", type=int, default=4)
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_escalate)

    s = sub.add_parser("least-privilege", help="unused permissions from CloudTrail-style logs")
    s.add_argument("--logs", required=True)
    s.add_argument("--policy", action="append", default=[])
    s.add_argument("--account")
    s.add_argument("--principal", help="principal ARN to filter logs, or role:NAME / user:NAME with --account")
    s.add_argument("--narrow-resources", action="store_true")
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_least)

    s = sub.add_parser("diff", help="semantic diff between two identity policies")
    s.add_argument("old")
    s.add_argument("new")
    s.add_argument("--context", action="append")
    s.add_argument("--format", choices=["text", "json"], default="text")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_diff)

    s = sub.add_parser("generate", help="write a synthetic account, ground truth and logs")
    s.add_argument("--seed", type=int, default=1)
    s.add_argument("--hardened", action="store_true")
    s.add_argument("-o", "--output", default="out/synthetic")
    s.set_defaults(func=cmd_generate)

    s = sub.add_parser("bench", help="precision/recall on synthetic seeds plus AWS-doc conformance cases")
    s.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3])
    s.add_argument("--conformance")
    s.add_argument("--format", choices=["md", "json"], default="md")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_bench)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except PolicyError as exc:
        print(f"error: {exc}", file=sys.stderr)
        for i in exc.issues:
            print(f"  line {i.line or '?'}: {i.message}", file=sys.stderr)
        return 2
    except (OSError, jsonloc.JsonLocError, KeyError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

