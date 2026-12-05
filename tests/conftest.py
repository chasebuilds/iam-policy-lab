from __future__ import annotations

from pathlib import Path

import pytest

from iam_policy_lab.evaluator import PolicySet, PrincipalInfo, Request, evaluate
from iam_policy_lab.policy import parse_policy

ROOT = Path(__file__).resolve().parent.parent
ACCT = "111122223333"
OTHER = "444455556666"
USER = f"arn:aws:iam::{ACCT}:user/app-user"
BUCKET_ARN = "arn:aws:s3:::amzn-s3-demo-bucket"


def pol(*statements, kind: str = "identity", name: str = "p", version: str = "2012-10-17"):
    p = parse_policy({"Version": version, "Statement": list(statements)}, name=name, kind=kind, source=name)
    assert not p.errors, [i.message for i in p.errors]
    return p


def allow(action, resource="*", **extra):
    return {"Effect": "Allow", "Action": action, "Resource": resource, **extra}


def deny(action, resource="*", **extra):
    return {"Effect": "Deny", "Action": action, "Resource": resource, **extra}


def decide(ps: PolicySet, action: str, resource: str = "*", principal: str = USER, context=None,
           resource_account: str | None = ACCT, **kw):
    req = Request(PrincipalInfo.from_arn(principal, **kw), action, resource, dict(context or {}),
                  resource_account=resource_account)
    return evaluate(req, ps)


@pytest.fixture
def root() -> Path:
    return ROOT
