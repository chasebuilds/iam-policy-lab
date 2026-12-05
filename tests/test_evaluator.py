from __future__ import annotations

from conftest import ACCT, OTHER, USER, allow, decide, deny, pol
from iam_policy_lab.evaluator import PolicySet

BUCKET = "arn:aws:s3:::amzn-s3-demo-bucket"


def test_default_deny_with_no_policies():
    d = decide(PolicySet(), "s3:GetObject", f"{BUCKET}/a")
    assert not d.allowed
    assert d.reason == "implicit-deny"


def test_explicit_deny_beats_allow():
    ps = PolicySet(identity=[pol(allow("s3:*", f"{BUCKET}/*")), pol(deny("s3:DeleteObject", f"{BUCKET}/*"))])
    assert decide(ps, "s3:GetObject", f"{BUCKET}/a").allowed
    d = decide(ps, "s3:DeleteObject", f"{BUCKET}/a")
    assert not d.allowed and d.reason == "explicit-deny"
    assert "explicit" in d.label.lower()
    assert d.explain()


def test_explicit_deny_in_resource_policy_beats_identity_allow():
    res = pol({"Effect": "Deny", "Principal": "*", "Action": "s3:GetObject", "Resource": f"{BUCKET}/*"},
              kind="resource")
    ps = PolicySet(identity=[pol(allow("s3:GetObject", f"{BUCKET}/*"))], resource=res)
    assert decide(ps, "s3:GetObject", f"{BUCKET}/a").reason == "explicit-deny"


def test_notaction_allow_covers_everything_else():
    ps = PolicySet(identity=[pol({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"})])
    assert decide(ps, "ec2:RunInstances").allowed
    assert not decide(ps, "iam:CreateUser").allowed


def test_notaction_deny_with_allow():
    ps = PolicySet(identity=[pol(allow("*")), pol({"Effect": "Deny", "NotAction": ["s3:Get*"], "Resource": "*"})])
    assert decide(ps, "s3:GetObject", f"{BUCKET}/k").allowed
    assert decide(ps, "s3:PutObject", f"{BUCKET}/k").reason == "explicit-deny"


def test_notresource():
    ps = PolicySet(identity=[pol({"Effect": "Allow", "Action": "s3:*", "NotResource": f"{BUCKET}/secret/*"})])
    assert decide(ps, "s3:GetObject", f"{BUCKET}/public/a").allowed
    assert not decide(ps, "s3:GetObject", f"{BUCKET}/secret/a").allowed


def test_boundary_is_an_intersection():
    ident = pol(allow(["s3:*", "iam:*"]))
    boundary = pol(allow("s3:*"), kind="boundary")
    ps = PolicySet(identity=[ident], boundary=boundary)
    assert decide(ps, "s3:ListBucket", BUCKET).allowed
    d = decide(ps, "iam:CreateUser")
    assert not d.allowed and d.layer == "boundary"


def test_boundary_alone_grants_nothing():
    ps = PolicySet(boundary=pol(allow("*"), kind="boundary"))
    assert not decide(ps, "s3:ListBucket", BUCKET).allowed


def test_scp_levels_must_all_allow():
    root_level = [pol(allow("*"), kind="scp", name="FullAWSAccess")]
    ou_level = [pol(allow(["s3:*", "ec2:*"]), kind="scp", name="ou")]
    ps = PolicySet(identity=[pol(allow("*"))], scps=[root_level, ou_level])
    assert decide(ps, "ec2:RunInstances").allowed
    d = decide(ps, "iam:CreateUser")
    assert not d.allowed and d.layer.lower().startswith("scp")


def test_scp_deny_wins_over_admin():
    ps = PolicySet(identity=[pol(allow("*"))],
                   scps=[[pol(allow("*"), kind="scp"), pol(deny("organizations:LeaveOrganization"), kind="scp")]])
    assert decide(ps, "organizations:LeaveOrganization").reason == "explicit-deny"


def test_boundary_and_scp_together():
    ps = PolicySet(identity=[pol(allow("*"))], boundary=pol(allow(["s3:*", "iam:*"]), kind="boundary"),
                   scps=[[pol(allow(["s3:*", "ec2:*"]), kind="scp")]])
    assert decide(ps, "s3:GetObject", f"{BUCKET}/a").allowed
    assert not decide(ps, "ec2:RunInstances").allowed  # boundary
    assert not decide(ps, "iam:CreateUser").allowed  # scp


def test_session_policy_limits_role_session():
    role = f"arn:aws:sts::{ACCT}:assumed-role/app/s1"
    ps = PolicySet(identity=[pol(allow("*"))], session=[pol(allow("s3:GetObject"), kind="session")])
    assert decide(ps, "s3:GetObject", f"{BUCKET}/a", principal=role).allowed
    assert not decide(ps, "s3:PutObject", f"{BUCKET}/a", principal=role).allowed


def test_same_account_resource_policy_grant_to_user_is_enough():
    res = pol({"Effect": "Allow", "Principal": {"AWS": USER}, "Action": "s3:GetObject", "Resource": f"{BUCKET}/*"},
              kind="resource")
    assert decide(PolicySet(resource=res), "s3:GetObject", f"{BUCKET}/a").allowed


def test_cross_account_needs_both_sides():
    other_user = f"arn:aws:iam::{OTHER}:user/other-user"
    res = pol({"Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{OTHER}:root"}, "Action": "s3:GetObject",
               "Resource": f"{BUCKET}/*"}, kind="resource")
    only_res = PolicySet(resource=res)
    both = PolicySet(identity=[pol(allow("s3:GetObject", f"{BUCKET}/*"))], resource=res)
    assert not decide(only_res, "s3:GetObject", f"{BUCKET}/a", principal=other_user).allowed
    assert decide(both, "s3:GetObject", f"{BUCKET}/a", principal=other_user).allowed


def test_rcp_denies_insecure_transport_for_s3_only():
    rcp_levels = [[pol({"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}, kind="rcp",
                       name="RCPFullAWSAccess"),
                   pol({"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*",
                        "Condition": {"BoolIfExists": {"aws:SecureTransport": "false"}}}, kind="rcp")]]
    ps = PolicySet(identity=[pol(allow("*"))], rcps=rcp_levels)
    assert not decide(ps, "s3:GetObject", f"{BUCKET}/a", context={"aws:SecureTransport": "false"}).allowed
    assert decide(ps, "s3:GetObject", f"{BUCKET}/a", context={"aws:SecureTransport": "true"}).allowed
    assert decide(ps, "ec2:RunInstances", context={"aws:SecureTransport": "false"}).allowed


def test_steps_are_recorded():
    d = decide(PolicySet(identity=[pol(allow("s3:GetObject"))]), "s3:GetObject", f"{BUCKET}/a")
    data = d.to_dict()
    assert data["decision"] == "allow"
    assert data["steps"] and all("layer" in s or "name" in s or s for s in data["steps"])
