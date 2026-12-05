from __future__ import annotations

from conftest import BUCKET_ARN, USER, allow, decide, pol
from iam_policy_lab.conditions import evaluate_condition, evaluate_condition_json, parse_operator
from iam_policy_lab.evaluator import PolicySet


def test_missing_key_is_false_but_ifexists_is_true():
    assert not evaluate_condition("StringEquals", "aws:RequestedRegion", ["us-east-1"], {}).ok
    assert evaluate_condition("StringEqualsIfExists", "aws:RequestedRegion", ["us-east-1"], {}).ok
    ctx = {"aws:requestedregion": "eu-west-1"}
    assert not evaluate_condition("StringEqualsIfExists", "aws:RequestedRegion", ["us-east-1"], ctx).ok


def test_negated_operator_on_missing_key_is_true():
    assert evaluate_condition("StringNotEquals", "aws:RequestedRegion", ["us-east-1"], {}).ok


def test_forallvalues_empty_and_missing_set_is_true():
    assert evaluate_condition("ForAllValues:StringEquals", "aws:TagKeys", ["env"], {}).ok
    assert evaluate_condition("ForAllValues:StringEquals", "aws:TagKeys", ["env"], {"aws:tagkeys": []}).ok
    assert not evaluate_condition("ForAllValues:StringEquals", "aws:TagKeys", ["env"],
                                  {"aws:tagkeys": ["env", "owner"]}).ok


def test_foranyvalue_missing_is_false():
    assert not evaluate_condition("ForAnyValue:StringEquals", "aws:TagKeys", ["env"], {}).ok
    assert evaluate_condition("ForAnyValue:StringEquals", "aws:TagKeys", ["env"], {"aws:tagkeys": ["x", "env"]}).ok


def test_null_operator():
    assert evaluate_condition("Null", "aws:TokenIssueTime", ["true"], {}).ok
    assert not evaluate_condition("Null", "aws:TokenIssueTime", ["true"], {"aws:tokenissuetime": "x"}).ok


def test_ip_address_cidr():
    ok = evaluate_condition("IpAddress", "aws:SourceIp", ["203.0.113.0/24"], {"aws:sourceip": "203.0.113.77"})
    bad = evaluate_condition("IpAddress", "aws:SourceIp", ["203.0.113.0/24"], {"aws:sourceip": "198.51.100.1"})
    v6 = evaluate_condition("IpAddress", "aws:SourceIp", ["2001:db8::/32"], {"aws:sourceip": "2001:db8::1"})
    notip = evaluate_condition("NotIpAddress", "aws:SourceIp", ["203.0.113.0/24"], {"aws:sourceip": "198.51.100.1"})
    assert ok.ok and not bad.ok and v6.ok and notip.ok


def test_numeric_date_bool_and_like():
    assert evaluate_condition("NumericLessThanEquals", "s3:max-keys", ["10"], {"s3:max-keys": "10"}).ok
    assert evaluate_condition("DateGreaterThan", "aws:CurrentTime", ["2020-01-01T00:00:00Z"],
                              {"aws:currenttime": "2024-06-01T00:00:00Z"}).ok
    assert evaluate_condition("Bool", "aws:MultiFactorAuthPresent", ["true"],
                              {"aws:multifactorauthpresent": "true"}).ok
    assert evaluate_condition("StringLike", "s3:prefix", ["home/*"], {"s3:prefix": "home/app-user/x"}).ok
    assert evaluate_condition("StringEqualsIgnoreCase", "aws:username", ["APP-USER"], {"aws:username": "app-user"}).ok


def test_parse_operator():
    op = parse_operator("ForAnyValue:StringLikeIfExists")
    assert op.set_op == "ForAnyValue" and op.base == "StringLike" and op.if_exists
    assert parse_operator("StringEqualz") is None


def test_condition_json_ands_keys():
    block = {"StringEquals": {"aws:RequestedRegion": ["us-east-1", "us-west-2"]},
             "Bool": {"aws:SecureTransport": "true"}}
    assert evaluate_condition_json(block, {"aws:RequestedRegion": "us-west-2", "aws:SecureTransport": "true"})
    assert not evaluate_condition_json(block, {"aws:RequestedRegion": "us-west-2", "aws:SecureTransport": "false"})


def test_ifexists_in_policy_allows_when_key_absent():
    p = pol(allow("ec2:RunInstances", Condition={"StringEqualsIfExists": {"ec2:InstanceType": "t3.micro"}}))
    ps = PolicySet(identity=[p])
    assert decide(ps, "ec2:RunInstances").allowed
    assert not decide(ps, "ec2:RunInstances", context={"ec2:InstanceType": "m5.large"}).allowed


def test_policy_variable_username():
    p = pol(allow("s3:*", f"{BUCKET_ARN}/home/${{aws:username}}/*"))
    ps = PolicySet(identity=[p])
    assert decide(ps, "s3:GetObject", f"{BUCKET_ARN}/home/app-user/notes.txt").allowed
    assert not decide(ps, "s3:GetObject", f"{BUCKET_ARN}/home/other-user/notes.txt").allowed


def test_policy_variable_needs_version_2012():
    p = pol(allow("s3:*", f"{BUCKET_ARN}/home/${{aws:username}}/*"), version="2008-10-17")
    ps = PolicySet(identity=[p])
    assert not decide(ps, "s3:GetObject", f"{BUCKET_ARN}/home/app-user/notes.txt").allowed
    assert decide(ps, "s3:GetObject", f"{BUCKET_ARN}/home/${{aws:username}}/notes.txt").allowed


def test_policy_variable_default_and_principal_tag():
    p = pol(allow("s3:GetObject", f"{BUCKET_ARN}/${{aws:PrincipalTag/team, 'shared'}}/*"))
    ps = PolicySet(identity=[p])
    assert decide(ps, "s3:GetObject", f"{BUCKET_ARN}/shared/a").allowed
    assert decide(ps, "s3:GetObject", f"{BUCKET_ARN}/blue/a", tags={"team": "blue"}).allowed


def test_missing_variable_matches_nothing():
    p = pol(allow("s3:GetObject", f"{BUCKET_ARN}/${{aws:PrincipalTag/team}}/*"))
    assert not decide(PolicySet(identity=[p]), "s3:GetObject", f"{BUCKET_ARN}/x/a").allowed


def test_variable_in_condition():
    p = pol(allow("iam:ChangePassword", Condition={"StringEquals": {"aws:username": "${aws:username}"}}))
    assert decide(PolicySet(identity=[p]), "iam:ChangePassword", principal=USER).allowed
