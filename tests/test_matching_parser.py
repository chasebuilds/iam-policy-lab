from __future__ import annotations

import pytest

from iam_policy_lab import jsonloc
from iam_policy_lab.matching import action_matches, resource_matches
from iam_policy_lab.policy import load_policy_file, load_policy_text


@pytest.mark.parametrize(("pattern", "action", "ok"), [
    ("s3:*", "s3:GetObject", True),
    ("S3:getobject", "s3:GetObject", True),
    ("s3:Get*", "s3:GetObjectAcl", True),
    ("s3:Get*", "s3:PutObject", False),
    ("*", "iam:CreateUser", True),
    ("iam:*User", "iam:CreateUser", True),
    ("iam:*User", "iam:CreateUserPolicy", False),
    ("ec2:Describe?nstances", "ec2:DescribeInstances", True),
    ("s3:*", "s3express:CreateSession", False),
])
def test_action_wildcards(pattern, action, ok):
    assert action_matches(pattern, action) is ok


B = "arn:aws:s3:::amzn-s3-demo-bucket"


@pytest.mark.parametrize(("pattern", "resource", "ok"), [
    (f"{B}/*", f"{B}/a/b/c.txt", True),
    (f"{B}/*", B, False),
    (f"{B}*", f"{B}-logs", True),
    ("arn:aws:iam::111122223333:user/*", "arn:aws:iam::111122223333:user/team/app-user", True),
    ("arn:aws:iam::111122223333:user/*", "arn:aws:iam::444455556666:user/app-user", False),
    ("arn:aws:iam::*:role/deploy", "arn:aws:iam::444455556666:role/deploy", True),
    ("arn:aws:ec2:*:111122223333:instance/*", "arn:aws:ec2:us-east-1:111122223333:instance/i-0abc", True),
    # the wildcard in one segment does not swallow the next segment
    ("arn:aws:ec2:us-*:111122223333:instance/*", "arn:aws:ec2:eu-west-1:111122223333:instance/i-1", False),
    ("arn:aws:s3:::amzn-s3-demo-bucket/?.txt", f"{B}/a.txt", True),
    ("arn:aws:s3:::amzn-s3-demo-bucket/?.txt", f"{B}/ab.txt", False),
    ("*", f"{B}/x", True),
    (f"{B}/*", "*", False),
])
def test_resource_wildcards(pattern, resource, ok):
    assert resource_matches(pattern, resource) is ok


def test_json_reader_tracks_lines_and_duplicates():
    text = '{\n  "a": 1,\n  "b": {\n    "c": [1, 2]\n  },\n  "a": 2\n}'
    data = jsonloc.loads(text)
    assert data.key_lines["b"] == 3
    assert data["b"].line == 3
    assert data.duplicate_keys and data.duplicate_keys[0][0] == "a"


def test_json_syntax_error_has_line():
    with pytest.raises(jsonloc.JsonLocError) as exc:
        jsonloc.loads('{\n  "Version": "2012-10-17",\n  "Statement": [\n    {"Effect": "Allow",}\n  ]\n}')
    assert exc.value.line == 4


def test_validation_errors_carry_line_hints(root):
    pol = load_policy_file(root / "examples" / "policies" / "broken.json")
    msgs = {i.message: i.line for i in pol.issues}
    assert pol.errors
    joined = " ".join(msgs)
    assert "Effect" in joined
    assert "NotAction" in joined
    assert "StringEquals" in joined  # did-you-mean hint for StringEqualz
    assert all(line for line in msgs.values())


def test_principal_not_allowed_in_identity_policy():
    text = ('{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", '
            '"Action": "s3:GetObject", "Resource": "*"}]}')
    pol = load_policy_text(text, name="x", kind="identity")
    assert any("Principal" in i.message for i in pol.errors)


def test_rcp_rules():
    text = ('{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Principal": "*", '
            '"NotAction": "s3:GetObject", "Resource": "*"}]}')
    pol = load_policy_text(text, name="r", kind="rcp")
    assert any("NotAction" in i.message for i in pol.errors)


def test_bad_resource_arn_is_an_error():
    text = '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "bucket/*"}]}'
    pol = load_policy_text(text, name="x")
    assert pol.errors and pol.errors[0].line == 1
