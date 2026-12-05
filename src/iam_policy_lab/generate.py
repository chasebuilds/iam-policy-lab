"""Synthetic account generator with seeded misconfigurations and escalation paths.

Everything here is made up. Account ids are the AWS documentation placeholders
111122223333 (the account) and 444455556666 (an outside partner). The generator writes a
ground-truth file next to the account so the auditor and path finder can be scored.
The same person wrote the generator and the auditor, so scores measure internal
consistency, not real-world accuracy.
"""

from __future__ import annotations

import json
import random
from dataclasses import dataclass, field
from pathlib import Path

from .audit import sensitive_actions

ACCOUNT = "111122223333"
PARTNER = "444455556666"
P = "aws"
V = "2012-10-17"
ADMIN_POLICY = "AdminAccess"
TEAMS = ["dev", "data", "ops", "qa", "analyst", "build", "web", "ml"]


def doc(*stmts) -> dict:
    return {"Version": V, "Statement": list(stmts)}


def allow(actions, resources="*", **extra) -> dict:
    st = {"Effect": "Allow", "Action": actions, "Resource": resources}
    st.update(extra)
    return st


def mfa_cond() -> dict:
    return {"Bool": {"aws:MultiFactorAuthPresent": "true"}}


@dataclass
class Builder:
    rng: random.Random
    hardened: bool = False
    managed: list = field(default_factory=list)
    users: list = field(default_factory=list)
    groups: list = field(default_factory=list)
    roles: list = field(default_factory=list)
    resources: list = field(default_factory=list)
    functions: list = field(default_factory=list)
    truth_findings: list = field(default_factory=list)
    truth_paths: list = field(default_factory=list)
    _n: dict = field(default_factory=dict)
    _sensitive: frozenset = field(default_factory=lambda: frozenset(sensitive_actions()))

    # ------------------------------------------------------------ naming and arns
    def name(self, prefix: str) -> str:
        self._n[prefix] = self._n.get(prefix, 0) + 1
        return f"{prefix}-{self._n[prefix]:02d}"

    def team_user(self) -> str:
        return self.name(self.rng.choice(TEAMS))

    @staticmethod
    def arn(kind: str, name: str) -> str:
        return f"arn:{P}:iam::{ACCOUNT}:{kind}/{name}"

    def expect(self, rule: str, locator: str, note: str = ""):
        self.truth_findings.append({"rule_id": rule, "locator": locator, "note": note})

    def expect_path(self, start: str, technique: str, note: str = ""):
        self.truth_paths.append({"start": start, "technique": technique, "note": note})

    def _check_mfa(self, locator: str, document: dict):
        """Users and groups: a sensitive action (exact name) without an MFA condition is an IAM005 case."""
        for st in document["Statement"]:
            if st["Effect"] != "Allow" or "NotAction" in st:
                continue
            acts = st["Action"] if isinstance(st["Action"], list) else [st["Action"]]
            if "*" in acts:
                continue
            cond_keys = {k.lower() for block in st.get("Condition", {}).values() for k in block}
            if "aws:multifactorauthpresent" in cond_keys:
                continue
            if any(a in self._sensitive for a in acts):
                self.expect("IAM005", locator, "sensitive action without MFA")
                return

    # ------------------------------------------------------------ entities
    def add_managed(self, name: str, document: dict, other_versions=None) -> str:
        entry = {"name": name, "arn": self.arn("policy", name), "document": document}
        if other_versions:
            entry["other_versions"] = other_versions
        self.managed.append(entry)
        return name

    def add_user(self, name: str, inline=(), managed=(), boundary=None, console=False, tags=None) -> str:
        pols = []
        for pname, d in inline:
            pols.append({"name": pname, "document": d})
            self._check_mfa(f"users/{name}/inline/{pname}", d)
        self.users.append({"name": name, "managed": list(managed), "inline": pols, "boundary": boundary,
                           "console": console, "tags": tags or {"team": name.split("-")[0]}})
        return f"user:{name}"

    def add_group(self, name: str, inline=(), managed=(), members=()) -> str:
        pols = []
        for pname, d in inline:
            pols.append({"name": pname, "document": d})
            self._check_mfa(f"groups/{name}/inline/{pname}", d)
        self.groups.append({"name": name, "managed": list(managed), "inline": pols, "members": list(members)})
        return name

    def add_role(self, name: str, trust: dict, inline=(), managed=(), boundary=None) -> str:
        self.roles.append({"name": name, "trust": trust, "managed": list(managed),
                           "inline": [{"name": p, "document": d} for p, d in inline], "boundary": boundary})
        return f"role:{name}"

    def service_trust(self, service: str) -> dict:
        return doc({"Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"})

    def user_trust(self, user: str, **extra) -> dict:
        st = {"Effect": "Allow", "Principal": {"AWS": self.arn("user", user)}, "Action": "sts:AssumeRole"}
        st.update(extra)
        return doc(st)

    def admin_role(self, prefix: str, service: str) -> str:
        name = self.name(prefix)
        self.add_role(name, self.service_trust(service), managed=[ADMIN_POLICY])
        return name

    def admin_user(self, console: bool) -> str:
        name = self.name("ops-admin")
        self.add_user(name, inline=[("full", doc(allow("*")))], console=console)
        self.expect("IAM001", f"users/{name}/inline/full", "admin user (escalation target)")
        return name


def _baseline(b: Builder):
    b.add_managed(ADMIN_POLICY, doc(allow("*")))
    b.expect("IAM001", f"managed/{ADMIN_POLICY}", "break-glass admin policy, intended")
    b.add_managed("DevBoundary", doc(allow(["s3:*", "logs:*", "cloudwatch:*", "dynamodb:*"])))
    b.add_managed("ReadAppData", doc(
        allow(["s3:GetObject", "s3:ListBucket"], [f"arn:{P}:s3:::example-app-data",
                                                   f"arn:{P}:s3:::example-app-data/*"])))
    b.add_managed("LogsWriter", doc(allow(["logs:CreateLogStream", "logs:PutLogEvents"],
                                          f"arn:{P}:logs:us-east-1:{ACCOUNT}:log-group:/app/*")))
    b.add_role("admin-breakglass", doc({"Effect": "Allow", "Principal": {"AWS": f"arn:{P}:iam::{ACCOUNT}:root"},
                                        "Action": "sts:AssumeRole", "Condition": mfa_cond()}),
               managed=[ADMIN_POLICY])
    for _ in range(b.rng.randint(4, 8)):
        b.add_user(b.team_user(), managed=["ReadAppData"], console=b.rng.random() < 0.5)
    for _ in range(b.rng.randint(2, 4)):
        name = b.name("app")
        b.add_role(name, b.service_trust(b.rng.choice(["lambda.amazonaws.com", "ec2.amazonaws.com"])),
                   managed=["ReadAppData", "LogsWriter"])
        if b.rng.random() < 0.6:
            b.functions.append({"arn": f"arn:{P}:lambda:us-east-1:{ACCOUNT}:function:{name}-fn", "role": name})
    b.resources.append({"arn": f"arn:{P}:s3:::example-app-data", "type": "s3", "policy": doc(
        {"Sid": "DenyInsecure", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": [f"arn:{P}:s3:::example-app-data", f"arn:{P}:s3:::example-app-data/*"],
         "Condition": {"Bool": {"aws:SecureTransport": "false"}}})})


def _decoys(b: Builder):
    """Safe lookalikes. None of these should produce a finding or a path (except noted MFA truth)."""
    r = b.rng
    mfa = {"Condition": mfa_cond()}
    for _ in range(r.randint(1, 2)):
        u = b.team_user()
        b.add_user(u, inline=[("bucket-admin", doc(allow("s3:*", [f"arn:{P}:s3:::example-{u}",
                                                                   f"arn:{P}:s3:::example-{u}/*"])))])
    for _ in range(r.randint(1, 2)):
        role = b.name("app")
        b.add_role(role, b.service_trust("lambda.amazonaws.com"), managed=["LogsWriter"])
        u = b.team_user()
        b.add_user(u, inline=[("pass-one", doc(allow("iam:PassRole", b.arn("role", role),
                                                     Condition={"StringEquals": {
                                                         "iam:PassedToService": "lambda.amazonaws.com"}})))])
    # own access keys only, via a policy variable
    u = b.team_user()
    b.add_user(u, inline=[("own-keys", doc(allow(["iam:CreateAccessKey", "iam:ListAccessKeys"],
                                                 f"arn:{P}:iam::{ACCOUNT}:user/${{aws:username}}",
                                                 **(mfa if b.hardened else {}))))])
    # attach only one named read-only policy to self
    u = b.team_user()
    cond = {"ArnEquals": {"iam:PolicyARN": b.arn("policy", "ReadAppData")}}
    if b.hardened:
        cond.update(mfa_cond())
    b.add_user(u, inline=[("self-readonly", doc(allow("iam:AttachUserPolicy", b.arn("user", u),
                                                      Condition=cond)))])
    # CreatePolicyVersion blocked by the permissions boundary
    u = b.team_user()
    pname = b.add_managed(b.name("team-policy"), doc(allow("logs:DescribeLogGroups")))
    b.add_user(u, managed=[pname], boundary="DevBoundary",
               inline=[("edit-own", doc(allow("iam:CreatePolicyVersion", b.arn("policy", pname),
                                              **(mfa if b.hardened else {}))))])
    # PassRole + Lambda, but the admin role only trusts EC2
    target = b.admin_role("ec2-ops", "ec2.amazonaws.com")
    u = b.team_user()
    b.add_user(u, inline=[("lambda-dev", doc(allow("iam:PassRole", b.arn("role", target)),
                                             allow(["lambda:CreateFunction", "lambda:InvokeFunction"])))])
    # trust names the user but requires MFA (path finder runs without MFA)
    target = b.name("ops-mfa")
    u = b.team_user()
    b.add_role(target, b.user_trust(u, Condition=mfa_cond()), managed=[ADMIN_POLICY])
    b.add_user(u)
    # explicit deny beats the allow
    u = b.team_user()
    b.add_user(u, inline=[("self-attach", doc(allow("iam:AttachUserPolicy", b.arn("user", u),
                                                    **(mfa if b.hardened else {})))),
                          ("guard", doc({"Effect": "Deny", "Action": "iam:*", "Resource": "*"}))])
    # MFA-protected sensitive actions
    u = b.team_user()
    b.add_user(u, inline=[("ops", doc(allow(["ec2:TerminateInstances", "ec2:DescribeInstances"],
                                            Condition=mfa_cond())))])
    # public-looking but scoped resource policies
    b.resources.append({"arn": f"arn:{P}:sqs:us-east-1:{ACCOUNT}:{b.name('queue')}", "type": "sqs", "policy": doc(
        {"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": "*",
         "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-exampleorgid"}}})})
    bucket = b.name("example-vpc-bucket")
    b.resources.append({"arn": f"arn:{P}:s3:::{bucket}", "type": "s3", "policy": doc(
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"arn:{P}:s3:::{bucket}/*",
         "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1a2b3c4d"}}})})
    # partner trust with ExternalId
    b.add_role(b.name("partner-audit"), doc({"Effect": "Allow", "Principal": {"AWS": f"arn:{P}:iam::{PARTNER}:root"},
                                             "Action": "sts:AssumeRole",
                                             "Condition": {"StringEquals": {"sts:ExternalId": "example-external-id"}}}),
               managed=["ReadAppData"])
    # scoped KMS decrypt
    b.add_role(b.name("app"), b.service_trust("lambda.amazonaws.com"), inline=[("decrypt", doc(
        allow("kms:Decrypt", "*", Condition={"StringEquals": {"kms:ViaService": "s3.us-east-1.amazonaws.com"}})))])
    # Deny with NotAction is fine
    u = b.team_user()
    b.add_user(u, managed=["ReadAppData"], inline=[("require-mfa", doc(
        {"Sid": "DenyAllUsersNotUsingMFA", "Effect": "Deny", "NotAction": "iam:*", "Resource": "*",
         "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}}))])


def _misconfigs(b: Builder):
    r = b.rng
    for _ in range(r.randint(1, 2)):  # IAM001
        u = b.team_user()
        b.add_user(u, inline=[("everything", doc(allow("*")))])
        b.expect("IAM001", f"users/{u}/inline/everything")
    for _ in range(r.randint(1, 3)):  # IAM002
        if r.random() < 0.5:
            u = b.team_user()
            b.add_user(u, inline=[("pass-any", doc(allow("iam:PassRole")))])
            b.expect("IAM002", f"users/{u}/inline/pass-any")
        else:
            role = b.name("ci")
            b.add_role(role, b.service_trust("codebuild.amazonaws.com"),
                       inline=[("pass-any", doc(allow(["iam:PassRole", "iam:GetRole"])))])
            b.expect("IAM002", f"roles/{role}/inline/pass-any")
    for _ in range(r.randint(1, 2)):  # IAM003
        u = b.team_user()
        b.add_user(u, inline=[("not-iam", doc({"Effect": "Allow", "NotAction": ["iam:*", "sts:*", "lambda:*",
                                                                               "organizations:*"],
                                               "Resource": "*"}))])
        b.expect("IAM003", f"users/{u}/inline/not-iam")
    for _ in range(r.randint(1, 2)):  # IAM004
        kind = r.choice(["sqs", "sns", "trust", "secret"])
        if kind == "trust":
            role = b.name("public-reader")
            b.add_role(role, doc({"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}),
                       managed=["ReadAppData"])
            b.expect("IAM004", f"roles/{role}/trust")
        else:
            svc = {"sqs": "sqs", "sns": "sns", "secret": "secretsmanager"}[kind]
            name = b.name(kind)
            arn = f"arn:{P}:{svc}:us-east-1:{ACCOUNT}:{name}"
            action = {"sqs": "sqs:SendMessage", "sns": "sns:Publish", "secret": "secretsmanager:GetSecretValue"}[kind]
            b.resources.append({"arn": arn, "type": svc, "policy": doc(
                {"Effect": "Allow", "Principal": "*", "Action": action, "Resource": arn})})
            b.expect("IAM004", f"resources/{arn}")
    for _ in range(r.randint(1, 3)):  # IAM005
        u = b.team_user()
        acts = r.sample(["ec2:TerminateInstances", "s3:DeleteBucket", "cloudtrail:StopLogging",
                         "kms:ScheduleKeyDeletion", "rds:DeleteDBInstance"], 2)
        b.add_user(u, inline=[("ops-danger", doc(allow(acts)))])  # _check_mfa records IAM005
    for _ in range(r.randint(1, 2)):  # IAM006
        if r.random() < 0.6:
            bucket = b.name("example-public")
            acts = r.choice([["s3:GetObject"], ["s3:GetObject", "s3:PutObject"]])
            b.resources.append({"arn": f"arn:{P}:s3:::{bucket}", "type": "s3", "policy": doc(
                {"Effect": "Allow", "Principal": "*", "Action": acts, "Resource": f"arn:{P}:s3:::{bucket}/*"})})
            b.expect("IAM006", f"resources/arn:{P}:s3:::{bucket}")
        else:
            role = b.name("bucket-ops")
            b.add_role(role, b.service_trust("ec2.amazonaws.com"), inline=[("bucket-settings", doc(
                allow(["s3:PutBucketPolicy", "s3:PutBucketPublicAccessBlock", "s3:GetBucketPolicy"])))])
            b.expect("IAM006", f"roles/{role}/inline/bucket-settings")
    for _ in range(r.randint(1, 2)):  # IAM007
        role = b.name("worker")
        b.add_role(role, b.service_trust("ecs-tasks.amazonaws.com"),
                   inline=[("decrypt-all", doc(allow(["kms:Decrypt", "kms:GenerateDataKey"])))])
        b.expect("IAM007", f"roles/{role}/inline/decrypt-all")
    for _ in range(r.randint(1, 2)):  # IAM008
        role = b.name("vendor")
        b.add_role(role, doc({"Effect": "Allow", "Principal": {"AWS": PARTNER}, "Action": "sts:AssumeRole"}),
                   managed=["ReadAppData"])
        b.expect("IAM008", f"roles/{role}/trust")


def _escalations(b: Builder):
    r = b.rng

    def times():
        return r.randint(1, 2)

    for _ in range(times()):  # PE01
        u = b.team_user()
        pname = b.add_managed(b.name("team-policy"), doc(allow("logs:DescribeLogGroups")))
        b.add_user(u, managed=[pname], inline=[("edit-own", doc(allow("iam:CreatePolicyVersion",
                                                                      b.arn("policy", pname))))])
        b.expect_path(f"user:{u}", "PE01")
    for _ in range(times()):  # PE02
        u = b.team_user()
        pname = b.add_managed(b.name("legacy-policy"), doc(allow("logs:DescribeLogGroups")),
                              other_versions=[{"id": "v1", "document": doc(allow("*"))}])
        b.expect("IAM001", f"managed/{pname}/versions/v1", "old admin version")
        b.add_user(u, managed=[pname], inline=[("set-default", doc(allow("iam:SetDefaultPolicyVersion",
                                                                         b.arn("policy", pname))))])
        b.expect_path(f"user:{u}", "PE02")
    for tech, service, extra in [("PE03", "ec2.amazonaws.com", ["ec2:RunInstances"]),
                                 ("PE15", "lambda.amazonaws.com", ["lambda:CreateFunction", "lambda:InvokeFunction"]),
                                 ("PE16", "lambda.amazonaws.com", ["lambda:CreateFunction",
                                                                   "lambda:CreateEventSourceMapping"]),
                                 ("PE18", "glue.amazonaws.com", ["glue:CreateDevEndpoint"]),
                                 ("PE20", "cloudformation.amazonaws.com", ["cloudformation:CreateStack"]),
                                 ("PE21", "datapipeline.amazonaws.com", ["datapipeline:CreatePipeline",
                                                                         "datapipeline:PutPipelineDefinition"])]:
        for _ in range(times()):
            target = b.admin_role(service.split(".")[0] + "-admin", service)
            u = b.team_user()
            b.add_user(u, inline=[("deploy", doc(allow("iam:PassRole", b.arn("role", target)), allow(extra)))])
            b.expect_path(f"user:{u}", tech)
    for tech, action, console in [("PE04", "iam:CreateAccessKey", r.random() < 0.5),
                                  ("PE05", "iam:CreateLoginProfile", False),
                                  ("PE06", "iam:UpdateLoginProfile", True)]:
        for _ in range(times()):
            victim = b.admin_user(console)
            u = b.team_user()
            b.add_user(u, inline=[("helpdesk", doc(allow(action, b.arn("user", victim))))])
            b.expect_path(f"user:{u}", tech)
    for tech, action in [("PE07", "iam:AttachUserPolicy"), ("PE10", "iam:PutUserPolicy")]:
        for _ in range(times()):
            u = b.team_user()
            b.add_user(u, inline=[("self-service", doc(allow(action, b.arn("user", u))))])
            b.expect_path(f"user:{u}", tech)
    for tech, action in [("PE08", "iam:AttachGroupPolicy"), ("PE11", "iam:PutGroupPolicy")]:
        for _ in range(times()):
            u = b.team_user()
            g = b.name("team-group")
            b.add_user(u)
            b.add_group(g, inline=[("manage-self", doc(allow(action, b.arn("group", g))))], members=[u])
            b.expect_path(f"user:{u}", tech)
    for tech, action in [("PE09", "iam:AttachRolePolicy"), ("PE12", "iam:PutRolePolicy")]:
        for _ in range(times()):
            u = b.team_user()
            role = b.name("helper")
            b.add_role(role, b.user_trust(u), managed=["ReadAppData"])
            b.add_user(u, inline=[("role-admin", doc(allow(action, b.arn("role", role))))])
            b.expect_path(f"user:{u}", tech)
    for _ in range(times()):  # PE13
        g = b.name("admins")
        b.add_group(g, managed=[ADMIN_POLICY])
        u = b.team_user()
        b.add_user(u, inline=[("join", doc(allow("iam:AddUserToGroup", b.arn("group", g))))])
        b.expect_path(f"user:{u}", "PE13")
    for _ in range(times()):  # PE14
        target = b.admin_role("deploy-admin", "cloudformation.amazonaws.com")
        u = b.team_user()
        b.add_user(u, inline=[("trust-edit", doc(allow(["iam:UpdateAssumeRolePolicy", "sts:AssumeRole"],
                                                       b.arn("role", target))))])
        b.expect_path(f"user:{u}", "PE14")
    for _ in range(times()):  # PE17
        target = b.admin_role("fn-admin", "lambda.amazonaws.com")
        fn = f"arn:{P}:lambda:us-east-1:{ACCOUNT}:function:{target}-fn"
        b.functions.append({"arn": fn, "role": target})
        u = b.team_user()
        b.add_user(u, inline=[("hotfix", doc(allow("lambda:UpdateFunctionCode", fn)))])
        b.expect_path(f"user:{u}", "PE17")
    for _ in range(times()):  # AR00
        u = b.team_user()
        target = b.name("ops-direct")
        b.add_role(target, b.user_trust(u), managed=[ADMIN_POLICY])
        b.add_user(u)
        b.expect_path(f"user:{u}", "AR00")


def _organization() -> dict:
    full = {"name": "FullAWSAccess", "document": doc(allow("*"))}
    guard = {"name": "DenyLeaveAndTrailTamper", "document": doc(
        {"Effect": "Deny", "Action": ["organizations:LeaveOrganization"], "Resource": "*"})}
    rcp_full = {"name": "RCPFullAWSAccess", "document": doc(
        {"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"})}
    rcp_tls = {"name": "RequireTLSForS3", "document": doc(
        {"Effect": "Deny", "Principal": "*", "Action": "s3:*", "Resource": "*",
         "Condition": {"BoolIfExists": {"aws:SecureTransport": "false"}}})}
    return {"scp_levels": [[full], [full, guard]], "rcp_levels": [[rcp_full, rcp_tls]]}


def _logs(b: Builder, rng: random.Random) -> dict:
    role = b.name("reporting")
    bucket = f"arn:{P}:s3:::example-reports"
    table = f"arn:{P}:dynamodb:us-east-1:{ACCOUNT}:table/example-orders"
    b.add_role(role, b.service_trust("lambda.amazonaws.com"), inline=[("reporting", doc(
        {"Sid": "S3", "Effect": "Allow", "Action": "s3:*", "Resource": [bucket, bucket + "/*"]},
        {"Sid": "Orders", "Effect": "Allow", "Action": "dynamodb:*", "Resource": table},
        {"Sid": "Logs", "Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents",
                                                      "logs:CreateLogGroup"], "Resource": "*"}))])
    session = {"type": "AssumedRole", "arn": f"arn:{P}:sts::{ACCOUNT}:assumed-role/{role}/report-run",
               "sessionContext": {"sessionIssuer": {"type": "Role", "arn": b.arn("role", role)}}}
    used = [("s3.amazonaws.com", "GetObject", bucket + "/daily/summary.csv"),
            ("s3.amazonaws.com", "ListBucket", bucket),
            ("dynamodb.amazonaws.com", "Query", table),
            ("dynamodb.amazonaws.com", "GetItem", table),
            ("logs.amazonaws.com", "PutLogEvents", None),
            ("logs.amazonaws.com", "CreateLogStream", None)]
    records = []
    for day in range(1, 29):
        for src, name, res in used:
            if rng.random() < 0.8:
                rec = {"eventVersion": "1.08", "eventTime": f"2026-11-{day:02d}T0{rng.randint(1, 9)}:00:00Z",
                       "eventSource": src, "eventName": name, "awsRegion": "us-east-1",
                       "sourceIPAddress": "192.0.2.10", "userIdentity": session,
                       "recipientAccountId": ACCOUNT}
                if res:
                    rec["resources"] = [{"ARN": res, "type": "AWS::Example::Resource"}]
                records.append(rec)
    records.append({"eventVersion": "1.08", "eventTime": "2026-11-15T03:00:00Z", "eventSource": "s3.amazonaws.com",
                    "eventName": "DeleteObject", "errorCode": "AccessDenied", "awsRegion": "us-east-1",
                    "sourceIPAddress": "192.0.2.10", "userIdentity": session, "recipientAccountId": ACCOUNT,
                    "resources": [{"ARN": bucket + "/daily/summary.csv"}]})
    return {"synthetic": True, "principal": b.arn("role", role), "Records": records}


def generate(seed: int = 1, hardened: bool = False) -> tuple[dict, dict, dict]:
    rng = random.Random(seed)
    b = Builder(rng, hardened=hardened)
    _baseline(b)
    _decoys(b)
    if not hardened:
        _misconfigs(b)
        _escalations(b)
    logs = _logs(b, rng)
    account = {
        "schema": "iam-policy-lab/account-v1",
        "synthetic": True,
        "note": "Synthetic data from iam-policy-lab generate. Not a real account.",
        "account_id": ACCOUNT,
        "partition": P,
        "external_accounts": [PARTNER],
        "organization": _organization(),
        "managed_policies": b.managed,
        "groups": b.groups,
        "users": b.users,
        "roles": b.roles,
        "resources": b.resources,
        "functions": b.functions,
    }
    truth = {"seed": seed, "hardened": hardened, "findings": b.truth_findings, "escalations": b.truth_paths}
    return account, truth, logs


def write(out_dir: Path, seed: int = 1, hardened: bool = False) -> list[Path]:
    account, truth, logs = generate(seed, hardened)
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, data in (("account.json", account), ("truth.json", truth), ("cloudtrail.json", logs)):
        p = out_dir / name
        p.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        paths.append(p)
    return paths
