"""Path B on AWS: recognising the problem, the policy evaluator, each check, the diagnosis."""
import json
from urllib.parse import quote

import pytest

import aws_storage_access_checks as asa
import serverless_ncc_checks
from aws_fakes import FakeAws, VPC, WS_SG, WS_SUBNETS, healthy_vpc
from aws_infra_checks import AwsInfraChecker
from models import SKIP_KIND_META, SKIP_UNVERIFIED, Severity, Status

ROLE = "arn:aws:iam::111122223333:role/uc-access"
EXT = "a1b2c3d4-ext"


# ---- recognising --------------------------------------------------------------------

@pytest.mark.parametrize("text,bucket,prefix", [
    ("cannot read s3://my-data/sales/2026", "my-data", "sales/2026"),
    ("s3a://lake.prod/x/y.parquet failed", "lake.prod", "x/y.parquet"),
    ("GET https://my-data.s3.us-east-1.amazonaws.com/a/b 403", "my-data", "a/b"),
    ("https://s3.us-west-2.amazonaws.com/my-data/k", "my-data", "k"),
    ("no bucket here", "", ""),
])
def test_s3_reference(text, bucket, prefix):
    assert asa.parse_s3_reference(text) == (bucket, prefix)


@pytest.mark.parametrize("text,expected", [
    ("AmazonS3Exception: Access Denied (Status Code: 403)", True),
    ("PERMISSION_DENIED reading s3://my-data/x", True),
    ("SELECT * FROM main.sales.orders fails: 403 Forbidden on the external location", True),
    ("java.nio.file.AccessDeniedException: s3a://b/k", True),
    ("UC_SERVERLESS_UNTRUSTED_DOMAIN_STORAGE_TOKEN_MINTING", True),
    ("acesso negado no bucket s3://dados/x", True),
    ("connection timed out to my-data.s3.us-east-1.amazonaws.com:443", False),
    ("cannot reach sql01.corp.internal 1433", False),
])
def test_storage_problem_classifier(text, expected):
    assert asa.looks_like_aws_storage_problem(text) is expected


# ---- the evaluator ------------------------------------------------------------------

def test_absent_key_rules_follow_aws_and_unknown_keys_are_undecided():
    A = asa.ABSENT
    ctx = {"aws:SourceVpce": A}
    assert asa.evaluate_condition({"StringNotEquals": {"aws:SourceVpce": "vpce-1"}}, ctx) is True
    assert asa.evaluate_condition({"StringEquals": {"aws:SourceVpce": "vpce-1"}}, ctx) is False
    assert asa.evaluate_condition({"StringEqualsIfExists": {"aws:SourceVpce": "vpce-1"}}, ctx) is True
    assert asa.evaluate_condition({"ForAllValues:StringLike": {"aws:SourceVpce": "x"}}, ctx) is True
    assert asa.evaluate_condition({"ForAnyValue:StringNotLike": {"aws:SourceVpce": "x"}}, ctx) is False
    assert asa.evaluate_condition({"Null": {"aws:SourceVpce": "true"}}, ctx) is True
    # Not in the context at all: this run does not know -> undecided, never a guess.
    assert asa.evaluate_condition({"StringNotEquals": {"aws:SourceVpce": "vpce-1"}}, {}) is None
    assert asa.evaluate_condition({"StringLike": {"s3:prefix": "sales/*"}}, {}) is None


def test_identity_policy_condition_on_an_unknown_key_is_not_a_denial():
    allow = {"Statement": [{"Effect": "Allow", "Action": "s3:ListBucket", "Resource": "arn:aws:s3:::b",
                            "Condition": {"StringLike": {"s3:prefix": ["sales/*"]}}}]}
    assert asa.identity_policy_allows([allow], "s3:ListBucket", "arn:aws:s3:::b") is None
    tls = {"Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*",
                          "Condition": {"Bool": {"aws:SecureTransport": "true"}}}]}
    assert asa.identity_policy_allows([tls], "s3:GetObject", "arn:aws:s3:::b/x") is True


def test_an_undecided_deny_makes_the_answer_undecided():
    docs = [{"Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"},
        {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "*",
         "Condition": {"StringNotEquals": {"aws:userid": "x"}}}]}]
    assert asa.identity_policy_allows(docs, "s3:GetObject", "arn:aws:s3:::b/k") is None


def test_read_failure_prescribes_only_the_missing_read_actions():
    other = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"], "Resource": "arn:aws:s3:::my-data"}]}
    r = asa.check_iam_role_permissions(iam_api({}, inline=other), ROLE, "my-data", read_only=True)
    assert r.status == Status.FAIL
    assert "s3:GetObject" in r.recommendation
    assert "PutObject" not in r.recommendation and "DeleteObject" not in r.recommendation


def test_serverless_exemption_prescription_carries_no_condition_snippet():
    r = asa.check_s3_bucket_policy(s3_api(), "my-data", ROLE, "serverless")
    assert "ForAnyValue" not in r.recommendation and "policy simulator" in r.recommendation


def test_no_cause_text_never_claims_an_unread_row_was_read(monkeypatch):
    _uc(monkeypatch, UC_ROUTES)
    t = asa.aws_resolve_storage_target("ws", "tok", full_table="main.sales.orders")
    api = full_api(None)
    api.deny("iam", "get_role")
    rep = asa.diagnose_aws_storage(t, "classic", api=api)
    d = rep.diagnoses[0]
    assert d.pattern_id == "aws_storage_no_cause_found"
    assert "IAM Role Trust Policy" in d.root_cause.split("Not read")[1]
    assert "IAM Role Trust Policy" not in d.root_cause.split("Not read")[0]


def test_foreign_opaque_value_is_decidable_against_exact_ids_only():
    ctx = {"aws:SourceVpce": asa.Opaque("serverless", foreign=True)}
    assert asa.evaluate_condition({"StringNotEquals": {"aws:SourceVpce": ["vpce-1"]}}, ctx) is True
    assert asa.evaluate_condition({"StringNotLike": {"aws:SourceVpce": "vpce-1*"}}, ctx) is None
    assert asa.evaluate_condition({"NotIpAddress": {"aws:SourceIp": "1.2.3.0/24"}},
                                  {"aws:SourceIp": asa.Opaque("x")}) is None
    # ForAnyValue:StringNotLike with the serverless org path present: the path matches -> False
    org = {"aws:VpceOrgPaths": [asa.SERVERLESS_VPCE_ORG_PATH]}
    assert asa.evaluate_condition(
        {"ForAnyValue:StringNotLike": {"aws:VpceOrgPaths": [asa.SERVERLESS_VPCE_ORG_PATH + "*"]}}, org) is False


def test_ip_and_bool_and_set_operators():
    assert asa.evaluate_condition({"NotIpAddress": {"aws:SourceIp": ["54.1.0.0/16"]}},
                                  {"aws:SourceIp": "54.1.2.3"}) is False
    assert asa.evaluate_condition({"Bool": {"aws:SecureTransport": "false"}},
                                  {"aws:SecureTransport": "true"}) is False
    assert asa.evaluate_condition({"Null": {"aws:SourceVpce": "true"}}, {"aws:SourceVpce": asa.ABSENT}) is True


# ---- bucket policy against each plane ----------------------------------------------

VPCE_ONLY = json.dumps({"Version": "2012-10-17", "Statement": [{
    "Sid": "OnlyFromOurEndpoint", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
    "Resource": ["arn:aws:s3:::my-data", "arn:aws:s3:::my-data/*"],
    "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-s3"}}}]})


def s3_api(policy=VPCE_ONLY, region="us-east-1", kms=""):
    api = FakeAws()
    api.on("s3", "get_bucket_location", {"LocationConstraint": None if region == "us-east-1" else region})
    api.on("s3", "get_bucket_policy", {"Policy": policy} if policy else
           {"__kind__": "not_found", "code": "NoSuchBucketPolicy"})
    enc = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms", "KMSMasterKeyID": kms}} if kms \
        else {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}
    api.on("s3", "get_bucket_encryption", {"ServerSideEncryptionConfiguration": {"Rules": [enc]}})
    return api


def test_vpce_only_policy_allows_classic_through_its_endpoint_and_denies_serverless():
    api = s3_api()
    classic = asa.check_s3_bucket_policy(api, "my-data", ROLE, "classic", VPC, ["vpce-s3"])
    serverless = asa.check_s3_bucket_policy(api, "my-data", ROLE, "serverless")
    assert classic.status == Status.PASS
    assert serverless.status == Status.FAIL and "OnlyFromOurEndpoint" in serverless.message
    assert "aws:VpceOrgPaths" in serverless.recommendation


def test_vpce_only_policy_denies_classic_without_an_endpoint():
    r = asa.check_s3_bucket_policy(s3_api(), "my-data", ROLE, "classic", VPC, [], ["54.1.2.3"])
    assert r.status == Status.FAIL and "no S3 gateway endpoint" in r.recommendation


def test_wildcard_vpce_condition_is_undecided_on_serverless():
    pol = VPCE_ONLY.replace('"StringNotEquals"', '"StringNotLike"').replace('"vpce-s3"', '"vpce-*"')
    assert asa.check_s3_bucket_policy(s3_api(pol), "my-data", ROLE, "serverless").status == Status.WARN


def test_no_policy_passes():
    assert asa.check_s3_bucket_policy(s3_api(None), "my-data", ROLE, "serverless").status == Status.PASS


# ---- IAM / KMS / endpoint / network policy -----------------------------------------

def trust(principals, ext):
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": principals}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"sts:ExternalId": ext}}}]}


def iam_api(trust_doc, inline=None, encoded=False):
    api = FakeAws()
    doc = quote(json.dumps(trust_doc)) if encoded else trust_doc
    api.on("iam", "get_role", {"Role": {"Path": "/", "RoleName": "uc-access", "RoleId": "AROAEXAMPLE1234567",
                                        "Arn": ROLE, "CreateDate": "2026-01-01T00:00:00Z",
                                        "AssumeRolePolicyDocument": doc}})
    api.on("iam", "list_role_policies", {"PolicyNames": ["s3"] if inline else []})
    api.on("iam", "get_role_policy", {"RoleName": "uc-access", "PolicyName": "s3",
                                      "PolicyDocument": json.dumps(inline or {})})
    api.on("iam", "list_attached_role_policies", {"AttachedPolicies": []})
    return api


def test_trust_policy_correct_including_url_encoded_document():
    r = asa.check_iam_role_trust(iam_api(trust([asa.UC_MASTER_ROLE["aws"], ROLE], EXT), encoded=True),
                                 ROLE, EXT)
    assert r.status == Status.PASS


def test_trust_policy_placeholder_external_id_and_not_self_assuming():
    r = asa.check_iam_role_trust(iam_api(trust([asa.UC_MASTER_ROLE["aws"]], "0000")), ROLE, EXT)
    assert r.status == Status.FAIL
    assert "placeholder external id `0000`" in r.message and "not self-assuming" in r.message
    assert EXT in r.recommendation


READ_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
     "Resource": "arn:aws:s3:::my-data/*"},
    {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"], "Resource": "arn:aws:s3:::my-data"},
    {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": ROLE}]}


def test_role_permissions_pass_and_fail():
    ok = asa.check_iam_role_permissions(iam_api({}, inline=READ_POLICY), ROLE, "my-data")
    assert ok.status == Status.PASS
    other = json.loads(json.dumps(READ_POLICY).replace("my-data", "other-bucket"))
    bad = asa.check_iam_role_permissions(iam_api({}, inline=other), ROLE, "my-data")
    assert bad.status == Status.FAIL and "s3:GetObject" in bad.message and "SCPs" in bad.message


def test_kms_key_without_grant_fails():
    api = FakeAws().on("kms", "get_key_policy", {"Policy": json.dumps({"Statement": [{
        "Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999988887777:root"}, "Action": "kms:*",
        "Resource": "*"}]})})
    r = asa.check_kms_key_access(api, "arn:aws:kms:us-east-1:999988887777:key/k1", ROLE)
    assert r.status == Status.FAIL and r.metadata["cross_account"]


def test_endpoint_policy_that_omits_the_bucket():
    api = healthy_vpc()
    api.on("ec2", "describe_vpc_endpoints", {"VpcEndpoints": [{
        "VpcEndpointId": "vpce-s3", "VpcEndpointType": "Gateway", "State": "available",
        "ServiceName": "com.amazonaws.us-east-1.s3", "RouteTableIds": ["rtb-ws"],
        "PolicyDocument": json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*",
                                                     "Action": "s3:*", "Resource": "arn:aws:s3:::other/*"}]})}]})
    r = asa.check_s3_endpoint_policy(AwsInfraChecker(api, VPC, WS_SUBNETS, [WS_SG]), "my-data")
    assert r.status == Status.FAIL and "vpce-s3" in r.message


def _policy_get(policy):
    def fake(url, token, timeout=15):
        if url.endswith("/network"):
            return {"ok": True, "data": {"network_policy_id": "np-1"}, "error": "", "kind": "", "status": 200}
        return {"ok": True, "data": policy, "error": "", "kind": "", "status": 200}
    return fake


RESTRICTED = {"egress": {"network_access": {"restriction_mode": "RESTRICTED_ACCESS",
                                            "allowed_storage_destinations": []}}}


def test_serverless_policy_direct_path_blocked_external_location_allowed(monkeypatch):
    monkeypatch.setattr(serverless_ncc_checks, "_account_get", _policy_get(RESTRICTED))
    direct = asa.check_serverless_storage_policy("", "acc", "1", "t", "my-data", "us-east-1", "us-east-1")
    assert direct.status == Status.FAIL and "np-1" in direct.recommendation
    via_uc = asa.check_serverless_storage_policy("", "acc", "1", "t", "my-data", "us-east-1", "us-east-1",
                                                 via_external_location=True)
    assert via_uc.status == Status.PASS
    cross = asa.check_serverless_storage_policy("", "acc", "1", "t", "my-data", "eu-west-1", "us-east-1",
                                                via_external_location=True)
    assert cross.status == Status.FAIL and "another region" in cross.message


def test_serverless_policy_unreadable_is_unverified(monkeypatch):
    monkeypatch.setattr(serverless_ncc_checks, "_account_get", lambda url, token, timeout=15: {
        "ok": False, "data": {}, "error": "HTTP 403", "kind": "unauthorized", "status": 403})
    r = asa.check_serverless_storage_policy("", "acc", "1", "t", "my-data")
    assert r.status == Status.SKIP and r.metadata[SKIP_KIND_META] == SKIP_UNVERIFIED


# ---- the UC side and the whole diagnosis -------------------------------------------

def _uc(monkeypatch, routes, calls=None):
    def fake(method, workspace_url, token, path, params=None, body=None, timeout=20):
        if calls is not None:
            calls.append((method, path))
        for prefix, resp in routes.items():
            if path.startswith(prefix):
                return resp if isinstance(resp, tuple) else (200, resp, "")
        return 404, None, "HTTP 404"
    monkeypatch.setattr(asa, "_uc_request", fake)


UC_ROUTES = {
    "/api/2.1/unity-catalog/tables/": {"storage_location": "s3://my-data/sales/orders", "catalog_name": "main"},
    "/api/2.1/unity-catalog/external-locations": {"external_locations": [
        {"name": "root", "url": "s3://my-data", "credential_name": "wrong"},
        {"name": "sales", "url": "s3://my-data/sales", "credential_name": "sales-cred"}]},
    "/api/2.1/unity-catalog/storage-credentials/": {"aws_iam_role": {
        "role_arn": ROLE, "external_id": EXT, "unity_catalog_iam_arn": asa.UC_MASTER_ROLE["aws"]}},
}


def test_resolve_uses_the_longest_external_location(monkeypatch):
    _uc(monkeypatch, UC_ROUTES)
    t = asa.aws_resolve_storage_target("ws", "tok", full_table="main.sales.orders")
    assert t["bucket"] == "my-data" and t["external_location"] == "sales"
    assert t["credential"]["role_arn"] == ROLE and not t["degraded"]


def full_api(policy=VPCE_ONLY):
    api = s3_api(policy)
    good = iam_api(trust([asa.UC_MASTER_ROLE["aws"], ROLE], EXT), inline=READ_POLICY)
    api.responses.update(good.responses)
    return api


def test_serverless_vs_classic_asymmetry_on_the_same_table(monkeypatch):
    _uc(monkeypatch, UC_ROUTES)
    t = asa.aws_resolve_storage_target("ws", "tok", full_table="main.sales.orders")
    srv = asa.diagnose_aws_storage(t, "serverless", api=full_api(), workspace_url="ws", token="tok")
    assert srv.diagnoses[0].pattern_id == "aws_storage_bucket_policy_denies"
    assert "work on classic and fail on serverless" in srv.diagnoses[0].root_cause
    vpc = healthy_vpc()
    vpc.on("ec2", "describe_vpc_endpoints", {"VpcEndpoints": [{
        "VpcEndpointId": "vpce-s3", "VpcEndpointType": "Gateway", "State": "available",
        "ServiceName": "com.amazonaws.us-east-1.s3", "RouteTableIds": ["rtb-ws"]}]})
    cls = asa.diagnose_aws_storage(t, "classic", api=full_api(),
                                   checker=AwsInfraChecker(vpc, VPC, WS_SUBNETS, [WS_SG]),
                                   workspace_url="ws", token="tok")
    assert [d.pattern_id for d in cls.diagnoses] == ["aws_storage_no_cause_found"]


def test_network_block_outranks_an_iam_problem(monkeypatch):
    _uc(monkeypatch, UC_ROUTES)
    t = asa.aws_resolve_storage_target("ws", "tok", full_table="main.sales.orders")
    api = full_api()
    api.responses.update(iam_api(trust([asa.UC_MASTER_ROLE["aws"]], "0000"), inline=READ_POLICY).responses)
    rep = asa.diagnose_aws_storage(t, "serverless", api=api)
    pids = [d.pattern_id for d in rep.diagnoses]
    assert pids[:2] == ["aws_storage_bucket_policy_denies", "aws_storage_trust_policy"]
    assert rep.diagnoses[1].severity == Severity.HIGH and "network-side block first" in rep.diagnoses[1].root_cause


def test_missing_bucket_is_named():
    api = FakeAws().on("s3", "get_bucket_location", {"__kind__": "not_found", "code": "NoSuchBucket"})
    rep = asa.diagnose_aws_storage({"bucket": "nope", "url": "s3://nope"}, "classic", api=api)
    assert rep.diagnoses[0].pattern_id == "aws_storage_bucket_not_found"


def test_storage_path_only_reads_unity_catalog(monkeypatch):
    # validate-storage-credentials is a POST that, live, tried to provision file-event
    # resources (sns:CreateTopic) in the customer's account even with read_only=True.
    calls = []
    _uc(monkeypatch, UC_ROUTES, calls)
    t = asa.aws_resolve_storage_target("ws", "tok", full_table="main.sales.orders")
    asa.diagnose_aws_storage(t, "serverless", api=None, workspace_url="ws", token="tok",
                             not_checked_reason="you chose the simple analysis")
    assert calls and all(m == "GET" for m, _ in calls)
    assert not any("validate" in p for _, p in calls)


def test_credential_free_report_names_no_aws_object(monkeypatch):
    _uc(monkeypatch, UC_ROUTES)
    t = asa.aws_resolve_storage_target("ws", "tok", full_table="main.sales.orders")
    rep = asa.diagnose_aws_storage(t, "serverless", api=None, workspace_url="ws", token="tok",
                                   not_checked_reason="you chose the simple analysis")
    assert [d.pattern_id for d in rep.diagnoses] == ["aws_storage_needs_credential"]
    assert all(rep.checks[k].status == Status.SKIP for k, _ in asa.AWS_STORAGE_ROWS[1:])
