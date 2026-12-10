"""aws_api: the secret-scope contract, the call funnel's failure classes, and the gate."""
import json

import boto3
import botocore
import botocore.session
import pytest
from botocore.stub import Stubber

import aws_api
from aws_api import AwsApi


def make_api(region="us-east-1"):
    session = boto3.Session(aws_access_key_id="AKIATEST", aws_secret_access_key="x",
                            region_name=region)
    return AwsApi(region=region, session=session)


class FakeSecrets:
    def __init__(self, values):
        self.values = values

    def get(self, scope, key):
        if (scope, key) not in self.values:
            raise KeyError(key)
        return self.values[(scope, key)]


class FakeDbutils:
    def __init__(self, values):
        self.secrets = FakeSecrets(values)


def test_every_gate_and_policy_operation_exists_in_the_aws_service_models():
    loader = botocore.session.get_session()
    plans = (aws_api._GATE_NETWORK + aws_api._GATE_DNS + aws_api._GATE_FIREWALL
             + aws_api._GATE_STORAGE)
    for service, op, _p, dry, _h in plans:
        model = loader.get_service_model(service)
        names = {botocore.xform_name(n) for n in model.operation_names}
        assert op in names, f"{service}.{op} is not an AWS operation"
        if dry:
            op_model = model.operation_model(
                next(n for n in model.operation_names if botocore.xform_name(n) == op))
            assert "DryRun" in op_model.input_shape.members
    for action in aws_api.AWS_READ_ACTIONS:
        service, op = action.split(":")
        if service == "s3" and action in aws_api._ACTION_OVERRIDES.values():
            continue     # S3 IAM action names that differ from the API operation name
        model = loader.get_service_model(service)
        assert op in model.operation_names, f"{action} does not name an AWS operation"
        assert op.startswith(("Describe", "Get", "List", "Search")), f"{action} is not read-only"


def test_action_names():
    assert aws_api.aws_action_name("ec2", "describe_route_tables") == "ec2:DescribeRouteTables"
    assert aws_api.aws_action_name("s3", "get_bucket_encryption") == "s3:GetEncryptionConfiguration"
    assert aws_api.aws_action_name("route53", "list_hosted_zones_by_vpc") == "route53:ListHostedZonesByVPC"


def test_credentials_are_read_by_key_name_and_optional_keys_may_be_absent():
    dbu = FakeDbutils({("sc", "aws-access-key-id"): "AKIA1", ("sc", "aws-secret-access-key"): "s3cr3t"})
    got = aws_api.load_aws_credentials_from_secrets(dbu, {"scope": "sc"})
    assert got == {"access_key_id": "AKIA1", "secret_access_key": "s3cr3t",
                   "session_token": "", "role_arn": ""}


def test_missing_required_secret_names_the_key_never_a_value():
    dbu = FakeDbutils({("sc", "aws-access-key-id"): "AKIA1"})
    with pytest.raises(aws_api.AwsSecretReferenceError) as e:
        aws_api.load_aws_credentials_from_secrets(dbu, {"scope": "sc"})
    assert "aws-secret-access-key" in str(e.value) and "AKIA1" not in str(e.value)


def test_denied_is_classified_and_recorded():
    api = make_api()
    aws_api.drain_aws_denials()
    with Stubber(api.client("ec2")) as stub:
        stub.add_client_error("describe_route_tables", "UnauthorizedOperation", "not allowed")
        got = api.call("ec2", "describe_route_tables")
    assert got["kind"] == "denied" and not got["ok"]
    assert aws_api.drain_aws_denials()[0]["action"] == "ec2:DescribeRouteTables"
    assert aws_api.drain_aws_denials() == []


def test_rejected_credential_is_not_a_permission_finding():
    api = make_api()
    with Stubber(api.client("ec2")) as stub:
        stub.add_client_error("describe_vpcs", "AuthFailure", "bad key")
        got = api.call("ec2", "describe_vpcs")
    assert got["kind"] == "credentials"
    assert aws_api.drain_aws_denials() == []


def test_not_found_is_an_answer():
    api = make_api()
    with Stubber(api.client("s3")) as stub:
        stub.add_client_error("get_bucket_policy", "NoSuchBucketPolicy", "none")
        got = api.call("s3", "get_bucket_policy", Bucket="b")
    assert got["kind"] == "not_found"


def test_collect_follows_pagination():
    api = make_api()
    with Stubber(api.client("ec2")) as stub:
        stub.add_response("describe_subnets", {"Subnets": [{"SubnetId": "subnet-1"}], "NextToken": "t"})
        stub.add_response("describe_subnets", {"Subnets": [{"SubnetId": "subnet-2"}]},
                          {"NextToken": "t"})
        got = api.collect("ec2", "describe_subnets", "Subnets")
    assert [s["SubnetId"] for s in got["data"]] == ["subnet-1", "subnet-2"]


def _identity(stub_sts):
    stub_sts.add_response("get_caller_identity", {
        "Account": "123456789012", "Arn": "arn:aws:iam::123456789012:user/nd", "UserId": "U"})


def test_gate_names_each_missing_action_and_what_lives_there():
    api = make_api()
    with Stubber(api.client("sts")) as sts, Stubber(api.client("ec2")) as ec2:
        _identity(sts)
        for _svc, op, _p, _dry, _h in aws_api._GATE_NETWORK:
            if op in ("describe_route_tables", "describe_network_acls"):
                ec2.add_client_error(op, "UnauthorizedOperation", "no")
            else:
                ec2.add_client_error(op, "DryRunOperation", "would have succeeded")
        gate = aws_api.aws_read_gate(api, vpc_id="vpc-1")
    assert gate["status"] == "fail"
    assert [m["action"] for m in gate["missing"]] == ["ec2:DescribeRouteTables", "ec2:DescribeNetworkAcls"]
    assert gate["identity"].endswith(":user/nd")
    assert aws_api.drain_aws_denials() == []   # the gate reports; it does not also ledger


def test_gate_passes_when_every_read_would_be_allowed():
    api = make_api()
    with Stubber(api.client("sts")) as sts, Stubber(api.client("ec2")) as ec2:
        _identity(sts)
        for _svc, op, _p, _dry, _h in aws_api._GATE_NETWORK:
            ec2.add_client_error(op, "DryRunOperation", "ok")
        assert aws_api.aws_read_gate(api, vpc_id="vpc-1")["status"] == "ok"


def test_gate_does_not_call_a_rejected_credential_a_permission_gap():
    api = make_api()
    with Stubber(api.client("sts")) as sts:
        sts.add_client_error("get_caller_identity", "InvalidClientTokenId", "bad")
        gate = aws_api.aws_read_gate(api, vpc_id="vpc-1")
    assert gate["status"] == "credentials" and gate["missing"] == []


def test_policy_document_is_read_only_json():
    doc = json.loads(aws_api.aws_read_policy_document())
    stmt = doc["Statement"][0]
    assert stmt["Effect"] == "Allow"
    assert all(a.split(":")[1].startswith(("Describe", "Get", "List", "Search")) for a in stmt["Action"])


def test_account_token_failure_is_reported_not_raised():
    tok = aws_api.get_aws_account_token("acc", "cid", "sec")
    assert str(tok) == "" and "not reachable" in tok.error


class _Resp:
    def __init__(self, status, text="", body=None):
        self.status_code, self.text, self._body = status, text, body

    def json(self):
        return self._body


def _token_endpoint(monkeypatch, replies):
    """Replace requests.post with a token endpoint that answers per requested scope."""
    import requests
    asked = []

    def fake_post(url, auth=None, data=None, timeout=None):
        asked.append(data["scope"])
        return replies[data["scope"]]
    monkeypatch.setattr(requests, "post", fake_post)
    return asked


def test_account_token_asks_read_only_scope_first(monkeypatch):
    asked = _token_endpoint(monkeypatch, {"all-apis:read": _Resp(200, body={"access_token": "t-read"})})
    tok = aws_api.get_aws_account_token("acc", "cid", "sec")
    assert str(tok) == "t-read" and asked == ["all-apis:read"]


def test_account_token_falls_back_to_all_apis_only_on_a_scope_refusal(monkeypatch):
    refusal = _Resp(403, '{"error":"access_denied","error_description":"Scopes \'all-apis:read\' '
                         'are not assigned to the client"}')
    asked = _token_endpoint(monkeypatch, {"all-apis:read": refusal,
                                          "all-apis": _Resp(200, body={"access_token": "t-full"})})
    tok = aws_api.get_aws_account_token("acc", "cid", "sec")
    assert str(tok) == "t-full" and asked == ["all-apis:read", "all-apis"]


def test_account_token_wrong_secret_is_not_retried_with_another_scope(monkeypatch):
    asked = _token_endpoint(monkeypatch, {"all-apis:read": _Resp(401, '{"error":"invalid_client"}')})
    tok = aws_api.get_aws_account_token("acc", "cid", "sec")
    assert str(tok) == "" and "HTTP 401" in tok.error and asked == ["all-apis:read"]


def test_region_shape():
    assert aws_api.is_aws_region("us-east-1") and aws_api.is_aws_region("us-gov-west-1")
    assert not aws_api.is_aws_region("eastus2")
    assert aws_api.aws_partition("us-gov-west-1") == "aws-us-gov"
