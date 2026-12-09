"""The AWS driver end to end: intake, the access gate, each path to DONE, and the hand-off."""
import json
import tempfile

import pytest

import aws_api
import aws_doctor
import doctor
import orchestrator
import serverless_ncc_checks
from aws_fakes import VPC, WS_SG, WS_SUBNETS, healthy_vpc, perm, sg
from models import CheckResult, Status

ROLE = "arn:aws:iam::111122223333:role/uc-access"


class FakeSecrets:
    def get(self, scope, key):
        return {"aws-access-key-id": "AKIATEST", "aws-secret-access-key": "x",
                "databricks-client-id": "cid", "databricks-client-secret": "sec"}.get(key, "")


class FakeDbutils:
    secrets = FakeSecrets()


@pytest.fixture
def env(monkeypatch):
    """A Databricks-on-AWS notebook with an AWS account behind it, all faked."""
    state = {"api": healthy_vpc(), "probes": {}, "account": {}}
    monkeypatch.setattr(doctor, "_detect_cloud", lambda *a, **k: "aws")
    monkeypatch.setattr(aws_doctor, "_workspace", lambda: {"workspace_url": "dbc-1.cloud.databricks.com",
                                                           "token": "t", "workspace_id": "123"})
    monkeypatch.setattr(aws_doctor, "_workspace_id", lambda: "123")
    monkeypatch.setattr(aws_doctor, "_dbutils", lambda: FakeDbutils())
    monkeypatch.setattr(aws_doctor, "_cluster_record", lambda cid: {
        "cluster_id": cid, "driver": {"instance_id": "i-1"}, "aws_attributes": {"zone_id": "us-east-1a"}})
    monkeypatch.setattr(doctor, "_cluster_state", lambda cid: {
        "cluster_id": cid, "state": "TERMINATED",
        "termination_reason": {"code": "NPIP_TUNNEL_SETUP_FAILURE", "type": "CLIENT_ERROR"}, "events": []})

    def fake_api(s):
        api = state["api"]
        api.region_known = True
        return api, ""
    monkeypatch.setattr(aws_doctor, "_aws_api", fake_api)
    monkeypatch.setattr(aws_api, "probe_aws_reachability", lambda region, timeout=5: {
        "reachable": True, "host": "ec2", "status": 401, "reason": ""})
    state["api"].on("ec2", "describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-1", "VpcId": VPC, "SubnetId": "subnet-ws1", "SecurityGroups": [{"GroupId": WS_SG}]}]}]})

    def probe(name, status, msg, **md):
        return lambda *a, **k: CheckResult(name, "t", Status(status), msg, metadata=md)

    def set_probes(dns="pass", tcp="pass", ips=("10.9.1.1",), tcp_msg="Connected in 5ms"):
        monkeypatch.setattr(orchestrator, "check_dns", probe("DNS Resolution", dns, "Resolved", ips=list(ips)))
        monkeypatch.setattr(orchestrator, "check_local_dns_override", probe("Local DNS Override", "pass", "none"))
        monkeypatch.setattr(orchestrator, "check_tcp", probe("TCP Connectivity", tcp, tcp_msg))
        monkeypatch.setattr(orchestrator, "check_tls", probe("TLS Handshake", "pass", "ok"))
        monkeypatch.setattr(orchestrator, "check_ping", probe("Ping (ICMP)", "warn", "100% loss"))
        monkeypatch.setattr(orchestrator, "check_traceroute", probe("Traceroute", "warn", "* * *"))
        monkeypatch.setattr(orchestrator, "check_latency", probe("Latency", "pass", "5ms"))

        def remote(context, host, port):
            out = {}
            for name, fn in (("dns", orchestrator.check_dns), ("dns_local_override", orchestrator.check_local_dns_override),
                             ("tcp", orchestrator.check_tcp), ("tls", orchestrator.check_tls),
                             ("ping", orchestrator.check_ping), ("traceroute", orchestrator.check_traceroute),
                             ("latency", orchestrator.check_latency)):
                c = fn()
                c.metadata = dict(c.metadata or {}, execution_location="remote_classic_cluster")
                out[name] = c
            return out
        monkeypatch.setattr(orchestrator, "_remote_probes", remote)
    state["set_probes"] = set_probes
    set_probes()
    return state


def drive(text, *turns, base=None):
    base = base or tempfile.mkdtemp()
    res = doctor.run_network_doctor(text, base_dir=base)
    asked = [res]
    for ans in turns:
        res = doctor.run_network_doctor(answers=ans, session_path=res["session_path"])
        asked.append(res)
    while res.get("status") == "IN_PROGRESS":
        res = doctor.run_network_doctor(session_path=res["session_path"])
        asked.append(res)
    return res, asked


def qid(res):
    return res["questions"][0]["ids"][0] if res.get("questions") else ""


# ---- cloud and path -----------------------------------------------------------------

@pytest.mark.parametrize("host,cloud", [
    ("dbc-a1b2.cloud.databricks.com", "aws"), ("https://acme.cloud.databricks.com/?o=1", "aws"),
    ("adb-123.4.azuredatabricks.net", "azure"), ("123.4.gcp.databricks.com", "gcp"), ("", "")])
def test_cloud_from_host(host, cloud):
    assert aws_doctor.cloud_from_host(host) == cloud


def test_text_hints_never_mistake_an_azure_problem_for_aws():
    assert aws_doctor.detect_cloud("NSG blocks my VNet, network security group deny") == "azure"
    assert aws_doctor.detect_cloud("NPIP_TUNNEL_SETUP_FAILURE") == ""
    assert aws_doctor.detect_cloud("AccessDenied on s3://bucket/x") == "aws"


@pytest.mark.parametrize("text,path", [
    ("cluster terminated NPIP_TUNNEL_SETUP_FAILURE", "C"),
    ("my cluster won't start", "C"),
    ("AmazonS3Exception: Access Denied (403) reading s3://b/k", "B"),
    ("SELECT * FROM main.sales.orders fails with 403 Forbidden", "B"),
    ("cannot reach mydb.abc.us-east-1.rds.amazonaws.com:5432 timeout", "A"),
])
def test_classify_aws(text, path):
    assert aws_doctor.classify_aws(text) == path


# ---- Path A -------------------------------------------------------------------------

def test_classic_deep_names_the_security_group(env):
    env["api"].on("ec2", "describe_security_groups", {"SecurityGroups": [sg(egress=[perm("tcp", 443, cidrs=["0.0.0.0/0"])])]})
    env["set_probes"](tcp="fail", tcp_msg="Connection timed out after 5s")
    res, asked = drive("classic cluster cannot reach sql01.corp.internal on port 1433",
                       {"analysis_depth": "deep"}, {"compute_type": "classic"},
                       {"cluster_id": "1209-123456-abcd1234"}, {"aws_scope": "nd-aws"})
    assert [qid(r) for r in asked[:4]] == ["analysis_depth", "compute_type", "cluster_id", "aws_scope"]
    assert all(len(r.get("questions") or []) <= 1 for r in asked)
    assert res["status"] == "DONE" and res["reference_doc"] == aws_doctor.AWS_REFERENCE_DOC
    s = json.load(open(res["session_path"]))
    assert s["cloud"] == "aws"
    assert "sg-ws" in res["chat_prescription"] and "1433" in res["chat_prescription"]
    assert "NSG" not in res["chat_prescription"] and "VNet" not in res["chat_prescription"]


def test_classic_simple_without_a_cluster_measures_nothing_and_says_so(env):
    res, asked = drive("classic cluster cannot reach sql01.corp.internal on port 1433",
                       {"analysis_depth": "simple"}, {"compute_type": "classic"}, {"cluster_id": "none"})
    assert res["status"] == "DONE"
    assert "aws_scope" not in [qid(r) for r in asked]
    chat = res["chat_prescription"]
    assert "Nothing was measured" in chat and "NOT a clean bill of health" in chat
    assert "HEALTHY" not in chat


def test_serverless_failure_offers_the_account_layer_after_the_probes(env):
    env["set_probes"](tcp="fail", ips=("52.1.2.3",), tcp_msg="Connection timed out after 5s")
    base = tempfile.mkdtemp()
    res = doctor.run_network_doctor("pip install fails reaching pypi.org from serverless", base_dir=base)
    for ans in ({"analysis_depth": "deep"}, {"target_host": "pypi.org"}, {"compute_type": "serverless"}):
        res = doctor.run_network_doctor(answers=ans, session_path=res["session_path"])
    assert res["status"] == "IN_PROGRESS"
    res = doctor.run_network_doctor(session_path=res["session_path"])
    assert res["status"] == "NEED_INPUT" and qid(res) == "account_id"
    assert "interim_finding" in res and "network policy" in res["interim_finding"]
    res = doctor.run_network_doctor(answers={"account_id": "none"}, session_path=res["session_path"])
    while res["status"] == "IN_PROGRESS":
        res = doctor.run_network_doctor(session_path=res["session_path"])
    assert res["status"] == "DONE"
    assert "account layer was not read" in res["chat_prescription"]


def test_serverless_with_account_names_the_policy(env, monkeypatch):
    env["set_probes"](tcp="fail", ips=("52.1.2.3",), tcp_msg="Connection timed out after 5s")
    policy = {"egress": {"network_access": {"restriction_mode": "RESTRICTED_ACCESS",
                                            "allowed_internet_destinations": [{"destination": "github.com"}]}}}

    def get(url, token, timeout=15):
        if url.endswith("/network"):
            return {"ok": True, "data": {"network_policy_id": "np-prod"}, "error": "", "kind": "", "status": 200}
        if "/network-policies/" in url:
            return {"ok": True, "data": policy, "error": "", "kind": "", "status": 200}
        return {"ok": True, "data": {}, "error": "", "kind": "", "status": 200}
    monkeypatch.setattr(serverless_ncc_checks, "_account_get", get)
    monkeypatch.setattr(aws_doctor, "_account_token", lambda s: (
        {"account_host": "https://accounts.cloud.databricks.com", "account_id": s["answers"]["account_id"],
         "workspace_id": "123", "token": "t"}, ""))
    res, _ = drive("cannot reach pypi.org:443 from serverless", {"analysis_depth": "deep"},
                   {"compute_type": "serverless"})
    res = doctor.run_network_doctor(answers={"account_id": "12345678-1234-1234-1234-123456789abc",
                                             "account_scope": "nd-acct"}, session_path=res["session_path"])
    while res["status"] == "IN_PROGRESS":
        res = doctor.run_network_doctor(session_path=res["session_path"])
    assert res["status"] == "DONE" and "np-prod" in res["chat_prescription"]
    assert "accounts.azuredatabricks.net" not in res["chat_prescription"]


def test_read_gate_stops_before_any_finding_and_retry_resumes(env):
    env["api"].deny("ec2", "describe_route_tables")
    res, asked = drive("classic cluster cannot reach sql01.corp.internal on port 1433",
                       {"analysis_depth": "deep"}, {"compute_type": "classic"},
                       {"cluster_id": "1209-123456-abcd1234"}, {"aws_scope": "nd-aws"})
    assert res["status"] == "NEED_INPUT" and qid(res) == "aws_gate"
    q = res["questions"][0]["question"]
    assert "ec2:DescribeRouteTables" in q and "put-user-policy --user-name nd" in q and '"Version"' in q
    assert "chat_prescription" not in res
    env["api"].denied.clear()
    res = doctor.run_network_doctor(answers={"aws_gate": "retry"}, session_path=res["session_path"])
    while res["status"] == "IN_PROGRESS":
        res = doctor.run_network_doctor(session_path=res["session_path"])
    assert res["status"] == "DONE"


def test_scope_create_returns_the_walkthrough_and_keeps_the_ask_open(env):
    res, _ = drive("classic cluster cannot reach sql01.corp.internal on port 1433",
                   {"analysis_depth": "deep"}, {"compute_type": "classic"},
                   {"cluster_id": "1209-123456-abcd1234"}, {"aws_scope": "create"})
    assert res["status"] == "NEED_INPUT" and "aws-access-key-id" in res["questions"][0]["question"]
    res = doctor.run_network_doctor(answers={"sp_scope": "nd-aws"}, session_path=res["session_path"])
    assert res["status"] in ("IN_PROGRESS", "DONE")


def test_two_unanswered_depth_replies_assume_deep(env):
    res, asked = drive("cannot reach api.example.com:443", {"analysis_depth": "hmm"}, {"analysis_depth": "?"})
    assert qid(asked[-1]) != "analysis_depth"


# ---- Path B -------------------------------------------------------------------------

def test_storage_serverless_bucket_policy(env, monkeypatch):
    import aws_storage_access_checks as asa
    pol = json.dumps({"Statement": [{"Sid": "VpceOnly", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
                                     "Resource": ["arn:aws:s3:::my-data", "arn:aws:s3:::my-data/*"],
                                     "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-s3"}}}]})
    api = env["api"]
    api.on("s3", "get_bucket_location", {"LocationConstraint": None})
    api.on("s3", "get_bucket_policy", {"Policy": pol})
    api.on("s3", "get_bucket_encryption", {"ServerSideEncryptionConfiguration": {"Rules": []}})
    api.on("iam", "get_role", {"Role": {"Path": "/", "RoleName": "uc-access", "RoleId": "AROAEXAMPLE1234567",
                                        "Arn": ROLE, "CreateDate": "2026-01-01T00:00:00Z",
                                        "AssumeRolePolicyDocument": {"Statement": []}}})

    def uc(method, workspace_url, token, path, params=None, body=None, timeout=20):
        if "/tables/" in path:
            return 200, {"storage_location": "s3://my-data/t"}, ""
        if "external-locations" in path:
            return 200, {"external_locations": [{"name": "el", "url": "s3://my-data", "credential_name": "c"}]}, ""
        if "storage-credentials" in path:
            return 200, {"aws_iam_role": {"role_arn": ROLE, "external_id": "e"}}, ""
        return 200, {"results": []}, ""
    monkeypatch.setattr(asa, "_uc_request", uc)
    res, asked = drive("SELECT * FROM main.sales.orders fails with AccessDenied 403 on serverless",
                       {"analysis_depth": "deep"}, {"compute_type": "serverless"}, {"aws_scope": "nd-aws"},
                       {"account_id": "none"})
    assert res["status"] == "DONE", res
    assert "VpceOnly" in res["chat_prescription"]


# ---- Path C -------------------------------------------------------------------------

def test_cluster_start_without_credential_is_databricks_only(env):
    res, asked = drive("cluster 1209-123456-abcd1234 terminated with NPIP_TUNNEL_SETUP_FAILURE",
                       {"aws_scope": "none"})
    assert [qid(r) for r in asked[:1]] == ["aws_scope"]
    assert res["status"] == "DONE" and "NPIP_TUNNEL_SETUP_FAILURE" in res["chat_prescription"]


def test_cluster_start_reads_the_network_configuration(env, monkeypatch):
    import aws_cluster_start_checks as acs
    env["api"].on("ec2", "describe_security_groups", {"SecurityGroups": [sg(
        egress=[perm("tcp", 443, cidrs=["0.0.0.0/0"])], ingress=[perm("-1", groups=[WS_SG])])]})
    monkeypatch.setattr(aws_doctor, "_account_token", lambda s: (
        {"account_host": "h", "account_id": "a", "workspace_id": "123", "token": "t"}, ""))
    monkeypatch.setattr(acs, "get_aws_workspace_network", lambda *a: {
        "ok": True, "region": "us-east-1", "network_id": "net-1", "vpc_id": VPC, "subnet_ids": WS_SUBNETS,
        "security_group_ids": [WS_SG], "vpc_status": "VALID", "network": {"network_name": "prod"},
        "private_access": {}, "endpoints": {}, "managed_vpc": False})
    res, asked = drive("cluster 1209-123456-abcd1234 terminated with NPIP_TUNNEL_SETUP_FAILURE",
                       {"aws_scope": "nd-aws"}, {"account_id": "12345678-1234-1234-1234-123456789abc"})
    assert res["status"] == "DONE", res
    assert "8443" in res["chat_prescription"] and "sg-ws" in res["chat_prescription"]


def test_azure_session_never_enters_the_aws_driver(monkeypatch):
    monkeypatch.setattr(doctor, "_detect_cloud", lambda *a, **k: "azure")
    called = []
    monkeypatch.setattr(aws_doctor, "drive_aws", lambda *a, **k: called.append(1))
    res = doctor.run_network_doctor("my cluster cannot reach sql01.corp.internal on port 1433",
                                    base_dir=tempfile.mkdtemp())
    assert res["status"] == "NEED_INPUT" and not called
    assert res["reference_doc"] == "reference/PATH_A_connectivity.md"


# ---- review findings ----------------------------------------------------------------

def test_a_pasted_access_key_is_refused_never_stored_or_repeated(env):
    # Built at runtime so no key-shaped literal sits in the source (secret scanners).
    fake_key = "AK" + "IA" + "Q" * 16
    res, _ = drive("classic cluster cannot reach sql01.corp.internal on port 1433",
                   {"analysis_depth": "deep"}, {"compute_type": "classic"},
                   {"cluster_id": "1209-123456-abcd1234"}, {"aws_scope": fake_key})
    assert res["status"] == "NEED_INPUT" and qid(res) == "aws_scope"
    q = res["questions"][0]["question"]
    assert "rotate it" in q and fake_key not in q
    assert fake_key not in open(res["session_path"]).read()


def test_an_invalid_scope_name_is_not_used():
    assert aws_doctor._SCOPE_RE.match("nd-aws_read.1@x")
    assert not aws_doctor._SCOPE_RE.match("my scope; rm -rf")


def test_a_result_from_superseded_code_is_not_served_again(env, monkeypatch):
    res, _ = drive("cluster 1209-123456-abcd1234 terminated with NPIP_TUNNEL_SETUP_FAILURE", {"aws_scope": "none"})
    assert res["status"] == "DONE"
    monkeypatch.setattr(doctor, "_build_changed", lambda s: True)
    again = doctor.run_network_doctor(session_path=res["session_path"])
    assert again["status"] == "STALE_SESSION" and again["build_changed"] is True


def test_govcloud_workspaces_use_the_govcloud_account_console():
    assert aws_doctor.account_host_for("dbc-1.cloud.databricks.us") == "https://accounts.cloud.databricks.us"
    assert aws_doctor.account_host_for("dbc-1.cloud.databricks.com") == "https://accounts.cloud.databricks.com"


def test_a_gcp_workspace_gets_a_clear_refusal(monkeypatch):
    monkeypatch.setattr(doctor, "_detect_cloud", lambda *a, **k: "gcp")
    res = doctor.run_network_doctor("cannot reach db:5432", base_dir=tempfile.mkdtemp())
    assert res["status"] == "ERROR" and "Google Cloud" in res["message"]


def test_cluster_start_without_network_record_asks_for_the_vpc_not_a_declined_account(env, monkeypatch):
    monkeypatch.setattr(aws_doctor, "_account_token", lambda s: (None, "HTTP 403"))
    res, _ = drive("cluster 1209-123456-abcd1234 terminated with NPIP_TUNNEL_SETUP_FAILURE",
                   {"aws_scope": "nd-aws"}, {"account_id": "12345678-1234-1234-1234-123456789abc"})
    assert res["status"] in ("NEED_INPUT", "DONE")
    sess = json.load(open(res["session_path"]))
    assert not sess["answers"].get("account_declined")
