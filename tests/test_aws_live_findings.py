"""Regressions for what the live AWS test run found (one test per finding)."""
import aws_api
import aws_doctor
import doctor
import serverless_ncc_checks
from aws_connectivity import run_aws_serverless_checks
from aws_correlation import aws_correlate
from models import SKIP_KIND_META, SKIP_NOT_APPLICABLE, SKIP_UNVERIFIED, CheckResult, Status
from test_aws_doctor import drive, env, qid  # noqa: F401  (env is a fixture)

CLASSIC = ({"analysis_depth": "deep"}, {"compute_type": "classic"}, {"cluster_id": "1209-123456-abcd1234"},
           {"aws_scope": "nd-aws"})


def _row(name, status, msg="", **md):
    return CheckResult(name, "t", Status(status), msg, metadata=md)


# ---- 1. a private hosted zone answers for a public name ------------------------------

def test_private_zone_override_is_named(env):
    env["api"].on("route53", "list_hosted_zones_by_vpc", {
        "HostedZoneSummaries": [{"HostedZoneId": "Z0TEST", "Name": "pypi.org.",
                                 "Owner": {"OwningAccount": "111122223333"}}], "MaxItems": "100"})
    env["api"].on("route53", "list_resource_record_sets", {
        "ResourceRecordSets": [{"Name": "pypi.org.", "Type": "A", "TTL": 60,
                                "ResourceRecords": [{"Value": "10.0.250.250"}]}],
        "IsTruncated": False, "MaxItems": "1"})
    env["set_probes"](tcp="fail", ips=("10.0.250.250",), tcp_msg="Connection failed: [Errno 113] No route to host")
    res, _ = drive("my cluster cannot connect to pypi.org on port 443", *CLASSIC)
    assert res["status"] == "DONE"
    chat = res["chat_prescription"]
    assert "private hosted zone" in chat and "Z0TEST" in chat and "10.0.250.250" in chat
    assert "dropped beyond" not in chat


# ---- 2. a public destination blocked by the policy is not an NCC finding -------------

def test_policy_blocked_public_name_does_not_blame_the_ncc(monkeypatch):
    monkeypatch.setattr(serverless_ncc_checks, "check_egress_policy", lambda *a, **k: _row(
        "Egress Network Policy", "fail", "FQDN 'pypi.org' is NOT in the egress allow-list of policy 'np'"))
    monkeypatch.setattr(serverless_ncc_checks, "check_ncc_attached", lambda *a, **k: (None, _row(
        "NCC Attached", "fail", "No NCC attached", readable=True, attached=False)))
    completed = {"dns": _row("DNS Resolution", "fail", "Temporary failure in name resolution", ips=[]),
                 "tcp": _row("TCP Connectivity", "fail", "not attempted")}
    rows = run_aws_serverless_checks({"account_id": "a", "workspace_id": "1", "token": "t"},
                                     "pypi.org", 443, completed)
    for k in ("aws_ncc_pe", "aws_ncc_attach"):
        assert rows[k].status == Status.SKIP and rows[k].metadata[SKIP_KIND_META] == SKIP_NOT_APPLICABLE
    diags = aws_correlate({**completed, **rows}, {"compute_type": "serverless"})
    assert [d.pattern_id for d in diags] == ["aws_serverless_policy_blocks"]


# ---- 3. a stopped cluster ------------------------------------------------------------

def test_stopped_cluster_is_asked_again_with_the_reason(env, monkeypatch):
    monkeypatch.setattr(aws_doctor, "_cluster_record", lambda cid: {
        "cluster_id": cid, "state": "TERMINATED", "aws_attributes": {"zone_id": "us-east-1a"}})
    res, _ = drive("my cluster cannot connect to pypi.org on port 443", *CLASSIC[:3])
    assert res["status"] == "NEED_INPUT" and qid(res) == "cluster_id"
    q = res["questions"][0]["question"]
    assert "1209-123456-abcd1234" in q and "TERMINATED" in q


def test_probe_rows_that_are_only_skips_measure_nothing():
    checks = {k: CheckResult(n, "t", Status.SKIP, "Not measured", metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
              for k, n in (("dns", "DNS Resolution"), ("tcp", "TCP Connectivity"), ("aws_sg", "Security Group"))}
    diags = aws_correlate(checks, {"compute_type": "classic"})
    assert [d.pattern_id for d in diags] == ["aws_nothing_measured"]


def test_probe_skip_reasons_say_vpc_not_vnet():
    assert aws_doctor._aws_words("run on cluster X inside your VNet, and that did not work") == \
        "run on cluster X inside your VPC, and that did not work"


# ---- 4. an unusable interface endpoint ----------------------------------------------

def test_unusable_endpoint_is_the_only_verdict():
    checks = {"dns": _row("DNS Resolution", "pass", "Resolved", ips=["10.0.1.50"]),
              "tcp": _row("TCP Connectivity", "fail", "Connection timed out after 5.0s"),
              "aws_vpce": _row("VPC Endpoint", "fail", "the security group on interface endpoint vpce-1 does not "
                                                       "allow inbound TCP 443")}
    for k in ("aws_sg", "aws_nacl", "aws_routes", "aws_subnet_egress"):
        checks[k] = _row(k, "pass", "ok")
    diags = aws_correlate(checks, {"compute_type": "classic"})
    assert [d.pattern_id for d in diags] == ["aws_vpce_unusable"]


def test_egress_question_says_the_block_may_be_the_vpc_itself(env, monkeypatch):
    monkeypatch.setattr(aws_api, "probe_aws_reachability", lambda region, timeout=5: {
        "reachable": False, "host": "ec2", "status": 0, "reason": "no response (ConnectTimeoutError)"})
    res, _ = drive("my cluster cannot connect to pypi.org on port 443", *CLASSIC)
    assert res["status"] == "NEED_INPUT" and qid(res) == "egress_enabled"
    q = res["questions"][0]["question"]
    assert "INSIDE the workspace VPC" in q and "serverless notebook" in q


# ---- 5. an unusable secret scope is asked again, not an ERROR -------------------------

def test_missing_scope_is_asked_again_at_once(env, monkeypatch):
    good = aws_doctor._aws_api

    def api(s):
        if s["answers"].get("aws_scope") == "no-such-scope":
            return None, "Could not read `aws-access-key-id` from secret scope 'no-such-scope'."
        return good(s)
    monkeypatch.setattr(aws_doctor, "_aws_api", api)
    res, _ = drive("my cluster cannot connect to pypi.org on port 443", *CLASSIC[:3],
                   {"aws_scope": "no-such-scope"})
    assert res["status"] == "NEED_INPUT" and qid(res) == "aws_scope"
    assert "no-such-scope" in res["questions"][0]["question"]
    res = doctor.run_network_doctor(answers={"aws_scope": "nd-aws"}, session_path=res["session_path"])
    while res["status"] == "IN_PROGRESS":
        res = doctor.run_network_doctor(session_path=res["session_path"])
    assert res["status"] == "DONE"


def test_rejected_credential_is_asked_again_then_stops(env, monkeypatch):
    monkeypatch.setattr(aws_api, "aws_read_gate", lambda *a, **k: {
        "status": "credentials", "missing": [], "identity": "",
        "detail": "AWS rejected the credential (InvalidClientTokenId)"})
    res, _ = drive("my cluster cannot connect to pypi.org on port 443", *CLASSIC)
    assert res["status"] == "NEED_INPUT" and qid(res) == "aws_scope"
    assert "InvalidClientTokenId" in res["questions"][0]["question"]
    for scope in ("nd-aws-2", "nd-aws-3"):
        res = doctor.run_network_doctor(answers={"aws_scope": scope}, session_path=res["session_path"])
        while res["status"] == "IN_PROGRESS":
            res = doctor.run_network_doctor(session_path=res["session_path"])
    assert res["status"] == "ERROR" and "not a permissions finding" in (res.get("message") or res.get("error"))
