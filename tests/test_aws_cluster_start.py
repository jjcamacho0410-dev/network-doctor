"""Path C on AWS: error parsing, each cluster-start check, the rules and the two reports."""
import pytest

import aws_cluster_start_checks as acs
import serverless_ncc_checks
from aws_fakes import (FakeAws, NAT_SUBNET, VPC, WS_SG, WS_SUBNETS, acl_entry, healthy_vpc,
                       open_acl, perm, route, route_table, sg)
from aws_infra_checks import AwsInfraChecker
from models import SKIP_KIND_META, SKIP_NOT_APPLICABLE, SKIP_UNVERIFIED, Severity, Status

NETWORK = {"vpc_id": VPC, "subnet_ids": WS_SUBNETS, "security_group_ids": [WS_SG], "source": "test"}


def checker(api):
    return AwsInfraChecker(api, VPC, WS_SUBNETS, [WS_SG])


# ---- parsing ------------------------------------------------------------------------

@pytest.mark.parametrize("text,code,signal", [
    ("Cluster terminated. Reason: NPIP_TUNNEL_SETUP_FAILURE", "NPIP_TUNNEL_SETUP_FAILURE", "tunnel_failure"),
    ("BOOTSTRAP_TIMEOUT_DUE_TO_MISCONFIG: VM bootstrap timed out", "BOOTSTRAP_TIMEOUT_DUE_TO_MISCONFIG",
     "bootstrap_timeout"),
    ("termination: AWS_INSUFFICIENT_FREE_ADDRESSES_IN_SUBNET_FAILURE",
     "AWS_INSUFFICIENT_FREE_ADDRESSES_IN_SUBNET_FAILURE", "subnet_exhausted"),
    ("X_NHC_DNS_SERVER_UNREACHABLE on worker", "X_NHC_DNS_SERVER_UNREACHABLE", "dns_failure"),
    ("NETWORK_CHECK_STORAGE_FAILURE_DUE_TO_MISCONFIG", "NETWORK_CHECK_STORAGE_FAILURE_DUE_TO_MISCONFIG",
     "storage_unreachable"),
    ("AWS_INSUFFICIENT_INSTANCE_CAPACITY_FAILURE in us-east-1a", "AWS_INSUFFICIENT_INSTANCE_CAPACITY_FAILURE",
     "not_network"),
    ("CONTROL_PLANE_REQUEST_FAILURE then INSTANCE_UNREACHABLE", "CONTROL_PLANE_REQUEST_FAILURE",
     "instance_unreachable"),
])
def test_codes_are_recognised(text, code, signal):
    p = acs.parse_aws_cluster_error(text)
    assert p["is_cluster_start"] and p["error_code"] == code and p["signals"].get(signal)


def test_plain_language_launch_failure_is_recognised_and_prose_about_something_else_is_not():
    assert acs.parse_aws_cluster_error("my cluster won't start, stuck at Finding instances")["is_cluster_start"]
    assert acs.parse_aws_cluster_error("meu cluster não sobe")["is_cluster_start"]
    assert not acs.parse_aws_cluster_error("our dashboard never comes up")["is_cluster_start"]
    assert not acs.parse_aws_cluster_error("cannot reach sql01.corp.internal:1433")["is_cluster_start"]


def test_a_network_code_beside_a_capacity_code_is_the_one_reported():
    p = acs.parse_aws_cluster_error("AWS_INSUFFICIENT_INSTANCE_CAPACITY_FAILURE, NPIP_TUNNEL_SETUP_FAILURE")
    assert p["error_code"] == "NPIP_TUNNEL_SETUP_FAILURE" and p["signals"]["not_network"]


# ---- the account record -------------------------------------------------------------

def test_workspace_network_is_read_from_the_account_api(monkeypatch):
    data = {
        "/workspaces/123": {"workspace_id": 123, "aws_region": "us-east-1", "network_id": "net-1",
                            "private_access_settings_id": "pas-1"},
        "/networks/net-1": {"network_id": "net-1", "vpc_id": VPC, "subnet_ids": WS_SUBNETS,
                            "security_group_ids": [WS_SG], "vpc_status": "VALID",
                            "vpc_endpoints": {"rest_api": ["reg-rest"], "dataplane_relay": ["reg-relay"]}},
        "/private-access-settings/pas-1": {"public_access_enabled": True},
        "/vpc-endpoints/reg-rest": {"aws_vpc_endpoint_id": "vpce-rest", "state": "available"},
        "/vpc-endpoints/reg-relay": {"aws_vpc_endpoint_id": "vpce-relay", "state": "available"},
    }

    def fake_get(url, token, timeout=15):
        for suffix, body in data.items():
            if url.endswith(suffix):
                return {"ok": True, "data": body, "error": "", "kind": "", "status": 200}
        return {"ok": False, "data": {}, "error": "HTTP 404", "kind": "not_found", "status": 404}

    monkeypatch.setattr(serverless_ncc_checks, "_account_get", fake_get)
    got = acs.get_aws_workspace_network("", "acc", "123", "tok")
    assert got["ok"] and got["vpc_id"] == VPC and got["region"] == "us-east-1"
    assert set(got["endpoints"]) == {"reg-rest", "reg-relay"}


def test_account_api_refusal_is_carried_not_raised(monkeypatch):
    monkeypatch.setattr(serverless_ncc_checks, "_account_get", lambda url, token, timeout=15: {
        "ok": False, "data": {}, "error": "HTTP 403: not an account admin", "kind": "unauthorized"})
    got = acs.get_aws_workspace_network("", "acc", "123", "tok")
    assert not got["ok"] and got["kind"] == "unauthorized"


def test_broken_network_object_names_databricks_own_errors():
    r = acs.check_workspace_network_object({
        "ok": True, "network_id": "net-1", "vpc_id": VPC, "subnet_ids": WS_SUBNETS,
        "security_group_ids": [WS_SG], "vpc_status": "BROKEN",
        "network": {"network_name": "prod", "error_messages": [
            {"error_type": "securityGroup", "error_message": "sg-ws does not exist"}]}})
    assert r.status == Status.FAIL and "sg-ws does not exist" in r.message


def test_managed_vpc_is_not_applicable():
    r = acs.check_workspace_network_object({"ok": True, "managed_vpc": True})
    assert r.status == Status.SKIP and r.metadata[SKIP_KIND_META] == SKIP_NOT_APPLICABLE


# ---- checks -------------------------------------------------------------------------

def test_healthy_vpc_has_no_blocking_finding():
    rep = acs.diagnose_aws_cluster_start("NPIP_TUNNEL_SETUP_FAILURE", healthy_vpc(), NETWORK)
    sevs = {d.severity for d in rep.diagnoses}
    assert Severity.CRITICAL not in sevs and Severity.HIGH not in sevs
    assert rep.diagnoses[0].pattern_id == "aws_cs_no_infra_cause"
    for key, _label in acs.AWS_CLUSTER_START_ROWS[1:]:
        assert key in rep.checks


def test_dns_attributes_off():
    api = healthy_vpc()
    api.on("ec2", "describe_vpc_attribute", lambda p: (
        {"EnableDnsSupport": {"Value": True}} if p["Attribute"] == "enableDnsSupport"
        else {"EnableDnsHostnames": {"Value": False}}))
    r = acs.check_vpc_dns_attributes(checker(api))
    assert r.status == Status.FAIL and r.metadata["off"] == ["enableDnsHostnames"]
    assert "--enable-dns-hostnames" in r.recommendation


def test_subnets_one_zone_bad_netmask_and_exhausted():
    api = healthy_vpc()
    api.on("ec2", "describe_subnets", {"Subnets": [
        {"SubnetId": "subnet-ws1", "CidrBlock": "10.0.1.0/28", "AvailabilityZone": "us-east-1a",
         "AvailableIpAddressCount": 0},
        {"SubnetId": "subnet-ws2", "CidrBlock": "10.0.2.0/24", "AvailabilityZone": "us-east-1a",
         "AvailableIpAddressCount": 200}]})
    r = acs.check_workspace_subnets(checker(api))
    assert r.status == Status.FAIL
    assert "one Availability Zone" in r.message and "/28" in r.message and r.metadata["exhausted"] == ["subnet-ws1"]


def test_sg_missing_self_reference_and_8443_is_critical():
    api = healthy_vpc()
    api.on("ec2", "describe_security_groups", {"SecurityGroups": [sg(
        egress=[perm("tcp", 443, cidrs=["0.0.0.0/0"]), perm("tcp", 3306, cidrs=["0.0.0.0/0"])],
        ingress=[perm("-1", groups=[WS_SG])])]})
    r = acs.check_required_security_group_rules(checker(api))
    assert r.status == Status.FAIL
    assert r.metadata["missing_ports"][:2] == ["egress-self", "8443-8445"]
    assert "authorize-security-group-egress --group-id sg-ws" in r.recommendation


def test_sg_missing_only_3306_is_a_warning():
    api = healthy_vpc()
    api.on("ec2", "describe_security_groups", {"SecurityGroups": [sg(
        egress=[perm("-1", groups=[WS_SG]), perm("tcp", 443, cidrs=["0.0.0.0/0"]),
                perm("tcp", 8443, 8451, cidrs=["0.0.0.0/0"])],
        ingress=[perm("-1", groups=[WS_SG])])]})
    r = acs.check_required_security_group_rules(checker(api))
    assert r.status == Status.WARN and r.metadata["missing_critical"] == []


def test_privatelink_adds_6666():
    api = healthy_vpc()
    api.on("ec2", "describe_security_groups", {"SecurityGroups": [sg(
        egress=[perm("-1", groups=[WS_SG]), perm("tcp", 443, cidrs=["0.0.0.0/0"]),
                perm("tcp", 3306, cidrs=["0.0.0.0/0"]), perm("tcp", 8443, 8451, cidrs=["0.0.0.0/0"])],
        ingress=[perm("-1", groups=[WS_SG])])]})
    assert acs.check_required_security_group_rules(checker(api)).status == Status.PASS
    r = acs.check_required_security_group_rules(checker(api), privatelink=True)
    assert r.status == Status.FAIL and "6666" in r.message


def test_nacl_denying_8443():
    api = healthy_vpc()
    acl = open_acl()
    acl["Entries"] = [acl_entry(50, "deny", True, "0.0.0.0/0", "6", (8443, 8445))] + acl["Entries"]
    api.on("ec2", "describe_network_acls", {"NetworkAcls": [acl]})
    r = acs.check_required_nacl_rules(checker(api))
    assert r.status == Status.FAIL and "8443" in r.message and "rule 50" in r.message


def test_backend_privatelink_endpoint_without_private_dns():
    api = healthy_vpc()
    api.on("ec2", "describe_vpc_endpoints", {"VpcEndpoints": [
        {"VpcEndpointId": "vpce-rest", "VpcEndpointType": "Interface", "State": "available",
         "PrivateDnsEnabled": False, "Groups": [{"GroupId": "sg-ep"}], "ServiceName": "com.amazonaws.vpce.x"},
        {"VpcEndpointId": "vpce-relay", "VpcEndpointType": "Interface", "State": "available",
         "PrivateDnsEnabled": True, "Groups": [{"GroupId": "sg-ep"}], "ServiceName": "com.amazonaws.vpce.y"}]})
    api.on("ec2", "describe_security_groups", lambda p: {"SecurityGroups": (
        [sg("sg-ep", ingress=[perm("tcp", 443, groups=[WS_SG]), perm("tcp", 6666, groups=[WS_SG]),
                              perm("tcp", 8443, 8451, groups=[WS_SG])])]
        if p.get("GroupIds") == ["sg-ep"] else [sg()])})
    ws_net = {"network": {"vpc_endpoints": {"rest_api": ["reg-rest"], "dataplane_relay": ["reg-relay"]}},
              "endpoints": {"reg-rest": {"aws_vpc_endpoint_id": "vpce-rest", "state": "available"},
                            "reg-relay": {"aws_vpc_endpoint_id": "vpce-relay", "state": "available"}}}
    r = acs.check_backend_privatelink(checker(api), ws_net)
    assert r.status == Status.FAIL and r.metadata["problems"] == [
        "REST API (workspace) endpoint vpce-rest has private DNS names OFF, so the workspace "
        "hostnames still resolve to public addresses"]


def test_public_access_blocked_without_backend_endpoints():
    r = acs.check_backend_privatelink(checker(healthy_vpc()),
                                      {"private_access": {"public_access_enabled": False}, "network": {}})
    assert r.status == Status.FAIL


def test_no_privatelink_is_not_applicable():
    r = acs.check_backend_privatelink(checker(healthy_vpc()), {})
    assert r.status == Status.SKIP and r.metadata[SKIP_KIND_META] == SKIP_NOT_APPLICABLE


# ---- rules and determinism ----------------------------------------------------------

def _no_egress_and_bad_sg(api):
    api.on("ec2", "describe_route_tables", {"RouteTables": [route_table("rtb-ws", WS_SUBNETS)]})
    api.on("ec2", "describe_security_groups", {"SecurityGroups": [sg(
        egress=[perm("tcp", 443, cidrs=["0.0.0.0/0"])], ingress=[perm("-1", groups=[WS_SG])])]})
    return api


def test_multi_fault_vpc_always_leads_with_the_same_cause():
    heads = {acs.diagnose_aws_cluster_start("NPIP_TUNNEL_SETUP_FAILURE", _no_egress_and_bad_sg(healthy_vpc()),
                                            NETWORK).diagnoses[0].pattern_id for _ in range(5)}
    assert heads == {"aws_cs_sg_missing_rules"}
    rep = acs.diagnose_aws_cluster_start("NPIP_TUNNEL_SETUP_FAILURE", _no_egress_and_bad_sg(healthy_vpc()), NETWORK)
    pids = [d.pattern_id for d in rep.diagnoses]
    assert "aws_cs_no_internet_egress" in pids and pids.index("aws_cs_sg_missing_rules") < pids.index(
        "aws_cs_no_internet_egress")
    assert [d.fix_order for d in rep.diagnoses if d.severity != Severity.INFO][:2] == [1, 2]


def test_capacity_failure_says_it_is_not_network():
    rep = acs.diagnose_aws_cluster_start("AWS_INSUFFICIENT_INSTANCE_CAPACITY_FAILURE", healthy_vpc(), NETWORK)
    assert rep.diagnoses[0].pattern_id == "aws_cs_not_network"
    assert "not a network problem" in rep.diagnoses[0].root_cause
    assert "aws_cs_no_infra_cause" not in [d.pattern_id for d in rep.diagnoses]


def test_egress_through_a_transit_gateway_asks_before_concluding():
    api = healthy_vpc()
    api.on("ec2", "describe_route_tables", {"RouteTables": [route_table(
        "rtb-ws", WS_SUBNETS, [route("0.0.0.0/0", TransitGatewayId="tgw-hub")])]})
    rep = acs.diagnose_aws_cluster_start("NPIP_TUNNEL_SETUP_FAILURE", api, NETWORK)
    d = next(d for d in rep.diagnoses if d.pattern_id == "aws_cs_egress_leaves_vpc")
    assert d.needs_confirmation and d.follow_up_questions


def test_unreadable_vpc_is_never_a_cause():
    api = healthy_vpc()
    for op in ("describe_route_tables", "describe_security_groups", "describe_network_acls",
               "describe_subnets", "describe_vpc_attribute", "describe_vpc_endpoints"):
        api.deny("ec2", op)
    rep = acs.diagnose_aws_cluster_start("NPIP_TUNNEL_SETUP_FAILURE", api, NETWORK)
    assert [d.pattern_id for d in rep.diagnoses] == ["aws_cs_no_infra_cause"]
    assert "Not read" in rep.diagnoses[0].root_cause
    for key in ("aws_sg_rules", "aws_nacl_rules", "aws_subnet_egress", "aws_subnets"):
        assert rep.checks[key].metadata[SKIP_KIND_META] == SKIP_UNVERIFIED


def test_unknown_vpc_marks_every_aws_row_unverified():
    rep = acs.diagnose_aws_cluster_start("NPIP_TUNNEL_SETUP_FAILURE", healthy_vpc(), {},
                                         ws_net_unread_reason="no account id was given")
    assert "no account id was given" in rep.checks["aws_ws_network"].message
    assert all(rep.checks[k].status == Status.SKIP for k, _ in acs.AWS_CLUSTER_START_ROWS)


# ---- the credential-free report -----------------------------------------------------

_AWS_OBJECT_WORDS = ("security group", "route table", "network acl", "nat gateway", "vpc endpoint",
                     "firewall", "subnet", "privatelink")


def test_databricks_only_report_names_no_aws_object_as_cause():
    cs = {"cluster_id": "1209-123456-abcd1234", "state": "TERMINATED",
          "termination_reason": {"code": "NPIP_TUNNEL_SETUP_FAILURE", "type": "CLIENT_ERROR"}}
    rep = acs.diagnose_aws_cluster_start_databricks_only("my cluster won't start", cluster_state=cs)
    d = rep.diagnoses[0]
    assert d.pattern_id == "aws_cs_not_checked" and d.severity == Severity.INFO
    assert "NPIP_TUNNEL_SETUP_FAILURE" in d.root_cause
    assert not any(w in d.root_cause.lower() for w in _AWS_OBJECT_WORDS)
    assert rep.checks["cluster_termination"].status == Status.FAIL
    assert all(rep.checks[k].status == Status.SKIP for k, _ in acs.AWS_CLUSTER_START_ROWS)


def test_databricks_only_report_on_a_capacity_code_still_names_it():
    rep = acs.diagnose_aws_cluster_start_databricks_only("AWS_RESOURCE_QUOTA_EXCEEDED")
    assert rep.diagnoses[0].pattern_id == "aws_cs_not_network"


def test_vpc_known_but_subnets_unknown_is_unverified_not_a_failure():
    api = healthy_vpc()
    rep = acs.diagnose_aws_cluster_start("NPIP_TUNNEL_SETUP_FAILURE", api,
                                         {"vpc_id": VPC, "subnet_ids": [], "security_group_ids": [WS_SG]})
    for k in ("aws_subnets", "aws_nacl_rules"):
        assert rep.checks[k].status == Status.SKIP and rep.checks[k].metadata[SKIP_KIND_META] == SKIP_UNVERIFIED
    assert "aws_cs_subnet_layout" not in [d.pattern_id for d in rep.diagnoses]


def test_nacl_prescription_names_the_return_range_it_tested():
    api = healthy_vpc()
    acl = open_acl()
    acl["Entries"] = [acl_entry(100, egress=True), acl_entry(100, "allow", False, "10.0.0.0/16"),
                      acl_entry(32767, "deny", False)]
    api.on("ec2", "describe_network_acls", {"NetworkAcls": [acl]})
    r = acs.check_required_nacl_rules(checker(api))
    assert r.status == Status.FAIL and "TCP 1024-65535 from 0.0.0.0/0" in r.recommendation
