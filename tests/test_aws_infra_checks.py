"""aws_infra_checks: the pure evaluators and the classic-VPC checks built on them."""
import aws_api
import aws_infra_checks as aic
from aws_fakes import (FakeAws, NAT_SUBNET, VPC, WS_SG, WS_SUBNETS, acl_entry, healthy_vpc,
                       open_acl, perm, route, route_table, sg)
from models import SKIP_KIND_META, SKIP_NOT_APPLICABLE, SKIP_UNVERIFIED, Status


def checker(api, subnets=WS_SUBNETS, groups=(WS_SG,)):
    return aic.AwsInfraChecker(api, VPC, subnets, list(groups))


# ---- security groups ---------------------------------------------------------------

def test_sg_allows_by_cidr_and_reports_the_rule():
    v = aic.sg_egress_verdict([sg(egress=[perm("tcp", 443, cidrs=["0.0.0.0/0"])])], "52.1.1.1", 443)
    assert v["allowed"] is True and "sg-ws" in v["rule"]


def test_sg_with_no_matching_rule_blocks():
    v = aic.sg_egress_verdict([sg(egress=[perm("tcp", 443, cidrs=["0.0.0.0/0"])])], "10.9.9.9", 1433)
    assert v["allowed"] is False


def test_sg_all_protocols_rule_has_no_ports():
    v = aic.sg_egress_verdict([sg(egress=[perm("-1", cidrs=["10.0.0.0/8"])])], "10.9.9.9", 1433)
    assert v["allowed"] is True


def test_sg_rule_to_an_unresolved_group_is_unknown_not_blocked():
    v = aic.sg_egress_verdict([sg(egress=[perm("tcp", 1433, groups=["sg-db"])])], "10.9.9.9", 1433)
    assert v["allowed"] is None and v["unresolved"] == ["security group sg-db"]


def test_sg_self_reference_does_not_make_every_verdict_unknown():
    rules = [sg(egress=[perm("-1", groups=[WS_SG]), perm("tcp", 443, cidrs=["0.0.0.0/0"])])]
    assert aic.sg_egress_verdict(rules, "10.9.9.9", 1433)["allowed"] is None
    assert aic.sg_egress_verdict(rules, "10.9.9.9", 1433, groups_resolved=True)["allowed"] is False
    assert aic.sg_egress_verdict(rules, "10.0.1.7", 1433, peer_group_ids=[WS_SG],
                                 groups_resolved=True)["allowed"] is True


def test_sg_prefix_list_resolved_and_unresolved():
    rules = [sg(egress=[perm("tcp", 443, prefix_lists=["pl-s3"])])]
    assert aic.sg_egress_verdict(rules, "52.216.1.1", 443, prefix_lists={"pl-s3": ["52.216.0.0/15"]})["allowed"]
    assert aic.sg_egress_verdict(rules, "52.216.1.1", 443)["allowed"] is None


def test_sg_ingress_by_source_group():
    v = aic.sg_ingress_verdict([sg("sg-ep", ingress=[perm("tcp", 443, groups=[WS_SG])])],
                               "10.0.1.4", 443, source_group_ids=[WS_SG])
    assert v["allowed"] is True


# ---- network ACLs ------------------------------------------------------------------

def test_nacl_first_matching_rule_wins():
    entries = [acl_entry(90, "deny", True, "10.9.0.0/16"), acl_entry(100, "allow", True)]
    v = aic.nacl_verdict(entries, "10.9.9.9", 1433, egress=True)
    assert v == {"allowed": False, "rule_number": 90, "action": "deny", "cidr": "10.9.0.0/16"}
    assert aic.nacl_verdict(entries, "8.8.8.8", 443, egress=True)["allowed"] is True


def test_nacl_with_no_rule_is_the_implicit_deny():
    v = aic.nacl_verdict([acl_entry(100, "allow", True, proto="6", ports=(443, 443))],
                         "8.8.8.8", 1433, egress=True)
    assert v["allowed"] is False and v["rule_number"] is None


def test_nacl_return_range_must_be_covered_in_full():
    entries = [acl_entry(100, "allow", False, proto="6", ports=(1024, 4000))]
    assert aic.nacl_verdict(entries, "8.8.8.8", (1024, 65535), egress=False)["allowed"] is False
    entries = [acl_entry(100, "allow", False, proto="6", ports=(1024, 65535))]
    assert aic.nacl_verdict(entries, "8.8.8.8", (1024, 65535), egress=False)["allowed"] is True


# ---- routes ------------------------------------------------------------------------

def test_route_lookup_is_longest_prefix():
    rt = route_table("rtb", routes=[route("0.0.0.0/0", NatGatewayId="nat-1"),
                                    route("10.9.0.0/16", TransitGatewayId="tgw-1")])
    hit = aic.route_lookup(rt, "10.9.1.1")
    assert (hit["kind"], hit["target"], hit["prefix"]) == ("transit_gateway", "tgw-1", "10.9.0.0/16")
    assert aic.route_lookup(rt, "8.8.8.8")["kind"] == "nat_gateway"
    assert aic.route_lookup(rt, "10.0.5.5")["kind"] == "local"


def test_route_lookup_blackhole_and_missing():
    rt = route_table("rtb", routes=[route("10.9.0.0/16", "blackhole", NatGatewayId="nat-gone")])
    assert aic.route_lookup(rt, "10.9.1.1")["blackhole"] is True
    assert aic.route_lookup(rt, "8.8.8.8")["found"] is False


def test_subnet_uses_main_table_without_explicit_association():
    tables = [route_table("rtb-main", main=True), route_table("rtb-x", ["subnet-x"])]
    assert aic.route_table_for_subnet(tables, "subnet-ws1")["RouteTableId"] == "rtb-main"
    assert aic.route_table_for_subnet(tables, "subnet-x")["RouteTableId"] == "rtb-x"


# ---- service names / firewall domains ----------------------------------------------

def test_aws_service_for_host():
    assert aic.aws_service_for_host("s3.us-east-1.amazonaws.com") == ("com.amazonaws.us-east-1.s3", "s3")
    assert aic.aws_service_for_host("my-bucket.s3.eu-west-1.amazonaws.com")[0] == "com.amazonaws.eu-west-1.s3"
    assert aic.aws_service_for_host("sts.us-west-2.amazonaws.com")[1] == "sts"
    assert aic.aws_service_for_host("kinesis.us-east-1.amazonaws.com")[0] == "com.amazonaws.us-east-1.kinesis-streams"
    assert aic.aws_service_for_host("mydb.abc123.us-east-1.rds.amazonaws.com") == ("", "")
    assert aic.aws_service_for_host("sql01.corp.internal") == ("", "")


def test_firewall_domain_semantics():
    assert aic.domain_matches_target("a.pypi.org", ".pypi.org")
    assert aic.domain_matches_target("pypi.org", ".pypi.org")
    assert not aic.domain_matches_target("a.pypi.org", "pypi.org")


def _dl(kind, targets):
    return {"RulesSource": {"RulesSourceList": {"GeneratedRulesType": kind, "Targets": targets,
                                                "TargetTypes": ["TLS_SNI", "HTTP_HOST"]}}}


def test_firewall_allowlist_drops_what_it_does_not_name():
    groups = {"allow-db": _dl("ALLOWLIST", [".cloud.databricks.com"])}
    assert aic.firewall_domain_verdict({}, groups, "tunnel.us-east-1.cloud.databricks.com")["verdict"] == "allowed"
    assert aic.firewall_domain_verdict({}, groups, "pypi.org")["verdict"] == "not_listed"


def test_firewall_denylist_and_opaque_rules():
    assert aic.firewall_domain_verdict({}, {"deny": _dl("DENYLIST", ["pypi.org"])}, "pypi.org")["verdict"] == "denied"
    opaque = {"suricata": {"RulesSource": {"RulesString": "pass tls ..."}}}
    assert aic.firewall_domain_verdict({}, opaque, "pypi.org")["verdict"] == "unknown"


# ---- the checker -------------------------------------------------------------------

def test_healthy_vpc_passes_every_classic_check():
    c = checker(healthy_vpc())
    assert c.check_security_groups("52.1.1.1", 443).status == Status.PASS
    assert c.check_network_acls("52.1.1.1", 443).status == Status.PASS
    assert c.check_routes("52.1.1.1").status == Status.PASS
    egress = c.check_subnet_egress()
    assert egress.status == Status.PASS and egress.metadata["nat_public_ips"] == ["54.1.2.3"]
    assert c.check_dns_config("pypi.org").status == Status.PASS


def test_security_group_block_names_group_port_and_a_runnable_fix():
    r = checker(healthy_vpc()).check_security_groups("10.9.9.9", 1433, "sql01.corp.internal")
    assert r.status == Status.FAIL and r.metadata["allowed"] is False
    assert "sg-ws" in r.message and "1433" in r.message
    assert "authorize-security-group-egress --group-id sg-ws" in r.recommendation


def test_security_group_unknown_when_no_group_identified():
    r = checker(healthy_vpc(), groups=()).check_security_groups("10.9.9.9", 1433)
    assert r.status == Status.SKIP and r.metadata[SKIP_KIND_META] == SKIP_UNVERIFIED


def test_nacl_blocking_the_reply_is_named_as_the_return_direction():
    api = healthy_vpc()
    acl = open_acl()
    acl["Entries"] = [acl_entry(100, egress=True),
                      acl_entry(100, "allow", False, proto="6", ports=(443, 443)),
                      acl_entry(32767, "deny", False)]
    api.on("ec2", "describe_network_acls", {"NetworkAcls": [acl]})
    r = checker(api).check_network_acls("52.1.1.1", 443)
    assert r.status == Status.FAIL and r.metadata["blocked"][0]["direction"] == "inbound"
    assert "stateless" in r.message and "1024-65535" in r.recommendation


def test_blackhole_route_to_target():
    api = healthy_vpc()
    api.on("ec2", "describe_route_tables", {"RouteTables": [route_table(
        "rtb-ws", WS_SUBNETS, [route("10.9.0.0/16", "blackhole", TransitGatewayId="tgw-gone"),
                               route("0.0.0.0/0", NatGatewayId="nat-1")])]})
    r = checker(api).check_routes("10.9.1.1")
    assert r.status == Status.FAIL and r.metadata["blackhole"] is True and "BLACKHOLE" in r.message


def test_public_target_sent_straight_to_an_internet_gateway_fails():
    api = healthy_vpc()
    api.on("ec2", "describe_route_tables", {"RouteTables": [route_table(
        "rtb-ws", WS_SUBNETS, [route("0.0.0.0/0", GatewayId="igw-1")])]})
    c = checker(api)
    assert c.check_routes("52.1.1.1").status == Status.FAIL
    egress = c.check_subnet_egress()
    assert egress.status == Status.FAIL and egress.metadata["broken_end"] == "internet_gateway_direct"


def test_no_default_route_and_dead_nat():
    api = healthy_vpc()
    api.on("ec2", "describe_route_tables", {"RouteTables": [route_table("rtb-ws", WS_SUBNETS)]})
    r = checker(api).check_subnet_egress()
    assert r.status == Status.FAIL and r.metadata["broken_end"] == "no_default_route"
    assert "create-route --route-table-id rtb-ws" in r.recommendation

    api = healthy_vpc()
    api.on("ec2", "describe_nat_gateways", {"NatGateways": [
        {"NatGatewayId": "nat-1", "State": "failed", "SubnetId": NAT_SUBNET}]})
    assert checker(api).check_subnet_egress().metadata["broken_end"] == "nat_not_available"


def test_default_route_to_transit_gateway_is_unknown_not_broken():
    api = healthy_vpc()
    api.on("ec2", "describe_route_tables", {"RouteTables": [route_table(
        "rtb-ws", WS_SUBNETS, [route("0.0.0.0/0", TransitGatewayId="tgw-hub")])]})
    r = checker(api).check_subnet_egress()
    assert r.status == Status.WARN and r.metadata["unknown_end"] == "transit_gateway"


def _firewalled(api, groups):
    """ws subnet -> NAT -> firewall endpoint -> firewall subnet -> igw."""
    api.on("ec2", "describe_route_tables", {"RouteTables": [
        route_table("rtb-ws", WS_SUBNETS, [route("0.0.0.0/0", NatGatewayId="nat-1")]),
        route_table("rtb-nat", [NAT_SUBNET], [route("0.0.0.0/0", GatewayId="vpce-fw")]),
        route_table("rtb-fw", ["subnet-fw"], [route("0.0.0.0/0", GatewayId="igw-1")])]})
    api.on("ec2", "describe_vpc_endpoints", {"VpcEndpoints": [
        {"VpcEndpointId": "vpce-fw", "VpcEndpointType": "GatewayLoadBalancer", "State": "available",
         "SubnetIds": ["subnet-fw"], "ServiceName": "com.amazonaws.vpce.us-east-1.fw"}]})
    api.on("network-firewall", "list_firewalls", {"Firewalls": [
        {"FirewallName": "egress-fw", "FirewallArn": "arn:aws:network-firewall:us-east-1:1:firewall/egress-fw"}]})
    api.on("network-firewall", "describe_firewall", {
        "Firewall": {"FirewallName": "egress-fw",
                     "FirewallArn": "arn:aws:network-firewall:us-east-1:1:firewall/egress-fw",
                     "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:1:firewall-policy/p",
                     "VpcId": VPC, "SubnetMappings": [{"SubnetId": "subnet-fw"}]},
        "FirewallStatus": {"Status": "READY", "ConfigurationSyncStateSummary": "IN_SYNC",
                           "SyncStates": {"us-east-1a": {"Attachment": {"EndpointId": "vpce-fw",
                                                                         "SubnetId": "subnet-fw"}}}}})
    api.on("network-firewall", "describe_firewall_policy", {
        "UpdateToken": "t", "FirewallPolicyResponse": {
            "FirewallPolicyName": "p", "FirewallPolicyArn": "arn:aws:network-firewall:us-east-1:1:firewall-policy/p",
            "FirewallPolicyId": "id"},
        "FirewallPolicy": {"StatelessDefaultActions": ["aws:forward_to_sfe"],
                           "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
                           "StatefulRuleGroupReferences": [
                               {"ResourceArn": f"arn:aws:network-firewall:us-east-1:1:stateful-rulegroup/{n}"}
                               for n in groups]}})
    api.on("network-firewall", "describe_rule_group", lambda p: {
        "UpdateToken": "t", "RuleGroupResponse": {
            "RuleGroupArn": p["RuleGroupArn"], "RuleGroupName": p["RuleGroupArn"].split("/")[-1],
            "RuleGroupId": "id"},
        "RuleGroup": groups[p["RuleGroupArn"].split("/")[-1]]})
    return api


def test_network_firewall_on_the_egress_path_is_followed_and_evaluated():
    api = _firewalled(healthy_vpc(), {"allow-db": _dl("ALLOWLIST", [".cloud.databricks.com"])})
    c = checker(api)
    egress = c.check_subnet_egress()
    assert egress.status == Status.PASS and egress.metadata["firewall"]["name"] == "egress-fw"
    blocked = c.check_egress_firewall(egress, "pypi.org")
    assert blocked.status == Status.FAIL and blocked.metadata["verdict"] == "not_listed"
    assert "egress-fw" in blocked.message and "ALLOWLIST" in blocked.recommendation
    ok = c.check_egress_firewall(egress, "oregon.cloud.databricks.com")
    assert ok.status == Status.PASS


def test_no_firewall_is_not_applicable():
    c = checker(healthy_vpc())
    r = c.check_egress_firewall(c.check_subnet_egress(), "pypi.org")
    assert r.status == Status.SKIP and r.metadata[SKIP_KIND_META] == SKIP_NOT_APPLICABLE


def test_inactive_peering_on_the_route_fails():
    api = healthy_vpc()
    api.on("ec2", "describe_route_tables", {"RouteTables": [route_table(
        "rtb-ws", WS_SUBNETS, [route("10.9.0.0/16", VpcPeeringConnectionId="pcx-1")])]})
    api.on("ec2", "describe_vpc_peering_connections", {"VpcPeeringConnections": [
        {"VpcPeeringConnectionId": "pcx-1", "Status": {"Code": "pending-acceptance"},
         "RequesterVpcInfo": {"VpcId": VPC, "OwnerId": "111122223333"},
         "AccepterVpcInfo": {"VpcId": "vpc-db", "OwnerId": "999988887777"}}]})
    c = checker(api)
    r = c.check_transit(c.check_routes("10.9.1.1"), "10.9.1.1")
    assert r.status == Status.FAIL and r.metadata["state"] == "pending-acceptance"


def test_active_peering_with_no_return_route_in_a_readable_peer():
    api = healthy_vpc()
    tables = {VPC: [route_table("rtb-ws", WS_SUBNETS, [route("10.9.0.0/16", VpcPeeringConnectionId="pcx-1")])],
              "vpc-db": [route_table("rtb-db", ["subnet-db"])]}
    api.on("ec2", "describe_route_tables",
           lambda p: {"RouteTables": tables[p["Filters"][0]["Values"][0]]})
    api.on("ec2", "describe_vpc_peering_connections", {"VpcPeeringConnections": [
        {"VpcPeeringConnectionId": "pcx-1", "Status": {"Code": "active"},
         "RequesterVpcInfo": {"VpcId": VPC, "OwnerId": "111122223333", "Region": "us-east-1"},
         "AccepterVpcInfo": {"VpcId": "vpc-db", "OwnerId": "111122223333", "Region": "us-east-1"}}]})
    c = checker(api)
    r = c.check_transit(c.check_routes("10.9.1.1"), "10.9.1.1")
    assert r.status == Status.FAIL and r.metadata["return_route"] is False
    assert "vpc-db" in r.recommendation


def test_cross_account_peer_is_unverified_not_healthy():
    api = healthy_vpc()
    api.on("ec2", "describe_route_tables", {"RouteTables": [route_table(
        "rtb-ws", WS_SUBNETS, [route("10.9.0.0/16", VpcPeeringConnectionId="pcx-1")])]})
    api.on("ec2", "describe_vpc_peering_connections", {"VpcPeeringConnections": [
        {"VpcPeeringConnectionId": "pcx-1", "Status": {"Code": "active"},
         "RequesterVpcInfo": {"VpcId": VPC, "OwnerId": "111122223333"},
         "AccepterVpcInfo": {"VpcId": "vpc-db", "OwnerId": "999988887777"}}]})
    c = checker(api)
    r = c.check_transit(c.check_routes("10.9.1.1"), "10.9.1.1")
    assert r.status == Status.WARN and "not verified" in r.message


def test_transit_gateway_without_a_route_to_the_target():
    api = healthy_vpc()
    api.on("ec2", "describe_route_tables", {"RouteTables": [route_table(
        "rtb-ws", WS_SUBNETS, [route("10.9.0.0/16", TransitGatewayId="tgw-1")])]})
    api.on("ec2", "describe_transit_gateway_attachments", {"TransitGatewayAttachments": [
        {"TransitGatewayAttachmentId": "tgw-attach-1", "State": "available",
         "Association": {"TransitGatewayRouteTableId": "tgw-rtb-1", "State": "associated"}}]})
    api.on("ec2", "search_transit_gateway_routes", {"Routes": []})
    c = checker(api)
    r = c.check_transit(c.check_routes("10.9.1.1"), "10.9.1.1")
    assert r.status == Status.FAIL and r.metadata["tgw_route"] == "none" and "tgw-rtb-1" in r.message


def test_gateway_endpoint_not_associated_with_the_workspace_route_table():
    api = healthy_vpc()
    api.on("ec2", "describe_vpc_endpoints", {"VpcEndpoints": [
        {"VpcEndpointId": "vpce-s3", "VpcEndpointType": "Gateway", "State": "available",
         "ServiceName": "com.amazonaws.us-east-1.s3", "RouteTableIds": ["rtb-other"]}]})
    r = checker(api).check_vpc_endpoints("s3.us-east-1.amazonaws.com")
    assert r.status == Status.FAIL and "rtb-ws" in r.message
    assert "--add-route-table-ids rtb-ws" in r.recommendation


def test_interface_endpoint_private_dns_off_and_sg_closed():
    api = healthy_vpc()
    api.on("ec2", "describe_vpc_endpoints", {"VpcEndpoints": [
        {"VpcEndpointId": "vpce-sts", "VpcEndpointType": "Interface", "State": "available",
         "ServiceName": "com.amazonaws.us-east-1.sts", "PrivateDnsEnabled": False,
         "Groups": [{"GroupId": "sg-ep"}], "SubnetIds": WS_SUBNETS}]})
    api.on("ec2", "describe_security_groups", lambda p: {"SecurityGroups": [
        sg("sg-ep", ingress=[perm("tcp", 22, cidrs=["10.0.0.0/16"])])] if p.get("GroupIds") == ["sg-ep"]
        else [sg()]})
    r = checker(api).check_vpc_endpoints("sts.us-east-1.amazonaws.com")
    assert r.status == Status.FAIL
    assert len(r.metadata["problems"]) == 2 and "private DNS" in r.message and "sg-ep" in r.message


def test_missing_service_endpoint_is_a_warning_and_non_aws_host_is_not_applicable():
    c = checker(healthy_vpc())
    r = c.check_vpc_endpoints("sts.us-east-1.amazonaws.com")
    assert r.status == Status.WARN and r.metadata["has_endpoint"] is False
    na = c.check_vpc_endpoints("sql01.corp.internal", 1433)
    assert na.status == Status.SKIP and na.metadata[SKIP_KIND_META] == SKIP_NOT_APPLICABLE


def test_dns_support_off_fails():
    api = healthy_vpc()
    api.on("ec2", "describe_vpc_attribute", lambda p: (
        {"EnableDnsSupport": {"Value": False}} if p["Attribute"] == "enableDnsSupport"
        else {"EnableDnsHostnames": {"Value": True}}))
    r = checker(api).check_dns_config("pypi.org")
    assert r.status == Status.FAIL and "enable-dns-support" in r.recommendation


def test_private_hosted_zone_shadowing_a_name_it_has_no_record_for():
    api = healthy_vpc()
    api.on("route53", "list_hosted_zones_by_vpc", {"HostedZoneSummaries": [
        {"HostedZoneId": "Z1", "Name": "corp.internal.", "Owner": {"OwningAccount": "1"}}],
        "MaxItems": "100"})
    api.on("route53", "list_resource_record_sets", {
        "ResourceRecordSets": [{"Name": "other.corp.internal.", "Type": "A"}],
        "IsTruncated": False, "MaxItems": "5"})
    r = checker(api).check_dns_config("sql01.corp.internal")
    assert r.status == Status.FAIL and "corp.internal" in r.message and "Z1" in r.recommendation


def test_custom_dns_servers_are_surfaced_as_a_warning():
    api = healthy_vpc()
    api.on("ec2", "describe_vpcs", {"Vpcs": [{"VpcId": VPC, "DhcpOptionsId": "dopt-1"}]})
    api.on("ec2", "describe_dhcp_options", {"DhcpOptions": [{"DhcpOptionsId": "dopt-1", "DhcpConfigurations": [
        {"Key": "domain-name-servers", "Values": [{"Value": "10.50.0.2"}]}]}]})
    r = checker(api).check_dns_config("sql01.corp.internal")
    assert r.status == Status.WARN and r.metadata["custom_dns"] is True and "10.50.0.2" in r.message


def test_denied_read_is_unverified_and_ledgered_never_a_finding():
    aws_api.drain_aws_denials()
    api = healthy_vpc().deny("ec2", "describe_route_tables")
    c = checker(api)
    for r in (c.check_routes("10.9.1.1"), c.check_subnet_egress()):
        assert r.status == Status.SKIP and r.metadata[SKIP_KIND_META] == SKIP_UNVERIFIED
        assert "NOT a finding" in r.message
    assert [d["action"] for d in aws_api.drain_aws_denials()] == ["ec2:DescribeRouteTables"]


def test_network_discovery_from_the_cluster_driver_instance():
    api = FakeAws().on("ec2", "describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-1", "VpcId": VPC, "SubnetId": "subnet-ws1", "PrivateIpAddress": "10.0.1.9",
         "SecurityGroups": [{"GroupId": WS_SG}]}]}]})
    got = aic.aws_network_from_instance(api, "i-1")
    assert (got["vpc_id"], got["subnet_ids"], got["security_group_ids"]) == (VPC, ["subnet-ws1"], [WS_SG])


def test_dns_resolving_public_while_private_dns_endpoint_exists():
    from models import CheckResult
    vpce = CheckResult("VPC Endpoint", "h", Status.PASS, "", metadata={
        "target_host": "sts.us-east-1.amazonaws.com",
        "endpoints": [{"id": "vpce-sts", "type": "Interface", "state": "available", "private_dns": True}]})
    dns = CheckResult("dns", "h", Status.PASS, "", metadata={"ips": ["54.239.1.1"]})
    x = aic.cross_check_dns_vs_endpoint(dns, vpce)
    assert x is not None and x.status == Status.WARN
    dns.metadata["ips"] = ["10.0.1.50"]
    aligned = aic.cross_check_dns_vs_endpoint(dns, vpce)
    # Live finding: returning None here made the report say no private-DNS endpoint serves the
    # name, while one did. The aligned case is a PASS that names the endpoint.
    assert aligned is not None and aligned.status == Status.PASS and "vpce-sts" in aligned.message


# ---- review findings ----------------------------------------------------------------

def test_a_partial_deny_inside_the_return_range_is_not_hidden_by_a_later_allow():
    entries = [acl_entry(90, "deny", False, proto="6", ports=(1024, 2000)), acl_entry(100, "allow", False)]
    v = aic.nacl_verdict(entries, "8.8.8.8", (1024, 65535), egress=False)
    assert v["allowed"] is False and v["rule_number"] == 90
    split = [acl_entry(90, "allow", False, proto="6", ports=(1024, 30000)),
             acl_entry(100, "allow", False, proto="6", ports=(30001, 65535))]
    assert aic.nacl_verdict(split, "8.8.8.8", (1024, 65535), egress=False)["allowed"] is True


def test_rows_that_depend_on_an_unread_route_are_unverified_not_absent():
    api = healthy_vpc()
    api.on("ec2", "describe_route_tables", {"__kind__": "error", "error": "RequestLimitExceeded"})
    c = checker(api)
    routes, egress = c.check_routes("10.9.1.1"), c.check_subnet_egress()
    for r in (c.check_transit(routes, "10.9.1.1"), c.check_egress_firewall(egress, "pypi.org")):
        assert r.status == Status.SKIP and r.metadata[SKIP_KIND_META] == SKIP_UNVERIFIED, r.message
        assert "not use" not in r.message and "No AWS Network Firewall" not in r.message


def test_an_unreadable_prefix_list_route_makes_the_route_undecided_and_is_ledgered():
    aws_api.drain_aws_denials()
    api = healthy_vpc()
    api.on("ec2", "describe_route_tables", {"RouteTables": [route_table("rtb-ws", WS_SUBNETS, [
        route("0.0.0.0/0", NatGatewayId="nat-1"),
        {"DestinationPrefixListId": "pl-63a5400a", "GatewayId": "vpce-s3", "State": "active"}])]})
    api.deny("ec2", "get_managed_prefix_list_entries")
    r = checker(api).check_routes("52.216.1.1", "my-data.s3.us-east-1.amazonaws.com")
    assert r.status == Status.WARN and r.metadata["unresolved_prefix_lists"] == ["pl-63a5400a"]
    assert [d["action"] for d in aws_api.drain_aws_denials()] == ["ec2:GetManagedPrefixListEntries"]


def test_a_wildcard_record_in_the_private_zone_is_found():
    api = healthy_vpc()
    api.on("route53", "list_hosted_zones_by_vpc", {"HostedZoneSummaries": [
        {"HostedZoneId": "Z1", "Name": "corp.internal.", "Owner": {"OwningAccount": "1"}}], "MaxItems": "100"})
    api.on("route53", "list_resource_record_sets", lambda p: {
        "ResourceRecordSets": [{"Name": "\\052.corp.internal." if p["StartRecordName"] == "*.corp.internal"
                                else "zzz.corp.internal.", "Type": "A"}],
        "IsTruncated": False, "MaxItems": "1"})
    r = checker(api).check_dns_config("sql01.corp.internal")
    assert r.status == Status.PASS and r.metadata["private_zones"][0]["record"] is True


def test_endpoint_ingress_is_checked_for_every_workspace_subnet():
    api = healthy_vpc()
    api.on("ec2", "describe_vpc_endpoints", {"VpcEndpoints": [
        {"VpcEndpointId": "vpce-sts", "VpcEndpointType": "Interface", "State": "available",
         "ServiceName": "com.amazonaws.us-east-1.sts", "PrivateDnsEnabled": True,
         "Groups": [{"GroupId": "sg-ep"}], "SubnetIds": WS_SUBNETS}]})
    api.on("ec2", "describe_security_groups", lambda p: {"SecurityGroups": [
        sg("sg-ep", ingress=[perm("tcp", 443, cidrs=["10.0.2.0/24"])])] if p.get("GroupIds") == ["sg-ep"]
        else [sg()]})
    r = checker(api, groups=()).check_vpc_endpoints("sts.us-east-1.amazonaws.com")
    assert r.status == Status.FAIL and "subnet-ws1" in r.message and "subnet-ws2" not in r.message
