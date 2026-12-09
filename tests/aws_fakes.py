"""A fake of aws_api.AwsApi for the check tests.

It returns canned responses in the AWS API's own shapes, but it is not a free-for-all:
every call is validated against the real botocore service model, so a check that
calls an operation that does not exist, or passes a parameter AWS would reject, fails
the test instead of passing against a fake that accepts anything.
"""
import botocore
import botocore.session
from botocore.validate import validate_parameters

import aws_api

_LOADER = botocore.session.get_session()
_MODELS = {}


def _op_model(service, operation):
    if service not in _MODELS:
        model = _LOADER.get_service_model(service)
        _MODELS[service] = {botocore.xform_name(n): model.operation_model(n)
                            for n in model.operation_names}
    assert operation in _MODELS[service], f"{service}.{operation} is not an AWS operation"
    return _MODELS[service][operation]


class FakeAws:
    def __init__(self, region="us-east-1", account="111122223333"):
        self.region = region
        self.account = account
        self.responses = {}
        self.denied = set()
        self.calls = []

    def on(self, service, operation, response):
        """`response` is a dict, or a callable(params) -> dict."""
        _op_model(service, operation)
        self.responses[(service, operation)] = response
        return self

    def deny(self, service, operation):
        self.denied.add((service, operation))
        return self

    def identity(self):
        return {"account": self.account, "arn": f"arn:aws:iam::{self.account}:user/nd",
                "kind": "", "error": ""}

    def call(self, service, operation, region=None, record=True, **params):
        model = _op_model(service, operation)
        if model.input_shape is not None:
            validate_parameters(params, model.input_shape)
        self.calls.append((service, operation, params))
        action = aws_api.aws_action_name(service, operation)
        if (service, operation) in self.denied:
            if record:
                aws_api.record_aws_denial(action, "", "denied in test")
            return {"ok": False, "data": None, "code": "UnauthorizedOperation", "kind": "denied",
                    "error": f"{action} was denied (UnauthorizedOperation)"}
        resp = self.responses.get((service, operation), {})
        if callable(resp):
            resp = resp(params)
        if isinstance(resp, dict) and resp.get("__kind__"):
            return {"ok": False, "data": None, "code": resp.get("code", ""),
                    "kind": resp["__kind__"], "error": resp.get("error", resp["__kind__"])}
        return {"ok": True, "data": dict(resp or {}), "error": "", "code": "", "kind": ""}

    def collect(self, service, operation, key, region=None, record=True, **params):
        got = self.call(service, operation, region=region, record=record, **params)
        if not got["ok"]:
            return dict(got, data=[])
        return dict(got, data=list((got["data"] or {}).get(key) or []))


# ---- builders for a small, realistic workspace VPC --------------------------------

VPC = "vpc-0abc"
WS_SUBNETS = ["subnet-ws1", "subnet-ws2"]
NAT_SUBNET = "subnet-nat"
WS_SG = "sg-ws"


def sg(group_id=WS_SG, egress=None, ingress=None):
    return {"GroupId": group_id, "IpPermissionsEgress": egress or [], "IpPermissions": ingress or []}


def perm(proto="tcp", from_port=None, to_port=None, cidrs=(), groups=(), prefix_lists=()):
    p = {"IpProtocol": proto, "IpRanges": [{"CidrIp": c} for c in cidrs],
         "UserIdGroupPairs": [{"GroupId": g} for g in groups],
         "PrefixListIds": [{"PrefixListId": x} for x in prefix_lists]}
    if from_port is not None:
        p["FromPort"], p["ToPort"] = from_port, (to_port if to_port is not None else from_port)
    return p


def acl_entry(number, action="allow", egress=True, cidr="0.0.0.0/0", proto="-1", ports=None):
    e = {"RuleNumber": number, "RuleAction": action, "Egress": egress, "CidrBlock": cidr,
         "Protocol": proto}
    if ports:
        e["PortRange"] = {"From": ports[0], "To": ports[1]}
    return e


def open_acl(acl_id="acl-1", subnets=WS_SUBNETS):
    return {"NetworkAclId": acl_id, "IsDefault": False,
            "Associations": [{"SubnetId": s} for s in subnets],
            "Entries": [acl_entry(100, egress=True), acl_entry(100, egress=False),
                        acl_entry(32767, "deny", True), acl_entry(32767, "deny", False)]}


def route(cidr, state="active", **target):
    return dict({"DestinationCidrBlock": cidr, "State": state}, **target)


def route_table(rt_id, subnets=(), routes=(), main=False):
    assoc = [{"SubnetId": s} for s in subnets]
    if main:
        assoc.append({"Main": True})
    return {"RouteTableId": rt_id, "Associations": assoc,
            "Routes": [route("10.0.0.0/16", GatewayId="local")] + list(routes)}


def healthy_vpc(api=None):
    """Workspace subnets -> NAT gateway (own public subnet) -> internet gateway."""
    api = api or FakeAws()
    api.on("ec2", "describe_route_tables", {"RouteTables": [
        route_table("rtb-ws", WS_SUBNETS, [route("0.0.0.0/0", NatGatewayId="nat-1")]),
        route_table("rtb-nat", [NAT_SUBNET], [route("0.0.0.0/0", GatewayId="igw-1")]),
    ]})
    api.on("ec2", "describe_nat_gateways", {"NatGateways": [
        {"NatGatewayId": "nat-1", "State": "available", "SubnetId": NAT_SUBNET,
         "ConnectivityType": "public", "NatGatewayAddresses": [{"PublicIp": "54.1.2.3"}]}]})
    api.on("ec2", "describe_network_acls", {"NetworkAcls": [open_acl()]})
    api.on("ec2", "describe_subnets", {"Subnets": [
        {"SubnetId": "subnet-ws1", "CidrBlock": "10.0.1.0/24", "AvailabilityZone": "us-east-1a",
         "AvailableIpAddressCount": 200},
        {"SubnetId": "subnet-ws2", "CidrBlock": "10.0.2.0/24", "AvailabilityZone": "us-east-1b",
         "AvailableIpAddressCount": 200},
        {"SubnetId": NAT_SUBNET, "CidrBlock": "10.0.9.0/24", "AvailabilityZone": "us-east-1a",
         "AvailableIpAddressCount": 250}]})
    api.on("ec2", "describe_security_groups", {"SecurityGroups": [sg(egress=[
        perm("-1", groups=[WS_SG]), perm("tcp", 443, cidrs=["0.0.0.0/0"]),
        perm("tcp", 3306, cidrs=["0.0.0.0/0"]), perm("tcp", 6666, cidrs=["0.0.0.0/0"]),
        perm("tcp", 8443, 8451, cidrs=["0.0.0.0/0"])],
        ingress=[perm("-1", groups=[WS_SG])])]})
    api.on("ec2", "describe_vpcs", {"Vpcs": [{"VpcId": VPC, "CidrBlock": "10.0.0.0/16",
                                              "DhcpOptionsId": "default"}]})
    api.on("ec2", "describe_vpc_attribute", lambda p: (
        {"EnableDnsSupport": {"Value": True}} if p["Attribute"] == "enableDnsSupport"
        else {"EnableDnsHostnames": {"Value": True}}))
    api.on("ec2", "describe_vpc_endpoints", {"VpcEndpoints": []})
    return api
