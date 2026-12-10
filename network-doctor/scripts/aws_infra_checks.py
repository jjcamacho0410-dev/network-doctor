"""AWS infrastructure checks for classic compute (the customer-managed VPC plane).

The AWS counterpart of azure_infra_checks.py. Classic compute on AWS runs on EC2
instances in the customer's VPC, so whether it can reach a destination is decided by,
in the order a packet meets them: the VPC's DNS, the instance's security group, the
subnet's network ACL, the subnet's route table, and whatever that route hands the
packet to (a NAT gateway, a transit gateway, a peering connection, a VPC endpoint, a
network firewall).

Two parts:

  * Pure evaluators (`sg_egress_verdict`, `nacl_verdict`, `route_lookup`, ...) that take
    the AWS API's own response shapes and answer one question each. No I/O, so they are
    what the tests exercise most, and the cluster-start checks reuse them.
  * `AwsInfraChecker`, which reads the VPC through `aws_api.AwsApi` and turns each
    answer into a CheckResult.

An object that could not be READ is never reported as absent: every read failure
becomes an unverified row naming why.
"""

import ipaddress as _ip
import time

from models import CheckResult, Status, SKIP_KIND_META, SKIP_NOT_APPLICABLE, SKIP_UNVERIFIED

_QUAD_ZERO = "0.0.0.0/0"
_EPHEMERAL = (1024, 65535)


# ---------------------------------------------------------------------------
# Pure evaluators
# ---------------------------------------------------------------------------

def _net(cidr):
    try:
        return _ip.ip_network(str(cidr), strict=False)
    except ValueError:
        return None


def _addr(ip):
    try:
        return _ip.ip_address(str(ip))
    except ValueError:
        return None


def _in_cidr(ip, cidr):
    a, n = _addr(ip), _net(cidr)
    return bool(a is not None and n is not None and a.version == n.version and a in n)


def _proto_matches(rule_proto, proto):
    """SG rules name protocols ("tcp", "-1"); NACL entries number them ("6", "-1")."""
    r = str(rule_proto).lower()
    if r in ("-1", "all"):
        return True
    want = {"tcp": ("tcp", "6"), "udp": ("udp", "17"), "icmp": ("icmp", "1")}.get(proto, (proto,))
    return r in want


def _port_in(from_port, to_port, port):
    if from_port is None or to_port is None:
        return True          # absent on an all-protocols rule
    try:
        return int(from_port) <= int(port) <= int(to_port)
    except (TypeError, ValueError):
        return False


def sg_egress_verdict(security_groups, ip, port, proto="tcp", prefix_lists=None,
                      peer_group_ids=(), groups_resolved=False):
    """Do these security groups allow outbound traffic to ip:port?

    Security groups only ALLOW, and an instance's groups are a union. Returns
    {"allowed": True | False | None, "rule": str, "unresolved": [...]}. `None` means a
    rule that could match names a prefix list or a peer security group this run could
    not resolve to addresses - that is "unknown", and must not be read as "blocked".

    `peer_group_ids` are security groups the DESTINATION is known to be a member of
    (e.g. a VPC endpoint's groups), which is what makes a group-to-group rule decidable.
    `groups_resolved=True` says that list is COMPLETE for this VPC: the destination's
    network interface was looked up (or the destination is a public address, which a
    group reference never matches), so a rule naming any other local group does not
    apply. The standard workspace group allows all traffic to ITSELF; without this, that
    one rule would make every verdict "unknown". A group in a PEERED VPC stays
    unresolved - its members are not readable from here.
    """
    unresolved = []
    for sg in security_groups or []:
        for perm in sg.get("IpPermissionsEgress") or []:
            if not _proto_matches(perm.get("IpProtocol", "-1"), proto):
                continue
            if not _port_in(perm.get("FromPort"), perm.get("ToPort"), port):
                continue
            label = _perm_label(perm)
            for rng in perm.get("IpRanges") or []:
                if _in_cidr(ip, rng.get("CidrIp")):
                    return {"allowed": True, "unresolved": [],
                            "rule": f"{sg.get('GroupId')} allows {label} to {rng.get('CidrIp')}"}
            for rng in perm.get("Ipv6Ranges") or []:
                if _in_cidr(ip, rng.get("CidrIpv6")):
                    return {"allowed": True, "unresolved": [],
                            "rule": f"{sg.get('GroupId')} allows {label} to {rng.get('CidrIpv6')}"}
            for pl in perm.get("PrefixListIds") or []:
                pid = pl.get("PrefixListId")
                cidrs = (prefix_lists or {}).get(pid)
                if cidrs is None:
                    unresolved.append(f"prefix list {pid}")
                elif any(_in_cidr(ip, c) for c in cidrs):
                    return {"allowed": True, "unresolved": [],
                            "rule": f"{sg.get('GroupId')} allows {label} to prefix list {pid}"}
            for pair in perm.get("UserIdGroupPairs") or []:
                gid = pair.get("GroupId")
                if gid in (peer_group_ids or ()):
                    return {"allowed": True, "unresolved": [],
                            "rule": f"{sg.get('GroupId')} allows {label} to security group {gid}"}
                if groups_resolved and not pair.get("VpcPeeringConnectionId"):
                    continue
                unresolved.append(f"security group {gid}")
    if unresolved:
        return {"allowed": None, "rule": "", "unresolved": sorted(set(unresolved))}
    return {"allowed": False, "rule": "", "unresolved": []}


def sg_ingress_verdict(security_groups, source_ip, port, proto="tcp", source_group_ids=()):
    """Do these security groups allow INBOUND traffic on `port` from the source?

    Used for a VPC endpoint's groups: the endpoint is the destination, the workspace
    instances are the source, identified by address or by their security group ids.
    """
    unresolved = []
    for sg in security_groups or []:
        for perm in sg.get("IpPermissions") or []:
            if not _proto_matches(perm.get("IpProtocol", "-1"), proto):
                continue
            if not _port_in(perm.get("FromPort"), perm.get("ToPort"), port):
                continue
            for rng in perm.get("IpRanges") or []:
                if source_ip and _in_cidr(source_ip, rng.get("CidrIp")):
                    return {"allowed": True, "unresolved": [],
                            "rule": f"{sg.get('GroupId')} allows {_perm_label(perm)} from {rng.get('CidrIp')}"}
            for pair in perm.get("UserIdGroupPairs") or []:
                if pair.get("GroupId") in (source_group_ids or ()):
                    return {"allowed": True, "unresolved": [],
                            "rule": (f"{sg.get('GroupId')} allows {_perm_label(perm)} from "
                                     f"security group {pair.get('GroupId')}")}
            for pl in perm.get("PrefixListIds") or []:
                unresolved.append(f"prefix list {pl.get('PrefixListId')}")
    if unresolved:
        return {"allowed": None, "rule": "", "unresolved": sorted(set(unresolved))}
    return {"allowed": False, "rule": "", "unresolved": []}


def _perm_label(perm):
    proto = str(perm.get("IpProtocol", "-1"))
    if proto == "-1":
        return "all traffic"
    f, t = perm.get("FromPort"), perm.get("ToPort")
    if f is None or (f == 0 and t == 65535):
        return f"all {proto}"
    return f"{proto}/{f}" if f == t else f"{proto}/{f}-{t}"


def _subtract(intervals, lo, hi):
    out = []
    for a, b in intervals:
        if hi < a or lo > b:
            out.append((a, b))
            continue
        if a < lo:
            out.append((a, lo - 1))
        if hi < b:
            out.append((hi + 1, b))
    return out


def nacl_verdict(entries, ip, port, egress=True, proto="tcp"):
    """Does this network ACL allow the packet? Rules are evaluated lowest number first.

    `port` is one port, or a (lo, hi) RANGE that must be allowed in full (the ephemeral
    return range). For a range, every port is decided by the first rule that covers it:
    any deny that covers a still-undecided port makes the range not allowed, even if a
    later rule would allow the rest.

    Returns {"allowed": bool, "rule_number": int | None, "action": str, "cidr": str}.
    NACLs are stateless: the caller evaluates the return direction separately.
    """
    rows = [e for e in (entries or []) if bool(e.get("Egress")) == bool(egress)]
    want = [(int(port[0]), int(port[1]))] if isinstance(port, tuple) else [(int(port), int(port))]
    last_allow = None
    for e in sorted(rows, key=lambda x: int(x.get("RuleNumber", 32767))):
        if not _proto_matches(e.get("Protocol", "-1"), proto):
            continue
        cidr = e.get("CidrBlock") or e.get("Ipv6CidrBlock")
        if not _in_cidr(ip, cidr):
            continue
        pr = e.get("PortRange") or {}
        if str(e.get("Protocol", "-1")) != "-1" and pr:
            lo, hi = int(pr.get("From", 0)), int(pr.get("To", 65535))
        else:
            lo, hi = 0, 65535
        overlap = [(a, b) for a, b in want if not (hi < a or lo > b)]
        if not overlap:
            continue
        action = str(e.get("RuleAction", "")).lower()
        num = int(e.get("RuleNumber", 32767))
        if action != "allow":
            return {"allowed": False, "rule_number": num, "action": "deny", "cidr": cidr}
        last_allow = {"allowed": True, "rule_number": num, "action": "allow", "cidr": cidr}
        want = _subtract(want, lo, hi)
        if not want:
            return last_allow
    return {"allowed": False, "rule_number": None, "action": "deny", "cidr": ""}


def _route_target(route):
    """(kind, id) of where a route sends traffic."""
    gw = route.get("GatewayId") or ""
    if gw == "local":
        return "local", "local"
    if gw.startswith("igw-"):
        return "internet_gateway", gw
    if gw.startswith("vgw-"):
        return "virtual_private_gateway", gw
    if gw.startswith("vpce-"):
        return "vpc_endpoint", gw
    for key, kind in (("NatGatewayId", "nat_gateway"), ("TransitGatewayId", "transit_gateway"),
                      ("VpcPeeringConnectionId", "peering"),
                      ("EgressOnlyInternetGatewayId", "egress_only_gateway"),
                      ("NetworkInterfaceId", "network_interface"), ("InstanceId", "instance"),
                      ("LocalGatewayId", "local_gateway"), ("CarrierGatewayId", "carrier_gateway"),
                      ("CoreNetworkArn", "core_network")):
        if route.get(key):
            return kind, route[key]
    if gw:
        return "gateway", gw
    return "none", ""


def route_lookup(route_table, ip, prefix_lists=None):
    """Longest-prefix match for `ip` in one route table.

    Returns {"found", "prefix", "kind", "target", "state", "blackhole"} - `blackhole` is
    AWS's own word: the route exists but its target is gone, so matching traffic is
    dropped.
    """
    best, best_len, unresolved = None, -1, []
    for r in (route_table or {}).get("Routes") or []:
        cidrs = []
        if r.get("DestinationCidrBlock"):
            cidrs = [r["DestinationCidrBlock"]]
        elif r.get("DestinationPrefixListId"):
            got = (prefix_lists or {}).get(r["DestinationPrefixListId"])
            if got is None:
                # Could not be resolved: a route we cannot rule in or out.
                unresolved.append(r["DestinationPrefixListId"])
            cidrs = got or []
        for c in cidrs:
            n = _net(c)
            if n is not None and _in_cidr(ip, c) and n.prefixlen > best_len:
                best, best_len = dict(r, _prefix=c), n.prefixlen
    if best is None:
        return {"found": False, "prefix": "", "kind": "none", "target": "", "state": "",
                "blackhole": False, "unresolved": unresolved}
    kind, target = _route_target(best)
    state = str(best.get("State", "active")).lower()
    return {"found": True, "prefix": best["_prefix"], "kind": kind, "target": target,
            "state": state, "blackhole": state == "blackhole", "unresolved": unresolved}


def default_route(route_table):
    """The 0.0.0.0/0 route, in route_lookup's shape (found=False when there is none)."""
    for r in (route_table or {}).get("Routes") or []:
        if r.get("DestinationCidrBlock") == _QUAD_ZERO:
            kind, target = _route_target(r)
            state = str(r.get("State", "active")).lower()
            return {"found": True, "prefix": _QUAD_ZERO, "kind": kind, "target": target,
                    "state": state, "blackhole": state == "blackhole"}
    return {"found": False, "prefix": "", "kind": "none", "target": "", "state": "",
            "blackhole": False}


def route_table_for_subnet(route_tables, subnet_id):
    """The table a subnet uses: its explicit association, else the VPC's main table."""
    main = None
    for rt in route_tables or []:
        for assoc in rt.get("Associations") or []:
            if assoc.get("SubnetId") == subnet_id:
                return rt
            if assoc.get("Main"):
                main = rt
    return main


def nacl_for_subnet(nacls, subnet_id):
    default = None
    for acl in nacls or []:
        for assoc in acl.get("Associations") or []:
            if assoc.get("SubnetId") == subnet_id:
                return acl
        if acl.get("IsDefault"):
            default = acl
    return default


def aws_service_for_host(host, region=""):
    """(service_name, short) for an AWS service hostname, else ("", "").

    `s3.us-east-1.amazonaws.com` and `bucket.s3.us-east-1.amazonaws.com` are both S3;
    `sts.us-east-1.amazonaws.com` is STS. Those are the names a VPC endpoint serves.
    An RDS or Redshift instance hostname is a database, not a service endpoint.
    """
    h = str(host or "").lower().rstrip(".")
    if not h.endswith(".amazonaws.com") and h != "s3.amazonaws.com":
        return "", ""
    labels = h[:-len(".amazonaws.com")].split(".")
    if any(x in labels for x in ("rds", "redshift", "redshift-serverless", "elb", "cache",
                                 "es", "compute", "compute-1", "elasticache")):
        return "", ""
    reg = region
    for lab in labels:
        if _looks_like_region(lab):
            reg = lab
    short = ""
    for lab in labels:
        if lab.startswith("s3"):
            short = "s3"
    if not short:
        cands = [x for x in labels if not _looks_like_region(x) and x not in ("dualstack", "fips")]
        short = cands[-1] if cands else ""
    if not short:
        return "", ""
    short = {"kinesis": "kinesis-streams", "sts-fips": "sts-fips"}.get(short, short)
    return (f"com.amazonaws.{reg}.{short}" if reg else short), short


def _looks_like_region(label):
    parts = str(label).split("-")
    return len(parts) >= 3 and parts[-1].isdigit() and parts[0] in (
        "us", "eu", "ap", "sa", "ca", "me", "af", "il", "mx", "cn")


def domain_matches_target(host, target):
    """AWS Network Firewall domain-list semantics: `.example.com` covers every
    subdomain; `example.com` is that exact name only."""
    h, t = str(host or "").lower().rstrip("."), str(target or "").lower().rstrip(".")
    if not h or not t:
        return False
    if t.startswith("."):
        return h.endswith(t) or h == t[1:]
    return h == t


def firewall_domain_verdict(policy, rule_groups, host):
    """Does an AWS Network Firewall policy let TLS/HTTP traffic to `host` through?

    Evaluates the stateful DOMAIN-LIST rule groups, which is how an egress allow-list
    is normally expressed. Returns {"verdict": "allowed" | "denied" | "not_listed" |
    "unknown", "why": str, "group": str}. Suricata-string and 5-tuple rule groups are
    not evaluated here; when any are present and nothing decided the answer, the
    verdict is "unknown" rather than a guess.
    """
    allow_lists, opaque, default_drop = [], [], False
    for act in (policy or {}).get("StatefulDefaultActions") or []:
        if "drop" in str(act).lower():
            default_drop = True
    for name, group in (rule_groups or {}).items():
        src = ((group or {}).get("RulesSource") or {})
        dl = src.get("RulesSourceList")
        if not dl:
            opaque.append(name)
            continue
        kind = str(dl.get("GeneratedRulesType", "")).upper()
        hit = next((t for t in (dl.get("Targets") or []) if domain_matches_target(host, t)), None)
        if kind == "DENYLIST" and hit:
            return {"verdict": "denied", "group": name,
                    "why": f"domain list `{name}` (DENYLIST) lists `{hit}`"}
        if kind == "ALLOWLIST":
            allow_lists.append(name)
            if hit:
                return {"verdict": "allowed", "group": name,
                        "why": f"domain list `{name}` (ALLOWLIST) lists `{hit}`"}
    if allow_lists:
        # An ALLOWLIST domain group drops everything it does not name.
        return {"verdict": "not_listed", "group": allow_lists[0],
                "why": ("no ALLOWLIST domain list names this host (checked: "
                        + ", ".join(f"`{n}`" for n in allow_lists) + ")")}
    if opaque:
        return {"verdict": "unknown", "group": "",
                "why": ("the policy's stateful rules are written as Suricata or 5-tuple rules "
                        "(" + ", ".join(f"`{n}`" for n in opaque) + "), which I do not evaluate")}
    if default_drop:
        return {"verdict": "not_listed", "group": "",
                "why": "the policy's default stateful action drops traffic and no rule allows this host"}
    return {"verdict": "allowed", "group": "",
            "why": "the policy has no stateful rule or default action that drops this traffic"}


# ---------------------------------------------------------------------------
# Rows for what could not be read
# ---------------------------------------------------------------------------

def aws_unread_row(check_name, target, result, what):
    """The honest row for a failed read: UNVERIFIED, never 'not found'."""
    kind = (result or {}).get("kind", "error")
    why = {
        "denied": f"the AWS credential is not allowed to read {what} ({(result or {}).get('error', '')})",
        "credentials": f"AWS rejected the credential ({(result or {}).get('error', '')})",
        "unreachable": (result or {}).get("error", "the AWS API was not reachable from this runtime"),
    }.get(kind, (result or {}).get("error", "the read failed"))
    return CheckResult(
        check_name=check_name, target=target, status=Status.SKIP,
        message=f"Not read — {why}. This is NOT a finding about your configuration.",
        metadata={SKIP_KIND_META: SKIP_UNVERIFIED, "aws_unread": kind,
                  "aws_error": (result or {}).get("error", "")})


def _unread_parent(check_name, target, why):
    return CheckResult(check_name=check_name, target=target, status=Status.SKIP,
                       message=f"Not checked — {why}. This is NOT a finding about your configuration.",
                       metadata={SKIP_KIND_META: SKIP_UNVERIFIED, "aws_unread": "parent"})


def _na_row(check_name, target, message, **meta):
    return CheckResult(check_name=check_name, target=target, status=Status.SKIP, message=message,
                       metadata=dict(meta, **{SKIP_KIND_META: SKIP_NOT_APPLICABLE}))


# ---------------------------------------------------------------------------
# Finding the workspace's VPC, subnets and security groups
# ---------------------------------------------------------------------------

def aws_network_from_instance(api, instance_id):
    """VPC / subnet / security groups of one EC2 instance (a cluster's driver node)."""
    got = api.call("ec2", "describe_instances", InstanceIds=[instance_id])
    if not got["ok"]:
        return {"error": got["error"], "kind": got["kind"]}
    for res in (got["data"] or {}).get("Reservations") or []:
        for inst in res.get("Instances") or []:
            return {"vpc_id": inst.get("VpcId", ""), "subnet_ids": [inst.get("SubnetId", "")],
                    "security_group_ids": [g.get("GroupId") for g in inst.get("SecurityGroups") or []],
                    "source": f"the cluster's driver instance {instance_id}", "error": "",
                    "private_ip": inst.get("PrivateIpAddress", "")}
    return {"error": f"instance {instance_id} was not found in {api.region}", "kind": "not_found"}


def aws_network_from_vpc(api, vpc_id):
    """Subnets and security groups Databricks compute actually uses in a VPC.

    Databricks tags the instances it launches with `Vendor=Databricks`; their subnets
    and groups are the workspace's. With none running, the subnets and groups cannot
    be told apart from the VPC's others, and the caller says so.
    """
    got = api.collect("ec2", "describe_instances", "Reservations",
                      Filters=[{"Name": "vpc-id", "Values": [vpc_id]},
                               {"Name": "tag:Vendor", "Values": ["Databricks"]}])
    if not got["ok"]:
        return {"error": got["error"], "kind": got["kind"]}
    subnets, groups = [], []
    for res in got["data"]:
        for inst in res.get("Instances") or []:
            if inst.get("SubnetId") and inst["SubnetId"] not in subnets:
                subnets.append(inst["SubnetId"])
            for g in inst.get("SecurityGroups") or []:
                if g.get("GroupId") and g["GroupId"] not in groups:
                    groups.append(g["GroupId"])
    return {"vpc_id": vpc_id, "subnet_ids": subnets, "security_group_ids": groups,
            "source": (f"Databricks-tagged instances in {vpc_id}" if subnets else
                       f"{vpc_id} (no Databricks instance is running in it)"),
            "error": ""}


# ---------------------------------------------------------------------------
# The checker
# ---------------------------------------------------------------------------

class AwsInfraChecker:
    """Reads one workspace VPC and answers the classic-plane questions about it."""

    def __init__(self, api, vpc_id, subnet_ids=(), security_group_ids=(), source=""):
        self.api = api
        self.vpc_id = vpc_id
        self.subnet_ids = [s for s in (subnet_ids or []) if s]
        self.security_group_ids = [g for g in (security_group_ids or []) if g]
        self.source = source
        self._cache = {}

    # -- cached reads -----------------------------------------------------------
    def _read(self, key, fn):
        if key not in self._cache:
            self._cache[key] = fn()
        return self._cache[key]

    def _vpc_filter(self):
        return [{"Name": "vpc-id", "Values": [self.vpc_id]}]

    def route_tables(self):
        return self._read("rts", lambda: self.api.collect(
            "ec2", "describe_route_tables", "RouteTables", Filters=self._vpc_filter()))

    def nacls(self):
        return self._read("nacls", lambda: self.api.collect(
            "ec2", "describe_network_acls", "NetworkAcls", Filters=self._vpc_filter()))

    def subnets(self):
        return self._read("subnets", lambda: self.api.collect(
            "ec2", "describe_subnets", "Subnets", Filters=self._vpc_filter()))

    def security_groups(self):
        if not self.security_group_ids:
            return {"ok": True, "data": [], "error": "", "kind": ""}
        return self._read("sgs", lambda: self.api.collect(
            "ec2", "describe_security_groups", "SecurityGroups",
            GroupIds=list(self.security_group_ids)))

    def endpoints(self):
        return self._read("vpce", lambda: self.api.collect(
            "ec2", "describe_vpc_endpoints", "VpcEndpoints", Filters=self._vpc_filter()))

    def _usable_nat(self):
        """An available public NAT gateway in this VPC, to name in a fix ('' if none or unread)."""
        got = self.nat_gateways()
        if not got.get("ok"):
            return ""
        for n in got.get("data") or []:
            if str(n.get("State", "")).lower() == "available" and \
                    str(n.get("ConnectivityType", "public")).lower() == "public":
                return n.get("NatGatewayId", "")
        return ""

    def nat_gateways(self):
        return self._read("nat", lambda: self.api.collect(
            "ec2", "describe_nat_gateways", "NatGateways",
            Filter=[{"Name": "vpc-id", "Values": [self.vpc_id]}]))

    def vpc(self):
        def _go():
            got = self.api.call("ec2", "describe_vpcs", VpcIds=[self.vpc_id])
            if got["ok"]:
                vpcs = (got["data"] or {}).get("Vpcs") or []
                got = dict(got, data=(vpcs[0] if vpcs else {}))
            return got
        return self._read("vpc", _go)

    def prefix_list(self, pl_id):
        def _go():
            got = self.api.collect("ec2", "get_managed_prefix_list_entries", "Entries",
                                   PrefixListId=pl_id)
            return [e.get("Cidr") for e in got["data"]] if got["ok"] else None
        return self._read(("pl", pl_id), _go)

    def _prefix_lists_for(self, ids):
        """{id: [cidrs]} and {id: None} for a list that could not be read."""
        return {i: self.prefix_list(i) for i in ids if i}

    def _subnet_map(self):
        got = self.subnets()
        return {s.get("SubnetId"): s for s in (got["data"] or [])} if got["ok"] else {}

    def workspace_subnets(self):
        """The subnets to analyse, with whether they are KNOWN to be the workspace's."""
        if self.subnet_ids:
            return list(self.subnet_ids), True
        return sorted(self._subnet_map()), False

    def _sg_prefix_list_ids(self, sgs):
        return {pl.get("PrefixListId") for sg in sgs for perm in sg.get("IpPermissionsEgress") or []
                for pl in perm.get("PrefixListIds") or []}

    # -- security groups --------------------------------------------------------
    def check_security_groups(self, target_ip, port, target_host=""):
        t0 = time.time()
        target = f"{target_host or target_ip}:{port}"
        if not self.security_group_ids:
            return CheckResult(
                "Security Group Egress", target, Status.SKIP,
                ("Not checked — I could not identify which security group your Databricks "
                 "compute uses in this VPC (no Databricks instance is running in it, and no "
                 "group id was given). Give me the workspace security group id, or a running "
                 "cluster id, and re-run."),
                metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
        got = self.security_groups()
        if not got["ok"]:
            return aws_unread_row("Security Group Egress", target, got, "the security groups")
        sgs = got["data"]
        pls = self._prefix_lists_for(self._sg_prefix_list_ids(sgs))
        peer_groups, resolved = self._groups_of_ip(target_ip)
        v = sg_egress_verdict(sgs, target_ip, port, prefix_lists=pls,
                              peer_group_ids=peer_groups, groups_resolved=resolved)
        ids = ", ".join(self.security_group_ids)
        meta = {"security_group_ids": list(self.security_group_ids), "target_ip": target_ip,
                "port": port, "allowed": v["allowed"], "rule": v["rule"],
                "unresolved": v["unresolved"]}
        ms = (time.time() - t0) * 1000
        if v["allowed"]:
            return CheckResult("Security Group Egress", target, Status.PASS,
                               f"Outbound to {target_ip}:{port} is allowed: {v['rule']}.",
                               duration_ms=ms, metadata=meta)
        if v["allowed"] is None:
            return CheckResult(
                "Security Group Egress", target, Status.WARN,
                (f"No rule in {ids} allows {target_ip}:{port} by address, and the rules that "
                 f"could cover it point at {', '.join(v['unresolved'])}, whose members I "
                 "could not resolve. Undecided — not a finding that the traffic is blocked."),
                duration_ms=ms, metadata=meta)
        return CheckResult(
            "Security Group Egress", target, Status.FAIL,
            (f"No outbound rule in security group(s) {ids} allows TCP {port} to {target_ip}. "
             "Security groups only allow, so traffic no rule names is dropped."),
            duration_ms=ms, metadata=meta,
            recommendation=(
                f"Add an outbound rule to the workspace security group ({self.security_group_ids[0]}): "
                f"TCP {port} to {target_ip}/32 (or the destination's CIDR).\n"
                f"aws ec2 authorize-security-group-egress --group-id {self.security_group_ids[0]} "
                f"--ip-permissions IpProtocol=tcp,FromPort={port},ToPort={port},"
                f"IpRanges='[{{CidrIp={target_ip}/32}}]' --region {self.api.region}"))

    def _groups_of_ip(self, ip):
        """(security groups of the interface that owns `ip` in this VPC, lookup_was_conclusive)."""
        a = _addr(ip)
        if a is None:
            return (), False
        if not a.is_private:
            return (), True      # a group reference only ever matches private addresses
        got = self.api.collect("ec2", "describe_network_interfaces", "NetworkInterfaces",
                               record=False,
                               Filters=[{"Name": "vpc-id", "Values": [self.vpc_id]},
                                        {"Name": "addresses.private-ip-address", "Values": [ip]}])
        if not got["ok"]:
            return (), False
        return tuple(g.get("GroupId") for eni in got["data"] for g in eni.get("Groups") or []), True

    # -- network ACLs -----------------------------------------------------------
    def check_network_acls(self, target_ip, port, target_host=""):
        t0 = time.time()
        target = f"{target_host or target_ip}:{port}"
        got = self.nacls()
        if not got["ok"]:
            return aws_unread_row("Network ACL", target, got, "the network ACLs")
        subnets, known = self.workspace_subnets()
        blocked, seen = [], []
        for sid in subnets:
            acl = nacl_for_subnet(got["data"], sid)
            if not acl:
                continue
            out = nacl_verdict(acl.get("Entries"), target_ip, port, egress=True)
            back = nacl_verdict(acl.get("Entries"), target_ip, _EPHEMERAL, egress=False)
            seen.append(acl.get("NetworkAclId"))
            if not out["allowed"]:
                blocked.append({"subnet": sid, "acl": acl.get("NetworkAclId"), "direction": "outbound",
                                "rule_number": out["rule_number"], "port": port})
            elif not back["allowed"]:
                blocked.append({"subnet": sid, "acl": acl.get("NetworkAclId"), "direction": "inbound",
                                "rule_number": back["rule_number"], "port": "1024-65535"})
        meta = {"blocked": blocked, "acls": sorted(set(a for a in seen if a)),
                "subnets_known": known, "target_ip": target_ip, "port": port}
        ms = (time.time() - t0) * 1000
        if not blocked:
            return CheckResult(
                "Network ACL", target, Status.PASS,
                (f"The network ACL(s) on the workspace subnets ({', '.join(meta['acls']) or 'default'}) "
                 f"allow TCP {port} out to {target_ip} and the return traffic back in."),
                duration_ms=ms, metadata=meta)
        b = blocked[0]
        rule = (f"rule {b['rule_number']}" if b["rule_number"] is not None and b["rule_number"] < 32767
                else "the default deny (no rule allows it)")
        if b["direction"] == "outbound":
            msg = (f"Network ACL {b['acl']} on subnet {b['subnet']} DENIES outbound TCP {port} "
                   f"to {target_ip} — {rule}.")
            fix = (f"In network ACL {b['acl']}, add an OUTBOUND allow rule for TCP {port} to "
                   f"{target_ip}/32 with a rule number lower than any deny that covers it.")
        else:
            msg = (f"Network ACL {b['acl']} on subnet {b['subnet']} allows the request out but "
                   f"DENIES the reply: inbound TCP 1024-65535 from {target_ip} — {rule}. Network "
                   "ACLs are stateless, so the return traffic needs its own rule.")
            fix = (f"In network ACL {b['acl']}, add an INBOUND allow rule for TCP 1024-65535 from "
                   f"{target_ip}/32 with a rule number lower than any deny that covers it.")
        return CheckResult(
            "Network ACL", target, Status.FAIL if known else Status.WARN,
            msg + ("" if known else " (I could not tell which subnets Databricks uses, so this is "
                                    "one of the VPC's subnets and may not be on the path.)"),
            duration_ms=ms, metadata=meta, recommendation=fix)

    # -- routes -----------------------------------------------------------------
    def check_routes(self, target_ip, target_host=""):
        t0 = time.time()
        target = target_host or target_ip
        got = self.route_tables()
        if not got["ok"]:
            return aws_unread_row("Route Table", target, got, "the route tables")
        subnets, known = self.workspace_subnets()
        results = []
        for sid in subnets:
            rt = route_table_for_subnet(got["data"], sid)
            if not rt:
                continue
            pl_ids = {r.get("DestinationPrefixListId") for r in rt.get("Routes") or []
                      if r.get("DestinationPrefixListId")}
            hit = route_lookup(rt, target_ip, prefix_lists=self._prefix_lists_for(pl_ids))
            results.append(dict(hit, subnet=sid, table=rt.get("RouteTableId")))
        ms = (time.time() - t0) * 1000
        if not results:
            return CheckResult("Route Table", target, Status.WARN,
                               f"No route table was found for the workspace subnets in {self.vpc_id}.",
                               duration_ms=ms, metadata={"routes": []})
        bad = [r for r in results if not r["found"] or r["blackhole"]]
        pick = (bad or results)[0]
        undecided = sorted({u for r in results for u in r.get("unresolved") or []})
        public = bool(_addr(target_ip) and not _addr(target_ip).is_private)
        meta = {"routes": results, "table": pick["table"], "subnet": pick["subnet"],
                "prefix": pick["prefix"], "next_hop_kind": pick["kind"],
                "next_hop": pick["target"], "blackhole": pick["blackhole"],
                "found": pick["found"], "target_ip": target_ip, "target_is_public": public,
                "subnets_known": known, "unresolved_prefix_lists": undecided}
        if undecided and not pick["blackhole"]:
            return CheckResult(
                "Route Table", target, Status.WARN,
                (f"Route table {pick['table']} has route(s) to prefix list(s) {', '.join(undecided)} "
                 "whose addresses could not be read, so whether one of them carries "
                 f"{target_ip} (instead of "
                 + (f"{pick['prefix']} → {pick['kind'].replace('_', ' ')} {pick['target']}" if pick["found"]
                    else "no route at all") + ") is undecided."),
                duration_ms=ms, metadata=meta)
        if not pick["found"]:
            return CheckResult(
                "Route Table", target, Status.FAIL if known else Status.WARN,
                (f"Route table {pick['table']} (subnet {pick['subnet']}) has NO route that covers "
                 f"{target_ip} — not even a default route. Traffic to it is dropped at the subnet."),
                duration_ms=ms, metadata=meta,
                recommendation=(
                    f"Add a route for the destination in {pick['table']}: a default route "
                    "(0.0.0.0/0) to your NAT gateway for internet destinations, or a route for "
                    f"the destination's CIDR to the transit gateway / peering connection / "
                    "VPN that leads to it."))
        if pick["blackhole"]:
            return CheckResult(
                "Route Table", target, Status.FAIL if known else Status.WARN,
                (f"Route {pick['prefix']} in {pick['table']} (subnet {pick['subnet']}) is a "
                 f"BLACKHOLE: its target {pick['target'] or '(deleted)'} no longer exists, so "
                 f"traffic to {target_ip} is dropped."),
                duration_ms=ms, metadata=meta,
                recommendation=(
                    f"In route table {pick['table']}, replace the target of route {pick['prefix']} "
                    "with one that exists (the current NAT gateway, transit gateway or peering "
                    "connection), or delete the route if a broader one should apply."))
        if public and pick["kind"] == "internet_gateway":
            pub = bool((self._subnet_map().get(pick["subnet"]) or {}).get("MapPublicIpOnLaunch"))
            return CheckResult(
                "Route Table", target, Status.WARN if (pub or not known) else Status.FAIL,
                (f"Subnet {pick['subnet']} sends {target_ip} straight to internet gateway "
                 f"{pick['target']} ({pick['prefix']} in {pick['table']}). With secure cluster "
                 "connectivity — the configuration Databricks requires for a customer-managed VPC — "
                 "the nodes have no public IP address, so traffic sent directly to an internet "
                 "gateway cannot return and is dropped; the workspace subnets must be private and "
                 "route outbound through a NAT gateway."
                 + (" (This subnet does assign public IPs on launch, so confirm which applies.)"
                    if pub else "")),
                duration_ms=ms, metadata=meta,
                recommendation=(
                    f"Point {pick['prefix']} in {pick['table']} at a NAT gateway that lives in a "
                    "separate public subnet (whose own default route goes to the internet "
                    "gateway)."))
        return CheckResult(
            "Route Table", target, Status.PASS,
            (f"{target_ip} is routed by {pick['prefix']} in {pick['table']} to "
             f"{pick['kind'].replace('_', ' ')} {pick['target']}."),
            duration_ms=ms, metadata=meta)

    # -- the default egress path ------------------------------------------------
    def trace_default_egress(self, subnet_id):
        """Follow 0.0.0.0/0 from a workspace subnet until traffic leaves the VPC.

        Returns {"hops": [...], "end": kind, "ok": bool | None, "reason": str}. `ok` is
        None when the path leaves through something this run cannot follow (a transit
        gateway, an appliance) - unknown, not broken.
        """
        rts = self.route_tables()
        if not rts["ok"]:
            return {"hops": [], "end": "unread", "ok": None, "reason": rts["error"], "unread": rts}
        hops, sid, seen = [], subnet_id, set()
        for _ in range(5):
            if sid in seen:
                return {"hops": hops, "end": "loop", "ok": False,
                        "reason": f"the default route loops back to subnet {sid}"}
            seen.add(sid)
            rt = route_table_for_subnet(rts["data"], sid)
            if not rt:
                return {"hops": hops, "end": "no_table", "ok": False,
                        "reason": f"subnet {sid} has no route table"}
            dr = default_route(rt)
            hop = {"subnet": sid, "table": rt.get("RouteTableId"), "kind": dr["kind"],
                   "target": dr["target"], "state": dr["state"]}
            hops.append(hop)
            if not dr["found"]:
                return {"hops": hops, "end": "no_default_route", "ok": False,
                        "reason": f"route table {hop['table']} (subnet {sid}) has no 0.0.0.0/0 route"}
            if dr["blackhole"]:
                return {"hops": hops, "end": "blackhole", "ok": False,
                        "reason": (f"the 0.0.0.0/0 route in {hop['table']} is a blackhole — its "
                                   f"target {dr['target'] or '(deleted)'} no longer exists")}
            if dr["kind"] == "internet_gateway":
                if len(hops) == 1:
                    return {"hops": hops, "end": "internet_gateway_direct", "ok": False,
                            "reason": (f"workspace subnet {sid} routes 0.0.0.0/0 straight to "
                                       f"internet gateway {dr['target']}; Databricks compute has "
                                       "no public IP, so it cannot use an internet gateway "
                                       "directly")}
                return {"hops": hops, "end": "internet", "ok": True, "reason": ""}
            if dr["kind"] == "nat_gateway":
                nat = self._nat(dr["target"])
                if nat is None:
                    return {"hops": hops, "end": "nat_unread", "ok": None,
                            "reason": f"NAT gateway {dr['target']} could not be read"}
                hop["nat_state"] = nat.get("State", "")
                hop["nat_connectivity"] = nat.get("ConnectivityType", "public")
                hop["nat_public_ips"] = [a.get("PublicIp") for a in nat.get("NatGatewayAddresses") or []
                                         if a.get("PublicIp")]
                if str(nat.get("State", "")).lower() != "available":
                    return {"hops": hops, "end": "nat_not_available", "ok": False,
                            "reason": f"NAT gateway {dr['target']} is in state `{nat.get('State')}`"}
                if nat.get("SubnetId") == sid:
                    return {"hops": hops, "end": "nat_in_workspace_subnet", "ok": False,
                            "reason": (f"NAT gateway {dr['target']} sits in the same subnet it "
                                       f"serves ({sid}); its own traffic follows that subnet's "
                                       "default route back to itself")}
                sid = nat.get("SubnetId")
                continue
            if dr["kind"] == "vpc_endpoint":
                fw = self._firewall_for_endpoint(dr["target"])
                hop["firewall"] = fw
                ep_subnet = self._endpoint_subnet(dr["target"])
                if fw.get("arn") and ep_subnet:
                    sid = ep_subnet
                    continue
                return {"hops": hops, "end": "vpc_endpoint", "ok": None,
                        "reason": (f"the default route goes to VPC endpoint {dr['target']}, which "
                                   "I could not follow further")}
            if dr["kind"] in ("transit_gateway", "virtual_private_gateway", "network_interface",
                              "instance", "peering", "core_network", "local_gateway"):
                return {"hops": hops, "end": dr["kind"], "ok": None,
                        "reason": (f"0.0.0.0/0 leaves the VPC through {dr['kind'].replace('_', ' ')} "
                                   f"{dr['target']}; what happens beyond it is outside this VPC")}
            return {"hops": hops, "end": dr["kind"], "ok": None,
                    "reason": f"0.0.0.0/0 goes to {dr['kind']} {dr['target']}"}
        return {"hops": hops, "end": "too_long", "ok": None,
                "reason": "the default route chain is longer than I follow"}

    def _nat(self, nat_id):
        got = self.nat_gateways()
        if not got["ok"]:
            return None
        return next((n for n in got["data"] if n.get("NatGatewayId") == nat_id), None)

    def _endpoint_subnet(self, vpce_id):
        got = self.endpoints()
        if not got["ok"]:
            return ""
        ep = next((e for e in got["data"] if e.get("VpcEndpointId") == vpce_id), None)
        return ((ep or {}).get("SubnetIds") or [""])[0]

    def firewalls(self):
        def _go():
            lst = self.api.collect("network-firewall", "list_firewalls", "Firewalls",
                                   VpcIds=[self.vpc_id])
            if not lst["ok"]:
                return lst
            out = []
            for f in lst["data"]:
                d = self.api.call("network-firewall", "describe_firewall",
                                  FirewallArn=f.get("FirewallArn"))
                if d["ok"]:
                    out.append(d["data"])
                else:
                    return d
            return {"ok": True, "data": out, "error": "", "kind": ""}
        return self._read("fw", _go)

    def _firewall_for_endpoint(self, vpce_id):
        """{"name", "arn", "policy_arn"} of the Network Firewall behind an endpoint, or {}."""
        got = self.firewalls()
        if not got["ok"]:
            return {"unread": got["error"], "kind": got["kind"]}
        for d in got["data"]:
            fw = d.get("Firewall") or {}
            for state in ((d.get("FirewallStatus") or {}).get("SyncStates") or {}).values():
                if ((state.get("Attachment") or {}).get("EndpointId")) == vpce_id:
                    return {"name": fw.get("FirewallName", ""), "arn": fw.get("FirewallArn", ""),
                            "policy_arn": fw.get("FirewallPolicyArn", "")}
        return {}

    def check_subnet_egress(self):
        t0 = time.time()
        subnets, known = self.workspace_subnets()
        traces = {sid: self.trace_default_egress(sid) for sid in subnets}
        unread = next((t["unread"] for t in traces.values() if t.get("unread")), None)
        if unread is not None:
            return aws_unread_row("Subnet Internet Egress", self.vpc_id, unread, "the route tables")
        ms = (time.time() - t0) * 1000
        broken = {s: t for s, t in traces.items() if t["ok"] is False}
        unknown = {s: t for s, t in traces.items() if t["ok"] is None}
        firewall = next((h.get("firewall") for t in traces.values() for h in t["hops"]
                         if h.get("firewall") and (h["firewall"].get("arn") or h["firewall"].get("unread"))),
                        {})
        ends = sorted({t["end"] for t in traces.values()})
        meta = {"traces": traces, "ends": ends, "subnets_known": known, "firewall": firewall,
                "nat_public_ips": sorted({ip for t in traces.values() for h in t["hops"]
                                          for ip in h.get("nat_public_ips") or []})}
        if broken:
            sid, t = sorted(broken.items())[0]
            meta.update({"broken_subnet": sid, "broken_end": t["end"]})
            return CheckResult(
                "Subnet Internet Egress", self.vpc_id, Status.FAIL if known else Status.WARN,
                (f"Internet-bound traffic from subnet {sid} has no working path: {t['reason']}."
                 + ("" if known else " (I could not tell which subnets Databricks uses; this "
                                     "is one of the VPC's subnets.)")),
                duration_ms=ms, metadata=meta,
                recommendation=_egress_fix(t, self.api.region, self._usable_nat()))
        if unknown:
            sid, t = sorted(unknown.items())[0]
            meta.update({"unknown_subnet": sid, "unknown_end": t["end"]})
            return CheckResult(
                "Subnet Internet Egress", self.vpc_id, Status.WARN,
                (f"Internet-bound traffic from subnet {sid} leaves this VPC and I cannot follow "
                 f"it: {t['reason']}. Whether it reaches the internet from there is not "
                 "something this VPC's configuration decides."),
                duration_ms=ms, metadata=meta)
        via = "a network firewall and " if firewall else ""
        return CheckResult(
            "Subnet Internet Egress", self.vpc_id, Status.PASS,
            (f"Internet-bound traffic from the workspace subnets goes through {via}a NAT gateway "
             f"to the internet gateway"
             + (f" (public address {', '.join(meta['nat_public_ips'])})" if meta["nat_public_ips"] else "")
             + "."),
            duration_ms=ms, metadata=meta)

    # -- network firewall on the egress path ------------------------------------
    def check_egress_firewall(self, subnet_egress_check, target_host):
        t0 = time.time()
        parent = getattr(subnet_egress_check, "metadata", None) or {}
        if parent.get(SKIP_KIND_META) == SKIP_UNVERIFIED or subnet_egress_check is None:
            return _unread_parent("Egress Network Firewall", target_host,
                                  "the subnet's egress route was not read, so whether a firewall is on "
                                  "the path is unknown")
        fw = parent.get("firewall") or {}
        if fw.get("unread"):
            return aws_unread_row("Egress Network Firewall", target_host,
                                  {"kind": fw.get("kind"), "error": fw.get("unread")}, "the network firewalls")
        if not fw.get("arn"):
            return _na_row("Egress Network Firewall", target_host,
                           "No AWS Network Firewall is on the workspace subnets' egress path.")
        pol = self.api.call("network-firewall", "describe_firewall_policy",
                            FirewallPolicyArn=fw.get("policy_arn"))
        if not pol["ok"]:
            return aws_unread_row("Egress Network Firewall", target_host, pol,
                                  f"the policy of firewall {fw.get('name')}")
        policy = (pol["data"] or {}).get("FirewallPolicy") or {}
        groups = {}
        for ref in policy.get("StatefulRuleGroupReferences") or []:
            arn = ref.get("ResourceArn", "")
            g = self.api.call("network-firewall", "describe_rule_group", RuleGroupArn=arn)
            if not g["ok"]:
                return aws_unread_row("Egress Network Firewall", target_host, g,
                                      f"rule group {arn.split('/')[-1]}")
            groups[arn.split("/")[-1]] = (g["data"] or {}).get("RuleGroup") or {}
        v = firewall_domain_verdict(policy, groups, target_host)
        meta = {"firewall": fw, "verdict": v["verdict"], "group": v["group"], "why": v["why"],
                "target_host": target_host, "rule_groups": sorted(groups)}
        ms = (time.time() - t0) * 1000
        name = fw.get("name") or "the network firewall"
        if v["verdict"] == "allowed":
            return CheckResult("Egress Network Firewall", target_host, Status.PASS,
                               f"Firewall `{name}` is on the egress path and lets `{target_host}` "
                               f"through: {v['why']}.", duration_ms=ms, metadata=meta)
        if v["verdict"] == "unknown":
            return CheckResult(
                "Egress Network Firewall", target_host, Status.WARN,
                (f"Firewall `{name}` is on the egress path, but {v['why']} — so whether it lets "
                 f"`{target_host}` through is undecided."), duration_ms=ms, metadata=meta)
        return CheckResult(
            "Egress Network Firewall", target_host, Status.FAIL,
            (f"Firewall `{name}` is on the workspace subnets' egress path and does not let "
             f"`{target_host}` through: {v['why']}."),
            duration_ms=ms, metadata=meta,
            recommendation=(
                (f"Remove `{target_host}` from the DENYLIST domain list `{v['group']}` of firewall "
                 f"`{name}`." if v["verdict"] == "denied" else
                 f"Add `{target_host}` to an ALLOWLIST domain list of firewall `{name}`"
                 + (f" (for example `{v['group']}`)" if v["group"] else "")
                 + ", with target types TLS_SNI and HTTP_HOST.")
                + " AWS console: VPC > Network Firewall > Rule groups."))

    # -- peering / transit gateway on the path to the target ---------------------
    def check_transit(self, routes_check, target_ip):
        t0 = time.time()
        md = (getattr(routes_check, "metadata", None) or {})
        if routes_check is None or md.get(SKIP_KIND_META) == SKIP_UNVERIFIED:
            return _unread_parent("Peering / Transit Gateway", target_ip,
                                  "the route to this destination was not read, so whether it crosses a "
                                  "peering connection or a transit gateway is unknown")
        kind, hop = md.get("next_hop_kind"), md.get("next_hop")
        if kind == "peering":
            got = self.api.call("ec2", "describe_vpc_peering_connections",
                                VpcPeeringConnectionIds=[hop])
            if not got["ok"]:
                return aws_unread_row("Peering / Transit Gateway", hop, got,
                                      f"peering connection {hop}")
            pcx = ((got["data"] or {}).get("VpcPeeringConnections") or [{}])[0]
            code = str((pcx.get("Status") or {}).get("Code", "")).lower()
            other = pcx.get("AccepterVpcInfo") or {}
            if other.get("VpcId") == self.vpc_id:
                other = pcx.get("RequesterVpcInfo") or {}
            meta = {"kind": "peering", "id": hop, "state": code, "peer_vpc": other.get("VpcId", ""),
                    "peer_account": other.get("OwnerId", ""), "peer_region": other.get("Region", "")}
            ms = (time.time() - t0) * 1000
            if code != "active":
                return CheckResult(
                    "Peering / Transit Gateway", hop, Status.FAIL,
                    (f"The route to {target_ip} uses peering connection {hop}, which is "
                     f"`{code or 'unknown'}`, not active — nothing crosses it."),
                    duration_ms=ms, metadata=meta,
                    recommendation=(f"Accept or re-create peering connection {hop} (VPC console > "
                                    "Peering connections), then confirm both VPCs route to each "
                                    "other's CIDR through it."))
            back = self._peer_return_route(other, hop)
            meta["return_route"] = back
            if back is False:
                return CheckResult(
                    "Peering / Transit Gateway", hop, Status.FAIL,
                    (f"Peering connection {hop} is active and this VPC routes {target_ip} into "
                     f"it, but peer VPC {other.get('VpcId')} has NO route back to this VPC's "
                     "address range through it — replies never return."),
                    duration_ms=ms, metadata=meta,
                    recommendation=(f"In peer VPC {other.get('VpcId')}, add a route for this VPC's "
                                    f"CIDR with target {hop} to the route table of the destination's "
                                    "subnet."))
            note = ("" if back else f" The peer VPC ({other.get('VpcId')}, account "
                    f"{other.get('OwnerId')}) is outside what this credential reads, so its "
                    "return route and security groups are not verified.")
            return CheckResult("Peering / Transit Gateway", hop,
                               Status.PASS if back else Status.WARN,
                               f"Peering connection {hop} is active." + note,
                               duration_ms=ms, metadata=meta)
        if kind == "transit_gateway":
            att = self.api.collect(
                "ec2", "describe_transit_gateway_attachments", "TransitGatewayAttachments",
                Filters=[{"Name": "transit-gateway-id", "Values": [hop]},
                         {"Name": "resource-id", "Values": [self.vpc_id]}])
            if not att["ok"]:
                return aws_unread_row("Peering / Transit Gateway", hop, att,
                                      f"the attachments of transit gateway {hop}")
            a = (att["data"] or [{}])[0] if att["data"] else {}
            state = str(a.get("State", "")).lower()
            rtb = (a.get("Association") or {}).get("TransitGatewayRouteTableId", "")
            meta = {"kind": "transit_gateway", "id": hop, "state": state,
                    "attachment": a.get("TransitGatewayAttachmentId", ""), "tgw_route_table": rtb}
            ms = (time.time() - t0) * 1000
            if not a:
                return CheckResult(
                    "Peering / Transit Gateway", hop, Status.FAIL,
                    (f"This VPC routes {target_ip} to transit gateway {hop}, but the VPC has no "
                     "attachment to that transit gateway — the traffic has nowhere to go."),
                    duration_ms=ms, metadata=meta,
                    recommendation=(f"Attach {self.vpc_id} to transit gateway {hop} (VPC console > "
                                    "Transit gateway attachments), using subnets in the same "
                                    "Availability Zones as the workspace subnets."))
            if state != "available":
                return CheckResult(
                    "Peering / Transit Gateway", hop, Status.FAIL,
                    f"The VPC's attachment to transit gateway {hop} is `{state}`, not available.",
                    duration_ms=ms, metadata=meta,
                    recommendation=f"Bring attachment {meta['attachment']} to the available state.")
            tgw_route = self._tgw_route(rtb, target_ip) if rtb else None
            meta["tgw_route"] = tgw_route
            if tgw_route == "none":
                return CheckResult(
                    "Peering / Transit Gateway", hop, Status.FAIL,
                    (f"Transit gateway route table {rtb} has no route that covers {target_ip}, so "
                     "the transit gateway drops the traffic."),
                    duration_ms=ms, metadata=meta,
                    recommendation=(f"Add a route (or enable propagation) in transit gateway route "
                                    f"table {rtb} for the destination's CIDR, pointing at the "
                                    "attachment that leads to it."))
            if tgw_route == "blackhole":
                return CheckResult(
                    "Peering / Transit Gateway", hop, Status.FAIL,
                    f"Transit gateway route table {rtb} has a BLACKHOLE route covering {target_ip}.",
                    duration_ms=ms, metadata=meta,
                    recommendation=f"Replace the blackhole route in {rtb} with one to a live attachment.")
            return CheckResult(
                "Peering / Transit Gateway", hop, Status.PASS if tgw_route == "active" else Status.WARN,
                (f"The VPC's attachment to transit gateway {hop} is available"
                 + (f" and {rtb} routes {target_ip} onward." if tgw_route == "active" else
                    "; the transit gateway's own route table could not be read (it is usually "
                    "owned by another account), so the onward route is not verified.")),
                duration_ms=ms, metadata=meta)
        return _na_row("Peering / Transit Gateway", target_ip,
                       "The route to this destination does not use a peering connection or a "
                       "transit gateway.")

    def _peer_return_route(self, peer, pcx_id):
        """True / False when the peer VPC's routes were read, None when they were not."""
        ident = self.api.identity()
        if not peer.get("VpcId") or peer.get("OwnerId") != ident.get("account"):
            return None
        if peer.get("Region") and peer["Region"] != self.api.region:
            return None
        got = self.api.collect("ec2", "describe_route_tables", "RouteTables", record=False,
                               Filters=[{"Name": "vpc-id", "Values": [peer["VpcId"]]}])
        if not got["ok"]:
            return None
        return any(r.get("VpcPeeringConnectionId") == pcx_id
                   and str(r.get("State", "active")).lower() == "active"
                   for rt in got["data"] for r in rt.get("Routes") or [])

    def _tgw_route(self, tgw_route_table_id, ip):
        got = self.api.call(
            "ec2", "search_transit_gateway_routes", record=False,
            TransitGatewayRouteTableId=tgw_route_table_id,
            Filters=[{"Name": "route-search.longest-prefix-match", "Values": [ip]}])
        if not got["ok"]:
            return None
        routes = (got["data"] or {}).get("Routes") or []
        if not routes:
            return "none"
        return "blackhole" if str(routes[0].get("State", "")).lower() == "blackhole" else "active"

    # -- VPC endpoints ----------------------------------------------------------
    def check_vpc_endpoints(self, target_host, port=443, resolved_ip=""):
        t0 = time.time()
        service, short = aws_service_for_host(target_host, self.api.region)
        got = self.endpoints()
        if not got["ok"]:
            return aws_unread_row("VPC Endpoint", target_host, got, "the VPC endpoints")
        eps = got["data"]
        host_l = str(target_host).lower().rstrip(".")
        by_dns = [e for e in eps
                  if any(str(d.get("DnsName", "")).lower().rstrip(".") == host_l
                         for d in e.get("DnsEntries") or [])]
        by_service = [e for e in eps if service and str(e.get("ServiceName", "")).lower() == service]
        matches = by_dns or by_service
        if not service and not by_dns:
            return _na_row("VPC Endpoint", target_host,
                           f"`{target_host}` is not an AWS service endpoint name and no VPC endpoint "
                           "in this VPC serves it, so no VPC endpoint is on this path.")
        ms = (time.time() - t0) * 1000
        meta = {"service": service, "short": short, "endpoints": [], "target_host": target_host}
        if not matches:
            meta["has_endpoint"] = False
            return CheckResult(
                "VPC Endpoint", target_host, Status.WARN,
                (f"This VPC has no VPC endpoint for {service}. Traffic to `{target_host}` therefore "
                 "takes the subnet's default route (NAT gateway / firewall) instead of a private "
                 "path — that works only if that route reaches the internet and allows it."),
                duration_ms=ms, metadata=meta,
                recommendation=(
                    f"Databricks recommends a VPC endpoint for {short.upper()} in the workspace VPC. "
                    + (f"aws ec2 create-vpc-endpoint --vpc-id {self.vpc_id} --service-name {service} "
                       "--vpc-endpoint-type Gateway --route-table-ids <workspace route tables> "
                       f"--region {self.api.region}" if short == "s3" else
                       f"aws ec2 create-vpc-endpoint --vpc-id {self.vpc_id} --service-name {service} "
                       "--vpc-endpoint-type Interface --subnet-ids <workspace subnets> "
                       "--security-group-ids <workspace security group> --private-dns-enabled "
                       f"--region {self.api.region}")))
        problems = []
        subnets, known = self.workspace_subnets()
        rts = self.route_tables()
        ws_tables = {(route_table_for_subnet(rts["data"], s) or {}).get("RouteTableId")
                     for s in subnets} if rts["ok"] else set()
        ws_tables.discard(None)
        smap = self._subnet_map()
        for ep in matches:
            eid, etype = ep.get("VpcEndpointId"), str(ep.get("VpcEndpointType", ""))
            state = str(ep.get("State", "")).lower()
            row = {"id": eid, "type": etype, "state": state,
                   "private_dns": ep.get("PrivateDnsEnabled"), "service": ep.get("ServiceName")}
            meta["endpoints"].append(row)
            if state != "available":
                problems.append((f"VPC endpoint {eid} is `{state}`, not available",
                                 f"Bring VPC endpoint {eid} to the available state (accept the "
                                 "connection on the service side if it is pending acceptance)."))
                continue
            if etype == "Gateway":
                missing = sorted(t for t in ws_tables if t not in (ep.get("RouteTableIds") or []))
                row["missing_route_tables"] = missing
                if missing and known:
                    problems.append((
                        f"gateway endpoint {eid} is not associated with the workspace route "
                        f"table(s) {', '.join(missing)}, so those subnets do not use it",
                        f"aws ec2 modify-vpc-endpoint --vpc-endpoint-id {eid} --add-route-table-ids "
                        f"{' '.join(missing)} --region {self.api.region}"))
            else:
                if by_service and not by_dns and not ep.get("PrivateDnsEnabled"):
                    problems.append((
                        f"interface endpoint {eid} has private DNS names turned OFF, so "
                        f"`{target_host}` still resolves to the service's public addresses and "
                        "does not use the endpoint",
                        f"aws ec2 modify-vpc-endpoint --vpc-endpoint-id {eid} --private-dns-enabled "
                        f"--region {self.api.region}"))
                gids = [g.get("GroupId") for g in ep.get("Groups") or []]
                row["security_groups"] = gids
                if gids:
                    sg = self.api.collect("ec2", "describe_security_groups", "SecurityGroups",
                                          GroupIds=gids)
                    if sg["ok"]:
                        closed = []
                        for sid in subnets:
                            cidr = _net((smap.get(sid) or {}).get("CidrBlock"))
                            src_ip = str(cidr.network_address + 4) if cidr is not None else ""
                            v = sg_ingress_verdict(sg["data"], src_ip, port,
                                                   source_group_ids=self.security_group_ids)
                            if v["allowed"] is False:
                                closed.append(sid)
                        row["ingress_closed_subnets"] = closed
                        row["ingress_allowed"] = not closed
                        if closed and known:
                            problems.append((
                                f"the security group on interface endpoint {eid} ({', '.join(gids)}) "
                                f"does not allow inbound TCP {port} from workspace subnet(s) "
                                f"{', '.join(closed)}",
                                f"Add an inbound rule to {gids[0]}: TCP {port} from the workspace "
                                f"security group ({(self.security_group_ids or ['<workspace sg>'])[0]})."))
            if _restrictive_endpoint_policy(ep.get("PolicyDocument")):
                row["restrictive_policy"] = True
        meta["has_endpoint"] = True
        meta["problems"] = [p[0] for p in problems]
        restrictive = [r["id"] for r in meta["endpoints"] if r.get("restrictive_policy")]
        if problems:
            return CheckResult(
                "VPC Endpoint", target_host, Status.FAIL,
                f"A VPC endpoint for {service or target_host} exists but is not usable: "
                + "; ".join(p[0] for p in problems) + ".",
                duration_ms=ms, metadata=meta, recommendation="\n".join(p[1] for p in problems))
        if restrictive:
            return CheckResult(
                "VPC Endpoint", target_host, Status.WARN,
                (f"VPC endpoint {', '.join(restrictive)} serves {service or target_host} and is "
                 "available, but it carries a custom endpoint policy. An endpoint policy that "
                 "does not allow the resource or the principal makes the request fail with an "
                 "access-denied error even though the network path is open."),
                duration_ms=ms, metadata=meta,
                recommendation=(f"Review the policy of {restrictive[0]} (VPC console > Endpoints > "
                                "Policy) and confirm it allows the bucket / resource and the IAM "
                                "role your compute uses."))
        return CheckResult(
            "VPC Endpoint", target_host, Status.PASS,
            f"VPC endpoint {', '.join(r['id'] for r in meta['endpoints'])} serves "
            f"{service or target_host} and is available.", duration_ms=ms, metadata=meta)

    # -- DNS configuration ------------------------------------------------------
    def check_dns_config(self, target_host):
        t0 = time.time()
        vpc = self.vpc()
        if not vpc["ok"]:
            return aws_unread_row("VPC DNS Configuration", target_host, vpc, f"VPC {self.vpc_id}")
        attrs = {}
        for attr, key in (("enableDnsSupport", "EnableDnsSupport"),
                          ("enableDnsHostnames", "EnableDnsHostnames")):
            got = self.api.call("ec2", "describe_vpc_attribute", VpcId=self.vpc_id, Attribute=attr)
            if not got["ok"]:
                return aws_unread_row("VPC DNS Configuration", target_host, got,
                                      f"the DNS attributes of {self.vpc_id}")
            attrs[attr] = bool(((got["data"] or {}).get(key) or {}).get("Value"))
        servers = ["AmazonProvidedDNS"]
        dhcp_id = (vpc["data"] or {}).get("DhcpOptionsId", "")
        if dhcp_id and dhcp_id != "default":
            d = self.api.call("ec2", "describe_dhcp_options", DhcpOptionsIds=[dhcp_id])
            if d["ok"]:
                for opt in ((d["data"] or {}).get("DhcpOptions") or [{}])[0].get("DhcpConfigurations") or []:
                    if opt.get("Key") == "domain-name-servers":
                        servers = [v.get("Value") for v in opt.get("Values") or []] or servers
        custom = [s for s in servers if s != "AmazonProvidedDNS"]
        zones, zone_err = self._private_zones_for(target_host)
        fwd, fwd_err = self._forward_rules_for(target_host)
        meta = {"dns_support": attrs["enableDnsSupport"], "dns_hostnames": attrs["enableDnsHostnames"],
                "dns_servers": servers, "custom_dns": bool(custom), "private_zones": zones,
                "forward_rules": fwd, "zones_unread": zone_err, "rules_unread": fwd_err,
                "target_host": target_host}
        ms = (time.time() - t0) * 1000
        if not attrs["enableDnsSupport"]:
            return CheckResult(
                "VPC DNS Configuration", target_host, Status.FAIL,
                (f"DNS resolution is turned OFF on {self.vpc_id} (enableDnsSupport=false). "
                 "Instances in it cannot resolve any name through the Amazon-provided resolver, "
                 "and Databricks requires it to be on."),
                duration_ms=ms, metadata=meta,
                recommendation=(f"aws ec2 modify-vpc-attribute --vpc-id {self.vpc_id} "
                                f"--enable-dns-support '{{\"Value\":true}}' --region {self.api.region}"))
        shadow = [z for z in zones if z.get("record") is False]
        if shadow and not custom:
            z = shadow[0]
            return CheckResult(
                "VPC DNS Configuration", target_host, Status.FAIL,
                (f"Private hosted zone `{z['name']}` ({z['id']}) is associated with this VPC and "
                 f"covers `{target_host}`, but holds no record for it. Inside the VPC that zone "
                 "answers for the whole domain, so the name does not resolve here even if it "
                 "resolves on the public internet."),
                duration_ms=ms, metadata=meta,
                recommendation=(f"Add a record for `{target_host}` to private hosted zone {z['id']} "
                                "(Route 53 > Hosted zones), or, if the zone should not apply to "
                                f"this VPC, disassociate it from {self.vpc_id}."))
        if not attrs["enableDnsHostnames"]:
            return CheckResult(
                "VPC DNS Configuration", target_host, Status.WARN,
                (f"DNS hostnames are turned OFF on {self.vpc_id} (enableDnsHostnames=false). "
                 "Databricks requires both DNS settings on; with this one off, interface VPC "
                 "endpoints cannot use private DNS names."),
                duration_ms=ms, metadata=meta,
                recommendation=(f"aws ec2 modify-vpc-attribute --vpc-id {self.vpc_id} "
                                f"--enable-dns-hostnames '{{\"Value\":true}}' --region {self.api.region}"))
        bits = []
        if custom:
            bits.append(f"the VPC hands out custom DNS servers ({', '.join(custom)}), so names are "
                        "resolved by those servers and not by the Route 53 resolver")
        if zones:
            bits.append("private hosted zone(s) covering this name: "
                        + ", ".join(f"`{z['name']}`" + (" (record present)" if z.get("record") else "")
                                    for z in zones))
        if fwd:
            bits.append("Resolver forwarding rule(s) covering this name: "
                        + ", ".join(f"`{r['domain']}` → {', '.join(r['targets']) or '?'}" for r in fwd))
        if zone_err or fwd_err:
            bits.append("not read: " + "; ".join(x for x in (zone_err, fwd_err) if x))
        return CheckResult(
            "VPC DNS Configuration", target_host,
            Status.WARN if (custom or zone_err or fwd_err) else Status.PASS,
            ("DNS resolution and DNS hostnames are on for the VPC"
             + ("; " + "; ".join(bits) if bits else "; names resolve through the Amazon-provided "
                "resolver with no private zone or forwarding rule covering this one") + "."),
            duration_ms=ms, metadata=meta)

    def _private_zones_for(self, host):
        h = str(host).lower().rstrip(".")
        got = self.api.collect("route53", "list_hosted_zones_by_vpc", "HostedZoneSummaries",
                               VPCId=self.vpc_id, VPCRegion=self.api.region)
        if not got["ok"]:
            return [], got["error"]
        out = []
        for z in got["data"]:
            name = str(z.get("Name", "")).lower().rstrip(".")
            if not name or not (h == name or h.endswith("." + name)):
                continue
            present, values = self._zone_record(z.get("HostedZoneId"), h, name)
            out.append({"id": z.get("HostedZoneId"), "name": name, "record": present, "values": values})
        return out, ""

    def _zone_has_record(self, zone_id, host, zone_name):
        """True / False, or None when a read failed (then no 'missing record' finding)."""
        return self._zone_record(zone_id, host, zone_name)[0]

    def _zone_record(self, zone_id, host, zone_name):
        """(present, values): present is True / False / None (read failed); values are the
        A / AAAA / CNAME values of the matching record (empty for an alias or none)."""
        for cand in _candidate_names(host, zone_name):
            rec = self.api.call("route53", "list_resource_record_sets", record=False,
                                HostedZoneId=zone_id, StartRecordName=cand, MaxItems="1")
            if not rec["ok"]:
                return None, []
            for r in (rec["data"] or {}).get("ResourceRecordSets") or []:
                if str(r.get("Name", "")).lower().rstrip(".").replace("\\052", "*") == cand:
                    vals = [str(v.get("Value", "")).rstrip(".")
                            for v in r.get("ResourceRecords") or [] if v.get("Value")]
                    return True, vals
        return False, []

    def _forward_rules_for(self, host):
        h = str(host).lower().rstrip(".")
        assoc = self.api.collect("route53resolver", "list_resolver_rule_associations",
                                 "ResolverRuleAssociations",
                                 Filters=[{"Name": "VPCId", "Values": [self.vpc_id]}])
        if not assoc["ok"]:
            return [], assoc["error"]
        ids = {a.get("ResolverRuleId") for a in assoc["data"]}
        if not ids:
            return [], ""
        rules = self.api.collect("route53resolver", "list_resolver_rules", "ResolverRules")
        if not rules["ok"]:
            return [], rules["error"]
        out = []
        for r in rules["data"]:
            if r.get("Id") not in ids or str(r.get("RuleType", "")).upper() != "FORWARD":
                continue
            dom = str(r.get("DomainName", "")).lower().rstrip(".")
            if dom and (h == dom or h.endswith("." + dom)):
                out.append({"id": r.get("Id"), "domain": dom,
                            "targets": [t.get("Ip") for t in r.get("TargetIps") or [] if t.get("Ip")]})
        return out, ""


def _candidate_names(host, zone):
    """`a.b.zone` -> [a.b.zone, *.b.zone, *.zone]: the names that could answer for host."""
    labels = host.split(".")
    zl = len(zone.split("."))
    out = [host]
    for i in range(1, len(labels) - zl + 1):
        out.append("*." + ".".join(labels[i:]))
    return out


def _record_covers(record_name, host):
    r = record_name.lower().rstrip(".").replace("\\052", "*")
    if r == host:
        return True
    return r.startswith("*.") and host.endswith(r[1:])


def _restrictive_endpoint_policy(doc):
    """True when an endpoint policy is anything other than the default full access."""
    if not doc:
        return False
    try:
        import json
        pol = json.loads(doc) if isinstance(doc, str) else doc
    except Exception:
        return True
    stmts = pol.get("Statement") or []
    if isinstance(stmts, dict):
        stmts = [stmts]
    for s in stmts:
        if (s.get("Effect") == "Allow" and s.get("Principal") in ("*", {"AWS": "*"})
                and s.get("Action") in ("*", ["*"]) and s.get("Resource") in ("*", ["*"])
                and not s.get("Condition")):
            return False
    return True


def _egress_fix(trace, region, nat_id=""):
    end = trace.get("end")
    hop = (trace.get("hops") or [{}])[-1]
    table = hop.get("table", "<route table>")
    nat = nat_id or "<nat-gateway-id>"
    which = (f"NAT gateway {nat_id} (available, in this VPC)" if nat_id else "your NAT gateway")
    if end == "no_default_route":
        return (f"Add a default route to {table}: 0.0.0.0/0 → {which}.\n"
                f"aws ec2 create-route --route-table-id {table} --destination-cidr-block 0.0.0.0/0 "
                f"--nat-gateway-id {nat} --region {region}")
    if end == "blackhole":
        return (f"Replace the dead default route in {table} with one to a NAT gateway that exists.\n"
                f"aws ec2 replace-route --route-table-id {table} --destination-cidr-block 0.0.0.0/0 "
                f"--nat-gateway-id {nat} --region {region}")
    if end == "internet_gateway_direct":
        return (f"Make the workspace subnets private: point 0.0.0.0/0 in {table} at a NAT gateway "
                "that sits in a separate public subnet, whose own route table sends 0.0.0.0/0 to "
                "the internet gateway.")
    if end == "nat_not_available":
        return (f"NAT gateway {hop.get('target')} is not available. Create a working NAT gateway in a "
                f"public subnet and point 0.0.0.0/0 in {table} at it.")
    if end == "nat_in_workspace_subnet":
        return ("Move the NAT gateway to its own public subnet (default route → internet gateway) "
                "and keep the workspace subnets' default route pointing at it.")
    return f"Correct the default route in {table} so internet-bound traffic reaches a NAT gateway."


def cross_check_dns_vs_endpoint(dns_check, vpce_check):
    """Does the name resolve to the private path the VPC endpoint provides?

    An interface endpoint with private DNS makes the service name resolve to private
    addresses inside the VPC. If the probe resolved the name to PUBLIC addresses while a
    usable interface endpoint exists, the traffic is not using it. Returns a CheckResult
    or None when there is nothing to compare.
    """
    md = (getattr(vpce_check, "metadata", None) or {})
    ips = ((getattr(dns_check, "metadata", None) or {}).get("ips")) or []
    interface = [e for e in md.get("endpoints") or []
                 if e.get("type") == "Interface" and e.get("state") == "available"
                 and e.get("private_dns")]
    if not interface or not ips:
        return None
    public = [i for i in ips if _addr(i) is not None and not _addr(i).is_private]
    if not public:
        return CheckResult(
            "DNS → VPC Endpoint Alignment", md.get("target_host", ""), Status.PASS,
            (f"Interface endpoint {interface[0]['id']} has private DNS on, and the name resolves to "
             f"private address(es) {', '.join(ips[:3])} from the cluster, so traffic for it goes to the "
             "endpoint."),
            metadata={"private_ips": ips, "endpoint": interface[0]["id"]})
    return CheckResult(
        "DNS → VPC Endpoint Alignment", md.get("target_host", ""), Status.WARN,
        (f"Interface endpoint {interface[0]['id']} has private DNS on, yet the name resolved to "
         f"public address(es) {', '.join(public[:3])} from the cluster. The cluster is not using "
         "the VPC's Amazon-provided resolver for this name (custom DNS servers, or a forwarding "
         "rule), so the traffic bypasses the endpoint."),
        metadata={"public_ips": public, "endpoint": interface[0]["id"]},
        recommendation=("Have your DNS servers forward the AWS service domain "
                        "(`amazonaws.com`) to the VPC resolver (the VPC CIDR base address + 2), "
                        "so the endpoint's private names resolve inside the VPC."))
