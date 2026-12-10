"""Path A on AWS: a cluster or serverless compute cannot reach a destination.

The probes (DNS / TCP / TLS / ping / traceroute / latency) are the engine's own and
run where the problem is: on the customer's classic cluster for classic, in this
session for serverless. This module adds what is AWS-specific:

  * `run_aws_classic_checks` - the workspace VPC, read through the AWS credential, on
    the path to the destination: VPC DNS, the security group, the network ACL, the
    route, peering / transit gateway, VPC endpoints, and the default egress path with
    its network firewall.
  * `run_aws_serverless_checks` - the Databricks account layer that governs serverless
    egress on AWS: the network policy's allow-list, and the NCC's private endpoint
    rules (AWS rules name domain names or S3 buckets).
  * `AWS_CONNECTIVITY_RULES` - the rules that turn those rows into a diagnosis.
  * `aws_reword_probe` - the probes' generic advice is written for Azure (NSGs, VNet
    peering, Private DNS zones); on an AWS run it is rewritten in AWS terms.
"""

import ipaddress as _ip
import json
import time

from models import (CheckResult, Diagnosis, Severity, Status, SKIP_KIND_META,
                    SKIP_NOT_APPLICABLE, SKIP_UNVERIFIED, is_unverified_skip)
from aws_correlation import (AWS_CONNECTIVITY_RULES, AWS_LAYER_CLASSIC, AWS_LAYER_SERVERLESS,
                             aws_rule_precedence, _find, _has_status, _meta)
from aws_api import AWS_ACCOUNT_HOST


def _private(ip):
    try:
        return _ip.ip_address(str(ip)).is_private
    except ValueError:
        return False


def _resolved(completed):
    dns = completed.get("dns")
    ips = ((getattr(dns, "metadata", None) or {}).get("ips")) or []
    return ips[0] if ips else ""


# ---------------------------------------------------------------------------
# Probe wording
# ---------------------------------------------------------------------------

_TCP_TIMEOUT_AWS = (
    "TCP connection timed out — packets are being dropped. Check, in this order:\n"
    "1. The workspace security group allows outbound traffic to this address and port\n"
    "2. The subnet's network ACL allows it out AND allows the reply back in (ACLs are stateless)\n"
    "3. The subnet's route table has a route for the destination (NAT gateway, transit gateway, "
    "peering connection or VPN)\n"
    "4. Any network firewall on the egress path allows it\n"
    "5. The destination's own security group / firewall allows the workspace's address")
_TCP_ROUTE_AWS = (
    "No network route to the destination. Check:\n"
    "1. The workspace subnets' route table has a route for the destination CIDR\n"
    "2. The peering connection / transit gateway attachment on that route is active, and the "
    "far side routes back to this VPC\n"
    "3. The VPN / Direct Connect path to on-premises is up")
_DNS_FAIL_AWS = (
    "DNS resolution failed. Check:\n"
    "1. DNS resolution is on for the VPC (enableDnsSupport)\n"
    "2. A Route 53 private hosted zone associated with the VPC holds the record (a private zone "
    "answers for its whole domain inside the VPC)\n"
    "3. For on-premises names: a Route 53 Resolver outbound endpoint and forwarding rule "
    "associated with the VPC, or custom DNS servers that forward this domain\n"
    "4. The hostname is spelled correctly")


def aws_reword_probe(check):
    """Rewrite a probe row's Azure-flavoured text in AWS terms. Returns the same object."""
    if check is None:
        return check
    rec = getattr(check, "recommendation", "") or ""
    msg = getattr(check, "message", "") or ""
    name = getattr(check, "check_name", "")
    if name == "TCP Connectivity" and rec:
        if "timed out" in rec:
            check.recommendation = _TCP_TIMEOUT_AWS
        elif "No network route" in rec or "NSG outbound" in rec:
            check.recommendation = _TCP_ROUTE_AWS
    elif name == "DNS Resolution":
        if "Azure Private DNS Zone" in rec:
            check.recommendation = _DNS_FAIL_AWS
        elif "Azure Portal > Private DNS" in rec:
            check.recommendation = rec.replace(
                "or read the A record in Azure Portal > Private DNS zones > the relevant privatelink zone",
                "or read the record in Route 53 > Hosted zones > the private zone associated with the VPC")
        check.message = msg.replace("NSG/route", "security group / route").replace(
            "NSG / route / private-endpoint", "security group / route / VPC endpoint")
        check.recommendation = check.recommendation.replace("NSG/route", "security group / route")
        if "Private-Link-capable Azure resource" in (check.recommendation or ""):
            check.recommendation = check.recommendation.replace(
                "This hostname maps to a Private-Link-capable Azure resource, so check the attached "
                "NCC's private-endpoint rule and the account Network policy Egress rules.",
                "Check the NCC's private endpoint rules and the account network policy's egress rules.")
    elif name == "Ping (ICMP)" and "Azure NSGs" in rec:
        check.recommendation = rec.replace("Azure NSGs", "security groups / network ACLs")
    return check


# ---------------------------------------------------------------------------
# Classic: the workspace VPC on the path to the destination
# ---------------------------------------------------------------------------

AWS_CLASSIC_ROWS = (
    ("aws_dns_config", "VPC DNS Configuration"),
    ("aws_sg", "Security Group Egress"),
    ("aws_nacl", "Network ACL"),
    ("aws_routes", "Route Table"),
    ("aws_transit", "Peering / Transit Gateway"),
    ("aws_vpce", "VPC Endpoint"),
    ("aws_dns_vpce_alignment", "DNS → VPC Endpoint Alignment"),
    ("aws_subnet_egress", "Subnet Internet Egress"),
    ("aws_egress_firewall", "Egress Network Firewall"),
)


def _na(name, target, msg):
    return CheckResult(name, target, Status.SKIP, msg, metadata={SKIP_KIND_META: SKIP_NOT_APPLICABLE})


def _unv(name, target, msg):
    return CheckResult(name, target, Status.SKIP, msg, metadata={SKIP_KIND_META: SKIP_UNVERIFIED})


def run_aws_classic_checks(checker, host, port, completed):
    """The AWS rows for a classic connectivity problem. `completed` holds the probes."""
    from aws_infra_checks import cross_check_dns_vs_endpoint
    out = {}
    ip = _resolved(completed)
    dns_failed = _has_status(completed.get("dns"), Status.FAIL, Status.ERROR) or not ip
    public = bool(ip) and not _private(ip)
    out["aws_dns_config"] = checker.check_dns_config(host)
    if dns_failed:
        why = "DNS gave no address, so there is no destination to evaluate the path against"
        for key, label in (("aws_sg", "Security Group Egress"), ("aws_nacl", "Network ACL"),
                           ("aws_routes", "Route Table"), ("aws_transit", "Peering / Transit Gateway")):
            out[key] = _unv(label, f"{host}:{port}", f"Not checked — {why}.")
    else:
        out["aws_sg"] = checker.check_security_groups(ip, port, host)
        out["aws_nacl"] = checker.check_network_acls(ip, port, host)
        out["aws_routes"] = checker.check_routes(ip, host)
        out["aws_transit"] = checker.check_transit(out["aws_routes"], ip)
    out["aws_vpce"] = checker.check_vpc_endpoints(host, port, ip)
    x = cross_check_dns_vs_endpoint(completed.get("dns"), out["aws_vpce"])
    out["aws_dns_vpce_alignment"] = x if x is not None else _na(
        "DNS → VPC Endpoint Alignment", host,
        "No interface VPC endpoint with private DNS serves this name, so there is nothing to compare.")
    route_kind = (out.get("aws_routes").metadata or {}).get("next_hop_kind") if out.get("aws_routes") else ""
    egress_relevant = dns_failed or public or route_kind in ("nat_gateway", "internet_gateway", "vpc_endpoint")
    # Always read: the internet egress path is a property of the subnet, not of the
    # destination, and a broken one is worth reporting even when this target is private.
    out["aws_subnet_egress"] = checker.check_subnet_egress()
    if egress_relevant:
        out["aws_egress_firewall"] = checker.check_egress_firewall(out["aws_subnet_egress"], host)
    else:
        out["aws_egress_firewall"] = _na("Egress Network Firewall", host,
                                         "The destination is reached privately (not through the internet "
                                         "egress path), so the egress firewall is not on its path.")
    return out


# ---------------------------------------------------------------------------
# Serverless: the account layer
# ---------------------------------------------------------------------------

def check_aws_ncc_pe_rules(account_host, account_id, ncc_id, token, host, bucket=""):
    """Does the NCC carry a private endpoint rule for this destination, and is it live?

    On AWS a rule names the destination by DNS name (`domain_names`) or, for S3, by
    bucket (`resource_names`), plus the endpoint service it connects to.
    """
    from serverless_ncc_checks import (_account_get, _account_unreadable_meta, account_api_url)
    t0 = time.time()
    url = account_api_url(account_host or AWS_ACCOUNT_HOST, account_id, "network-connectivity-configs",
                          ncc_id, "private-endpoint-rules")
    read = _account_get(url, token)
    if not read["ok"]:
        return CheckResult("NCC Private Endpoint Rules — NOT READ", host, Status.SKIP,
                           ("The NCC's private endpoint rules are UNKNOWN — this is NOT a finding that no "
                            f"rule exists. The Databricks account API did not answer ({read['error'][:160]})."),
                           metadata={SKIP_KIND_META: SKIP_UNVERIFIED, "readable": False,
                                     "account_unreadable": _account_unreadable_meta(read, url)})
    body = read["data"] or {}
    rules = body.get("items") or body.get("private_endpoint_rules") or []
    h = str(host or "").lower().rstrip(".")
    match = []
    for r in rules:
        doms = [str(d).lower().rstrip(".") for d in r.get("domain_names") or []]
        res = [str(x).lower() for x in r.get("resource_names") or []]
        if h in doms or (bucket and bucket.lower() in res):
            match.append(r)
    listing = "; ".join(
        f"{','.join(r.get('domain_names') or r.get('resource_names') or ['?'])} → "
        f"{r.get('endpoint_service', '?')} ({r.get('connection_state', '?')})" for r in rules) or "(none)"
    ms = (time.time() - t0) * 1000
    meta = {"ncc_id": ncc_id, "rules": len(rules), "matched": [r.get("rule_id") for r in match]}
    if not match:
        return CheckResult(
            "NCC Private Endpoint Rules", host, Status.FAIL,
            f"NCC {ncc_id} has no private endpoint rule for `{host}`" + (f" / bucket `{bucket}`" if bucket else "")
            + f". Rules present: {listing}.", duration_ms=ms, metadata=meta,
            recommendation=("If this destination should be reached privately: Account Console > Security > "
                            f"Network connectivity configurations > {ncc_id} > Private endpoint rules > Add, "
                            "with the endpoint service name of your NLB-backed endpoint service and "
                            f"`{host}` as a domain name; accept the connection on the endpoint service, wait "
                            "for ESTABLISHED, and enable the rule. If it is a public destination, the NCC "
                            "is not the layer — the network policy's allow-list is."))
    r = match[0]
    state = str(r.get("connection_state", "")).upper()
    meta.update(state=state, endpoint_service=r.get("endpoint_service", ""),
                enabled=r.get("enabled"), deactivated=r.get("deactivated"))
    if state != "ESTABLISHED":
        fix = {"PENDING": ("Accept the endpoint connection request on the endpoint service (VPC console > "
                           "Endpoint services > the service > Endpoint connections > Accept)."),
               "REJECTED": "The endpoint service owner rejected the connection; re-create the rule and accept it.",
               "EXPIRED": "The rule expired before it was accepted; re-create it and accept it within 14 days.",
               "CREATE_FAILED": ("Creating the endpoint failed — check the endpoint service allows the "
                                 "Databricks serverless principal and is in an allowed Availability Zone.")}.get(
            state, "Bring the rule to ESTABLISHED.")
        return CheckResult("NCC Private Endpoint Rules", host, Status.FAIL if state in ("REJECTED", "EXPIRED",
                                                                                        "CREATE_FAILED",
                                                                                        "DISCONNECTED")
                           else Status.WARN,
                           f"NCC private endpoint rule {r.get('rule_id')} for `{host}` is `{state}`, not "
                           "ESTABLISHED — it carries no traffic until it is.", duration_ms=ms, metadata=meta,
                           recommendation=fix)
    if r.get("deactivated") or r.get("enabled") is False:
        return CheckResult("NCC Private Endpoint Rules", host, Status.FAIL,
                           f"NCC private endpoint rule {r.get('rule_id')} for `{host}` is ESTABLISHED but not "
                           "enabled, so serverless does not use it.", duration_ms=ms, metadata=meta,
                           recommendation="Enable the rule (Network connectivity configurations > the NCC > "
                                          "Private endpoint rules > Update rule).")
    return CheckResult("NCC Private Endpoint Rules", host, Status.PASS,
                       f"NCC rule {r.get('rule_id')} carries `{host}` to {r.get('endpoint_service')} (ESTABLISHED).",
                       duration_ms=ms, metadata=meta)


def run_aws_serverless_checks(account, host, port, completed, bucket=""):
    """The account-layer rows. `account` = {account_host, account_id, workspace_id, token}."""
    from serverless_ncc_checks import check_egress_policy, check_ncc_attached
    out = {}
    acct_host = account.get("account_host") or AWS_ACCOUNT_HOST
    ip = _resolved(completed)
    private_target = (bool(ip) and _private(ip)) or not ip
    if bucket:
        from aws_storage_access_checks import check_serverless_storage_policy
        out["egress_policy"] = check_serverless_storage_policy(
            acct_host, account["account_id"], account["workspace_id"], account["token"], bucket)
    else:
        out["egress_policy"] = check_egress_policy(acct_host, account["account_id"], account["workspace_id"],
                                                   account["token"], host, port)
    ncc_id, out["aws_ncc_attach"] = check_ncc_attached(acct_host, account["account_id"],
                                                       account["workspace_id"], account["token"])
    policy_blocks = (not bucket and _has_status(out["egress_policy"], Status.FAIL, Status.WARN)
                     and not is_unverified_skip(out["egress_policy"]))
    if not ip and policy_blocks:
        # No address is not evidence of a private destination: a restricted policy stops
        # serverless from resolving a name it does not allow. The policy decides first.
        out["aws_ncc_pe"] = _na("NCC Private Endpoint Rules", host,
                                f"`{host}` did not resolve from serverless, and the network policy does not "
                                "allow it, which explains that on its own; nothing shows it is a private "
                                "destination reached through an NCC private endpoint.")
    elif private_target or bucket:
        if ncc_id:
            out["aws_ncc_pe"] = check_aws_ncc_pe_rules(acct_host, account["account_id"], ncc_id,
                                                       account["token"], host, bucket)
        elif (out["aws_ncc_attach"].metadata or {}).get("readable") is False:
            out["aws_ncc_pe"] = _unv("NCC Private Endpoint Rules", host,
                                     "Not read — whether an NCC is attached is unknown, so its rules were not read.")
        else:
            out["aws_ncc_pe"] = CheckResult(
                "NCC Private Endpoint Rules", host, Status.FAIL,
                f"No NCC is attached to this workspace, so serverless has no private path to `{host}`.",
                metadata={"ncc_id": ""},
                recommendation=("Create an NCC in the workspace's region (Account Console > Security > Network "
                                "connectivity configurations), add a private endpoint rule for this "
                                "destination, and attach the NCC to the workspace."))
    else:
        out["aws_ncc_pe"] = _na("NCC Private Endpoint Rules", host,
                                f"`{host}` resolves to a public address, so it is not reached through an NCC "
                                "private endpoint; the network policy's allow-list governs it.")
    for c in out.values():
        _awsify(c)
    attach = out["aws_ncc_attach"]
    if (_has_status(out["aws_ncc_pe"], Status.SKIP) and not is_unverified_skip(out["aws_ncc_pe"])
            and _has_status(attach, Status.FAIL) and (attach.metadata or {}).get("attached") is False):
        # "No NCC" is only a finding when a private endpoint is on the path.
        out["aws_ncc_attach"] = _na(attach.check_name, attach.target,
                                    "No NCC is attached to this workspace; that does not matter here, because "
                                    "this destination is not reached through an NCC private endpoint.")
    return out


def _awsify(check):
    for attr in ("message", "recommendation"):
        s = getattr(check, attr, "") or ""
        s = (s.replace("accounts.azuredatabricks.net", "accounts.cloud.databricks.com")
               .replace("Context based ingress and egress", "Networking > Network policies")
               .replace("an Azure resource", "a private destination"))
        setattr(check, attr, s)
    if (check.check_name or "").startswith("NCC Attached") and check.status == Status.FAIL:
        check.message = ("No NCC is attached to this workspace. That matters only for destinations "
                         "reached through a private endpoint rule.")
    return check


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------

def _tcp_failed(checks, kind=None):
    tcp = _find(checks, "tcp")
    if not _has_status(tcp, Status.FAIL, Status.ERROR):
        return False
    m = (tcp.message or "").lower()
    if kind == "timeout":
        return "timed out" in m
    if kind == "refused":
        return "refused" in m
    return True


def _rec_steps(c, fallback=()):
    rec = (getattr(c, "recommendation", "") or "").strip()
    return [x for x in rec.split("\n") if x.strip()] or list(fallback)


def _blocking(pid, title, key, extra=""):
    def rule(checks):
        c = _find(checks, key)
        if not _has_status(c, Status.FAIL):
            return None
        if key in ("aws_sg", "aws_nacl", "aws_routes", "aws_transit") and not _tcp_failed(checks):
            # The row is red but the connection came up: a stale or partial reading, not the cause.
            return None
        return Diagnosis(pattern_id=pid, title=title, severity=Severity.CRITICAL, confidence="high",
                         root_cause=c.message + extra,
                         evidence=[(key, c.message)] + ([("tcp", _find(checks, "tcp").message)]
                                                        if _find(checks, "tcp") else []),
                         prescription=_rec_steps(c) + ["Re-run me to confirm the path is open."],
                         fix_order=1, layer=AWS_LAYER_CLASSIC)
    rule.__name__ = f"_rule_{pid}"
    return rule


_rule_sg = _blocking("aws_sg_blocks", "The workspace security group does not allow this traffic", "aws_sg")
_rule_nacl = _blocking("aws_nacl_blocks", "A network ACL drops this traffic", "aws_nacl")
_rule_route = _blocking("aws_route_drops", "The subnet route table does not deliver this traffic", "aws_routes")
_rule_transit = _blocking("aws_transit_broken", "The peering / transit gateway on the path does not deliver it",
                          "aws_transit")
_rule_firewall = _blocking("aws_firewall_blocks", "The egress network firewall drops this destination",
                           "aws_egress_firewall")


def _rule_egress(checks):
    c = _find(checks, "aws_subnet_egress")
    if not _has_status(c, Status.FAIL):
        return None
    dns_ips = ((getattr(_find(checks, "dns"), "metadata", None) or {}).get("ips")) or []
    if dns_ips and all(_private(i) for i in dns_ips):
        return None            # a private destination does not use the internet egress path
    if not (_tcp_failed(checks) or _has_status(_find(checks, "dns"), Status.FAIL)):
        return None
    return Diagnosis(pattern_id="aws_internet_egress_broken",
                     title="The workspace subnets have no working path to the internet",
                     severity=Severity.CRITICAL, confidence="high", root_cause=c.message,
                     evidence=[("aws_subnet_egress", c.message)], prescription=_rec_steps(c),
                     fix_order=1, layer=AWS_LAYER_CLASSIC)


def _rule_vpce(checks):
    c = _find(checks, "aws_vpce")
    if not _has_status(c, Status.FAIL):
        return None
    return Diagnosis(pattern_id="aws_vpce_unusable", title="The VPC endpoint for this service is not usable",
                     severity=Severity.HIGH, confidence="high", root_cause=c.message,
                     evidence=[("aws_vpce", c.message)], prescription=_rec_steps(c), fix_order=1,
                     layer=AWS_LAYER_CLASSIC)


def _rule_dns(checks):
    dns, cfg = _find(checks, "dns"), _find(checks, "aws_dns_config")
    if not _has_status(dns, Status.FAIL):
        return None
    if _has_status(cfg, Status.FAIL):
        return Diagnosis(pattern_id="aws_dns_vpc_misconfigured", title="The VPC's DNS configuration hides this name",
                         severity=Severity.CRITICAL, confidence="high", root_cause=cfg.message,
                         evidence=[("dns", dns.message), ("aws_dns_config", cfg.message)],
                         prescription=_rec_steps(cfg), fix_order=1, layer=AWS_LAYER_CLASSIC)
    md = getattr(cfg, "metadata", None) or {}
    if md.get("custom_dns"):
        servers = ", ".join(s for s in md.get("dns_servers") or [] if s != "AmazonProvidedDNS")
        return Diagnosis(
            pattern_id="aws_dns_custom_servers", title="The VPC's custom DNS servers do not resolve this name",
            severity=Severity.HIGH, confidence="medium",
            root_cause=(f"The name does not resolve, and the VPC hands out custom DNS servers ({servers}) "
                        "instead of the Amazon-provided resolver, so those servers decide."),
            evidence=[("dns", dns.message), ("aws_dns_config", cfg.message)],
            prescription=["On those DNS servers, add a conditional forwarder for the destination's domain "
                          "(to the authoritative DNS for an on-premises name, or to the VPC resolver at the "
                          "VPC CIDR base + 2 for AWS / private-zone names).",
                          "Confirm the DNS servers are reachable from the workspace subnets on UDP/TCP 53."],
            fix_order=1, layer=AWS_LAYER_CLASSIC)
    if md.get("forward_rules"):
        r = md["forward_rules"][0]
        return Diagnosis(
            pattern_id="aws_dns_forwarding_fails", title="A Resolver forwarding rule covers this name and it fails",
            severity=Severity.HIGH, confidence="medium",
            root_cause=(f"Route 53 Resolver rule `{r['domain']}` forwards this name to "
                        f"{', '.join(r['targets']) or 'its target servers'}, and resolution fails — those "
                        "servers do not answer, or do not know the name."),
            evidence=[("dns", dns.message), ("aws_dns_config", cfg.message)],
            prescription=["Check the target DNS servers answer for this name, and that the Resolver outbound "
                          "endpoint's security group and route reach them on port 53."],
            fix_order=1, layer=AWS_LAYER_CLASSIC)
    if cfg is None or is_unverified_skip(cfg):
        return None
    return Diagnosis(
        pattern_id="aws_dns_name_unknown", title="No resolver on the VPC's path knows this name",
        severity=Severity.HIGH, confidence="medium",
        root_cause=("The name does not resolve, and the VPC uses the Amazon-provided resolver with no private "
                    "hosted zone or forwarding rule covering it. That resolver answers only public names and "
                    "names in private zones associated with the VPC."),
        evidence=[("dns", dns.message), ("aws_dns_config", cfg.message)],
        prescription=["For an on-premises or corporate name: create a Route 53 Resolver outbound endpoint and a "
                      "forwarding rule for its domain, and associate the rule with the workspace VPC.",
                      "For a private AWS name: associate the private hosted zone that holds it with the VPC.",
                      "Otherwise, check the hostname is spelled correctly."],
        fix_order=1, layer=AWS_LAYER_CLASSIC, needs_confirmation=False)


_PATH_ROWS = ("aws_sg", "aws_nacl", "aws_routes", "aws_transit", "aws_vpce", "aws_subnet_egress",
              "aws_egress_firewall")


def _zone_override(checks):
    """(zone, ip) when the failing connection went to an address a private hosted zone
    associated with the VPC supplies for this name, and no path row explains the failure."""
    if not _tcp_failed(checks):
        return None
    ips = ((getattr(_find(checks, "dns"), "metadata", None) or {}).get("ips")) or []
    md = getattr(_find(checks, "aws_dns_config"), "metadata", None) or {}
    for z in md.get("private_zones") or []:
        vals = set(z.get("values") or [])
        hit = [ip for ip in ips if ip in vals]
        if z.get("record") is True and hit and all(_private(ip) for ip in hit):
            if any(_has_status(_find(checks, k), Status.FAIL) for k in _PATH_ROWS):
                return None
            return z, hit[0]
    return None


def _rule_private_zone_override(checks):
    got = _zone_override(checks)
    if not got:
        return None
    z, ip = got
    tcp = _find(checks, "tcp")
    host = getattr(tcp, "target", "") or z["name"]
    host = str(host).split(":")[0]
    return Diagnosis(
        pattern_id="aws_dns_private_zone_override",
        title="A Route 53 private hosted zone answers for this name, and nothing answers at that address",
        severity=Severity.HIGH, confidence="medium",
        root_cause=(f"Inside the workspace VPC, `{host}` resolves to {ip} from private hosted zone "
                    f"`{z['name']}` ({z['id']}), which is associated with the VPC, and the connection to {ip} "
                    f"fails ({tcp.message}). The security group, network ACL and route all let it out, so "
                    "the address itself is wrong or nothing listens there. A private zone answers for its "
                    "whole domain inside every VPC it is associated with, so it overrides the public name."),
        evidence=[("dns", _find(checks, "dns").message), ("aws_dns_config", _find(checks, "aws_dns_config").message),
                  ("tcp", tcp.message)],
        prescription=[f"If `{host}` should resolve to its public address: remove the record from private hosted "
                      f"zone {z['id']}, or disassociate the zone from this VPC (Route 53 > Hosted zones > "
                      f"`{z['name']}`).",
                      f"If the private address is intended: correct the record so it points at the endpoint "
                      f"that serves `{host}`, and check that endpoint is up and listening.",
                      "Re-run me to confirm the path is open."],
        fix_order=1, layer=AWS_LAYER_CLASSIC)


def _rule_refused(checks):
    if not _tcp_failed(checks, "refused"):
        return None
    tcp = _find(checks, "tcp")
    return Diagnosis(pattern_id="aws_target_refused", title="The destination refused the connection",
                     severity=Severity.HIGH, confidence="high",
                     root_cause=("The network delivered the packets: the destination answered and refused the port. "
                                 "Nothing in the VPC is blocking this; the service is not listening, or a host "
                                 "firewall rejects it."),
                     evidence=[("tcp", tcp.message)],
                     prescription=["Check the service is running and listening on this port on the destination.",
                                   "Check the port number."], fix_order=1, layer="")


# OpenSSL's words for "the other end answered, but not with TLS" (a plain-text protocol
# such as MySQL, Redis or HTTP on this port). The network delivered the connection.
_NOT_TLS = ("wrong_version_number", "wrong version number", "packet_length_too_long",
            "packet length too long", "http_request", "record_layer_failure", "unknown protocol")


def aws_settle_tls(completed):
    """A TLS failure against a port that answered in another protocol is not a failure.

    TCP connected, so the network delivered the connection; the service simply does not
    speak TLS first (MySQL, PostgreSQL, Redis, plain HTTP). Reporting that as "the TLS
    handshake fails" named a root cause that does not exist.
    """
    tls, tcp = completed.get("tls"), completed.get("tcp")
    if not (_has_status(tls, Status.FAIL, Status.ERROR) and _has_status(tcp, Status.PASS)):
        return completed
    if not any(w in (tls.message or "").lower() for w in _NOT_TLS):
        return completed
    completed["tls"] = _na("TLS Handshake", getattr(tls, "target", ""),
                           "Not applicable — the connection completes, and the service on this port answers "
                           f"in a protocol other than TLS ({tls.message}). If your client expects TLS here, "
                           "the TLS listener is on another port or not enabled on the service.")
    return completed


def _rule_tls(checks):
    tls = _find(checks, "tls")
    if not _has_status(tls, Status.FAIL, Status.ERROR):
        return None
    fw = _find(checks, "aws_egress_firewall")
    note = (" A network firewall is on the egress path; TLS inspection replaces the certificate."
            if fw is not None and not _has_status(fw, Status.SKIP) else "")
    return Diagnosis(pattern_id="aws_tls_failure", title="The TLS handshake fails", severity=Severity.HIGH,
                     confidence="medium", root_cause=tls.message + note, evidence=[("tls", tls.message)],
                     prescription=_rec_steps(tls), fix_order=1, layer="")


def _rule_unexplained_timeout(checks, context=None):
    if not _tcp_failed(checks, "timeout"):
        return None
    if (context or {}).get("compute_type") == "serverless":
        return None
    if _zone_override(checks):
        return None            # the private-zone rule explains where the packets went
    keys = ("aws_sg", "aws_nacl", "aws_routes", "aws_transit", "aws_subnet_egress", "aws_egress_firewall")
    rows = [_find(checks, k) for k in keys]
    # Any red row on the path explains the timeout; the VPC endpoint counts (it was missing,
    # so an unusable endpoint got a second, contradicting "dropped beyond the VPC" verdict).
    if any(_has_status(_find(checks, k), Status.FAIL) for k in _PATH_ROWS):
        return None
    unread = [r.check_name for r in rows if r is not None and is_unverified_skip(r)]
    unknown = [r for r in rows if _has_status(r, Status.WARN)]
    if unread:
        return Diagnosis(
            pattern_id="aws_timeout_layers_unread", title="The connection times out; part of the path was not read",
            severity=Severity.MEDIUM, confidence="low",
            root_cause=("The connection times out, and the layers that could drop it were not all read: "
                        + ", ".join(unread) + ". Nothing that WAS read blocks it."),
            evidence=[("tcp", _find(checks, "tcp").message)],
            prescription=["Grant the read access the report lists and re-run, so those layers are checked."],
            fix_order=1, layer=AWS_LAYER_CLASSIC)
    return Diagnosis(
        pattern_id="aws_timeout_beyond_vpc", title="The connection is dropped beyond this VPC",
        severity=Severity.MEDIUM, confidence="medium",
        root_cause=("The connection times out, and nothing in the workspace VPC drops it: the security group, "
                    "network ACL and route all let it out"
                    + (" (one leg leaves the VPC through a path this run cannot follow: "
                       + "; ".join(u.message.split('. ')[0] for u in unknown) + ")" if unknown else "")
                    + ". The drop is at the destination's side — its security group or firewall not allowing "
                    "the workspace's address, or the network between (a transit gateway's route, an "
                    "on-premises firewall)."),
        evidence=[("tcp", _find(checks, "tcp").message)] + [(k, r.message) for k, r in zip(keys, rows)
                                                             if r is not None and _has_status(r, Status.PASS)][:2],
        prescription=["Allow the workspace's address on the destination: its subnet CIDRs for a private path, "
                      "or the NAT gateway's public IP for an internet path (both are in the report rows).",
                      "If the path crosses a transit gateway or VPN, check the route and firewall on the far side."],
        fix_order=1, layer=AWS_LAYER_CLASSIC, needs_confirmation=bool(unknown),
        follow_up_questions=(["Does the destination's firewall / security group allow the workspace subnets?"]
                             if unknown else []))


def _rule_serverless_policy(checks, context=None):
    c = _find(checks, "egress_policy")
    if not _has_status(c, Status.FAIL, Status.WARN) or is_unverified_skip(c):
        return None
    dry = _has_status(c, Status.WARN)
    return Diagnosis(
        pattern_id="aws_serverless_policy_blocks",
        title=("The serverless network policy would block this destination" if dry
               else "The serverless network policy does not allow this destination"),
        severity=Severity.MEDIUM if dry else Severity.CRITICAL, confidence="high", root_cause=c.message,
        evidence=[("egress_policy", c.message)], prescription=_rec_steps(c), fix_order=1,
        layer=AWS_LAYER_SERVERLESS)


def _rule_serverless_ncc(checks, context=None):
    c = _find(checks, "aws_ncc_pe")
    if not _has_status(c, Status.FAIL, Status.WARN) or not (_tcp_failed(checks) or
                                                           _has_status(_find(checks, "dns"), Status.FAIL)):
        return None
    return Diagnosis(pattern_id="aws_serverless_no_private_path",
                     title="Serverless has no working private endpoint to this destination",
                     severity=Severity.CRITICAL if _has_status(c, Status.FAIL) else Severity.HIGH,
                     confidence="high", root_cause=c.message, evidence=[("aws_ncc_pe", c.message)],
                     prescription=_rec_steps(c), fix_order=1, layer=AWS_LAYER_SERVERLESS)


def _rule_serverless_unexplained(checks, context=None):
    if (context or {}).get("compute_type") != "serverless":
        return None
    if not (_tcp_failed(checks) or _has_status(_find(checks, "dns"), Status.FAIL)):
        return None
    pol, pe = _find(checks, "egress_policy"), _find(checks, "aws_ncc_pe")
    if _has_status(pol, Status.FAIL, Status.WARN) and not is_unverified_skip(pol):
        return None
    if _has_status(pe, Status.FAIL, Status.WARN):
        return None
    read = pol is not None and _has_status(pol, Status.PASS)
    probe_key = "tcp" if _tcp_failed(checks) else "dns"
    probe = _find(checks, probe_key)
    if not read:
        return Diagnosis(
            pattern_id="aws_serverless_account_unread",
            title="Serverless cannot reach this destination; the account layer was not read",
            severity=Severity.MEDIUM, confidence="medium",
            root_cause=(f"Measured from serverless: {probe.message}. Serverless egress does not use your VPC, so "
                        "what decides this is the Databricks account layer (the network policy's allow-list, "
                        "and the NCC for a private destination) or the destination's own firewall — and the "
                        "account layer was not read."),
            evidence=[(probe_key, probe.message)],
            prescription=["Re-run with a Databricks account id and an account-admin service principal so I can "
                          "read the network policy, or have an account admin check Account Console > Security > "
                          "Network policies for this workspace.",
                          "If the destination has a firewall, it must allow the Databricks serverless addresses "
                          "for your region (https://www.databricks.com/networking/v1/ip-ranges.json)."],
            fix_order=1, layer=AWS_LAYER_SERVERLESS)
    return Diagnosis(
        pattern_id="aws_serverless_target_firewall",
        title="The destination does not accept connections from serverless",
        severity=Severity.HIGH, confidence="medium",
        root_cause=(f"Measured from serverless: {probe.message}. The workspace's network policy allows this "
                    "destination, so the drop is at the destination: its firewall or security group does not "
                    "allow the Databricks serverless addresses."),
        evidence=[("egress_policy", pol.message)],
        prescription=["Allow the Databricks serverless egress addresses for your region on the destination's "
                      "firewall (published at https://www.databricks.com/networking/v1/ip-ranges.json; the old "
                      "static list was retired).",
                      "For a destination in your own VPC, reach it privately instead: an NLB-backed endpoint "
                      "service plus an NCC private endpoint rule."],
        fix_order=1, layer=AWS_LAYER_SERVERLESS)


def _rule_healthy(checks, context=None):
    dns, tcp = _find(checks, "dns"), _find(checks, "tcp")
    if not (_has_status(dns, Status.PASS, Status.WARN) and _has_status(tcp, Status.PASS)):
        return None
    if _has_status(_find(checks, "tls"), Status.FAIL, Status.ERROR):
        return None
    unread = [getattr(c, "check_name", k) for k, c in checks.items() if is_unverified_skip(c)]
    return Diagnosis(
        pattern_id="all_healthy", title="The path is open", severity=Severity.INFO, confidence="high",
        root_cause=("The name resolves and the connection completes from "
                    + ("serverless" if (context or {}).get("compute_type") == "serverless" else "the cluster")
                    + "." + (f" Not read, and therefore unverified: {', '.join(unread)}." if unread else "")),
        evidence=[("tcp", tcp.message)],
        prescription=["No network change is needed for this destination.",
                      "If the application still fails, the cause is above the network: credentials, the "
                      "database's own permissions, or the driver configuration."], fix_order=99, layer="")


def _rule_nothing_measured(checks, context=None):
    """No probe ran and nothing was read: the engine's "could not conclude" (INFO + low)."""
    # A probe row that exists only as "not measured" is not a measurement: a stopped cluster
    # left dns/tcp as skips, and the report then read "HEALTHY" with 0 of 16 checks run.
    classic = (context or {}).get("compute_type") == "classic"
    if any(not _has_status(c, Status.SKIP) for c in (checks or {}).values()):
        return _probes_not_run(checks, classic)
    return Diagnosis(
        pattern_id="aws_nothing_measured", title="Nothing was measured, so nothing is concluded",
        severity=Severity.INFO, confidence="low",
        root_cause=("No probe ran and no AWS configuration was read"
                    + (" — the probes need a running classic cluster inside your VPC, and none was given"
                       if classic else "") + ", so this report concludes nothing about the path."),
        prescription=(["Start a single-node classic cluster in the workspace, send its id, and re-run — the "
                       "probes then run inside your VPC."] if classic else [])
        + ["Answer `deep` with a read-only AWS credential to have the VPC configuration read as well."],
        fix_order=1, layer="")


def _probes_not_run(checks, classic):
    """Some configuration was read, but no probe measured the connection.

    Seen live: a cluster that had just turned RUNNING refused the probe commands (HTTP 500);
    two VPC rows read fine and the report said "HEALTHY" about a connection nobody tested.
    """
    probes = [_find(checks, k) for k in ("dns", "tcp")]
    if any(p is not None and not _has_status(p, Status.SKIP) for p in probes):
        return None
    if any(_has_status(c, Status.FAIL, Status.ERROR) for c in (checks or {}).values()):
        return None            # a red row speaks for itself
    why = next((p.message for p in probes if p is not None and p.message), "")
    return Diagnosis(
        pattern_id="aws_probes_not_run", title="The connection itself was not measured",
        severity=Severity.INFO, confidence="low",
        root_cause=("No probe measured whether the name resolves or the port answers"
                    + (f" ({why.split('. Running')[0].rstrip('.')})" if why else "")
                    + ". The VPC configuration that was read does not block it, but that is not the "
                    "same as the connection working, so this report does not say the path is open."),
        prescription=(["If the cluster has only just started, wait a minute and re-run: its command "
                       "endpoint takes a moment after RUNNING.",
                       "Otherwise check the cluster is RUNNING and that you can run a cell on it, then re-run."]
                      if classic else ["Re-run me; if the probes fail again, the dashboard shows why."]),
        fix_order=1, layer="")


AWS_CONNECTIVITY_RULES.extend([
    _rule_nothing_measured,
    _rule_dns, _rule_private_zone_override, _rule_sg, _rule_nacl, _rule_route, _rule_transit, _rule_egress, _rule_firewall,
    _rule_vpce, _rule_refused, _rule_tls, _rule_unexplained_timeout, _rule_serverless_policy,
    _rule_serverless_ncc, _rule_serverless_unexplained, _rule_healthy,
])

aws_rule_precedence({
    "aws_dns_vpc_misconfigured": 110, "aws_dns_custom_servers": 112, "aws_dns_forwarding_fails": 114,
    "aws_dns_name_unknown": 116, "aws_dns_private_zone_override": 118, "aws_route_drops": 120, "aws_transit_broken": 125,
    "aws_internet_egress_broken": 130, "aws_nacl_blocks": 140, "aws_sg_blocks": 150,
    "aws_firewall_blocks": 160, "aws_vpce_unusable": 170, "aws_target_refused": 180,
    "aws_tls_failure": 190, "aws_timeout_layers_unread": 200, "aws_timeout_beyond_vpc": 210,
    "aws_serverless_policy_blocks": 300, "aws_serverless_no_private_path": 310,
    "aws_serverless_target_firewall": 320, "aws_serverless_account_unread": 330,
})
