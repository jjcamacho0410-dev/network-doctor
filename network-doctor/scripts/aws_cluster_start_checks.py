"""Path C on AWS: a classic cluster in a customer-managed VPC that never reaches RUNNING.

The AWS counterpart of cluster_start_checks.py + orchestrator.diagnose_cluster_start.
The broken cluster cannot run probes, so this reads configuration only: the Databricks
account's record of the workspace network (which VPC, subnets and security groups it
uses, and Databricks' own validation of them), and the VPC itself through a read-only
AWS credential.

What a cluster needs to boot on AWS (docs.databricks.com/aws/en/security/network/
classic/customer-managed-vpc), in the order this checks it:

  * DNS resolution and DNS hostnames on the VPC.
  * At least two private subnets in different Availability Zones, netmask /17-/26,
    with free addresses.
  * A security group that allows all TCP and UDP to and from itself, and outbound TCP
    443, 3306, 8443-8451 (6666 with PrivateLink).
  * Network ACLs that do not deny that traffic (they are stateless).
  * A default route through a NAT gateway (or an equivalent appliance) to the internet,
    unless back-end PrivateLink and regional endpoints carry everything.
  * If back-end PrivateLink is configured: the registered REST API and SCC relay VPC
    endpoints, available, with private DNS, reachable from the workspace group.

An object that could not be read is never reported as absent, and no cause is named
from the error text alone.
"""

import re as _re
import time

from models import (CheckResult, DiagnosticReport, Diagnosis, Severity, Status,
                    SKIP_KIND_META, SKIP_NOT_APPLICABLE, SKIP_UNVERIFIED,
                    derive_overall_status, merge_gate_skips)
from aws_infra_checks import (aws_unread_row, firewall_domain_verdict, nacl_for_subnet,
                              nacl_verdict, _net)
from aws_correlation import (AWS_LAYER_CLASSIC, AWS_PATTERN_PRECEDENCE, aws_correlate,
                             aws_rule_precedence,
                             _find, _has_status, _meta)
from aws_api import AWS_ACCOUNT_HOST
from aws_launch_iam_checks import (IAM_ROW_KEYS, launch_iam_unread_rows,
                                   run_launch_iam_checks)

# ---------------------------------------------------------------------------
# The error text
# ---------------------------------------------------------------------------

# (code regex, signal). Order is irrelevant: the code that appears FIRST in the text is
# the one reported, because that is the termination reason Databricks printed.
_AWS_CODES = [
    (r"BOOTSTRAP_TIMEOUT(?:_DUE_TO_MISCONFIG|_CLOUD_PROVIDER_EXCEPTION)?", "bootstrap_timeout"),
    (r"NETWORK_CONFIGURATION_FAILURE", "network_configuration"),
    (r"NPIP_TUNNEL_SETUP_FAILURE", "tunnel_failure"),
    (r"NPIP_TUNNEL_TOKEN_FAILURE", "tunnel_failure"),
    (r"CONTROL_PLANE_REQUEST_FAILURE(?:_DUE_TO_MISCONFIG)?", "control_plane_unreachable"),
    (r"CONTROL_PLANE_CONNECTION_FAILURE(?:_DUE_TO_MISCONFIG)?", "control_plane_unreachable"),
    (r"INSTANCE_UNREACHABLE(?:_DUE_TO_MISCONFIG)?", "instance_unreachable"),
    (r"NETWORK_CHECK_CONTROL_PLANE_FAILURE(?:_DUE_TO_MISCONFIG)?", "control_plane_unreachable"),
    (r"NETWORK_CHECK_DNS_SERVER_FAILURE(?:_DUE_TO_MISCONFIG)?", "dns_failure"),
    (r"NETWORK_CHECK_STORAGE_FAILURE(?:_DUE_TO_MISCONFIG)?", "storage_unreachable"),
    (r"NETWORK_CHECK_METADATA_ENDPOINT_FAILURE(?:_DUE_TO_MISCONFIG)?", "metadata_unreachable"),
    (r"NETWORK_CHECK_NIC_FAILURE(?:_DUE_TO_MISCONFIG)?", "nic_failure"),
    (r"NETWORK_CHECK_MULTIPLE_COMPONENTS_FAILURE(?:_DUE_TO_MISCONFIG)?", "multiple_components"),
    (r"X_NHC_CONTROL_PLANE_\w+", "control_plane_unreachable"),
    (r"X_NHC_DNS_SERVER_UNREACHABLE", "dns_failure"),
    (r"X_NHC_STORAGE_\w+", "storage_unreachable"),
    (r"X_NHC_METADATA_ENDPOINT_UNREACHABLE", "metadata_unreachable"),
    (r"X_NHC_NIC_STATE_DOWN", "nic_failure"),
    (r"X_NHC_MULTIPLE_COMPONENTS_FAILURE", "multiple_components"),
    (r"X_NHC_\w+", "health_check"),
    (r"DNS_RESOLUTION_ERROR", "dns_failure"),
    (r"MTLS_PORT_CONNECTIVITY_FAILURE", "control_plane_unreachable"),
    (r"NETVISOR_SETUP_TIMEOUT", "network_configuration"),
    (r"AWS_INSUFFICIENT_FREE_ADDRESSES_IN_SUBNET_FAILURE", "subnet_exhausted"),
    (r"SUBNET_EXHAUSTED_FAILURE", "subnet_exhausted"),
    (r"SECURITY_DAEMON_REGISTRATION_EXCEPTION", "control_plane_unreachable"),
    (r"SELF_BOOTSTRAP_FAILURE", "bootstrap_timeout"),
    (r"COMMUNICATION_LOST", "instance_unreachable"),
    (r"DRIVER_UNREACHABLE", "instance_unreachable"),
    # Not a network problem. Recognised so the report can say so instead of hunting for
    # a security-group cause that is not there.
    (r"AWS_INSUFFICIENT_INSTANCE_CAPACITY_FAILURE", "not_network"),
    (r"CLOUD_PROVIDER_RESOURCE_STOCKOUT(?:_DUE_TO_MISCONFIG)?", "not_network"),
    (r"AWS_RESOURCE_QUOTA_EXCEEDED", "not_network"),
    (r"AWS_MAX_SPOT_INSTANCE_COUNT_EXCEEDED_FAILURE", "not_network"),
    (r"AWS_REQUEST_LIMIT_EXCEEDED", "not_network"),
    (r"AWS_AUTHORIZATION_FAILURE", "not_network"),
    (r"AWS_UNSUPPORTED_FAILURE", "not_network"),
    (r"AWS_INACCESSIBLE_KMS_KEY_FAILURE", "not_network"),
    (r"AWS_INVALID_KMS_KEY_STATE", "not_network"),
    (r"AWS_INSTANCE_PROFILE_UPDATE_FAILURE", "not_network"),
    (r"AWS_INVALID_KEY_PAIR", "not_network"),
    (r"INVALID_AWS_PARAMETER", "not_network"),
    (r"CLOUD_PROVIDER_LAUNCH_FAILURE", "cloud_provider"),
    # The same failures as Databricks prints them in prose, with EC2's own error code.
    (r"(?i:Cloud provider launch failure)", "cloud_provider"),
    (r"(?:Client\.)?UnauthorizedOperation", "not_network"),
]

_NOT_NETWORK_MEANING = {
    "AWS_INSUFFICIENT_INSTANCE_CAPACITY_FAILURE":
        "AWS had no capacity for the requested instance type in that Availability Zone",
    "CLOUD_PROVIDER_RESOURCE_STOCKOUT": "AWS had no capacity for the requested instance type",
    "AWS_RESOURCE_QUOTA_EXCEEDED": "an AWS service quota (for example vCPUs per instance family) was reached",
    "AWS_MAX_SPOT_INSTANCE_COUNT_EXCEEDED_FAILURE": "the AWS account's spot instance limit was reached",
    "AWS_REQUEST_LIMIT_EXCEEDED": "AWS throttled the API requests Databricks made to launch the instances",
    "AWS_AUTHORIZATION_FAILURE": ("the cross-account IAM role Databricks uses to launch instances "
                                  "is not allowed to perform a launch action"),
    "AWS_UNSUPPORTED_FAILURE": "AWS rejected the requested configuration as unsupported",
    "AWS_INACCESSIBLE_KMS_KEY_FAILURE": "the KMS key for the instance volumes could not be used",
    "AWS_INVALID_KMS_KEY_STATE": "the KMS key for the instance volumes is disabled or pending deletion",
    "AWS_INSTANCE_PROFILE_UPDATE_FAILURE": "the cluster's instance profile could not be attached",
    "AWS_INVALID_KEY_PAIR": "the configured SSH key pair is not valid",
    "INVALID_AWS_PARAMETER": "a launch parameter (instance type, AMI, subnet, zone) was rejected by AWS",
    "Client.UnauthorizedOperation": ("EC2 refused a launch call: the cross-account IAM role Databricks "
                                     "uses is not allowed an action it needs"),
    "UnauthorizedOperation": ("EC2 refused a launch call: the cross-account IAM role Databricks uses "
                              "is not allowed an action it needs"),
}


def parse_aws_cluster_error(text):
    """Recognise an AWS cluster-start failure in the customer's text.

    Returns {"is_cluster_start", "error_code", "signatures", "signals", "entities"}.
    `signals` holds the derived hints the rules use; it never names an AWS object.
    """
    from cluster_start_checks import parse_nhc_error
    t = text or ""
    found = []
    for pat, sig in _AWS_CODES:
        for m in _re.finditer(r"\b" + pat + r"\b", t):
            found.append((m.start(), m.group(0), sig))
    found.sort()
    codes, signals = [], {}
    for _pos, code, sig in found:
        if code not in codes:
            codes.append(code)
        signals[sig] = True
    nhc = parse_nhc_error(t)
    launch = [s for s in (nhc.get("launch_failure_signatures") or [])
              if s in ("CLUSTER_STUCK_PENDING", "CLUSTER_NEVER_STARTED", "UNEXPECTED_LAUNCH_FAILURE",
                       "SERVICE_FAULT", "X_UnexpectedLaunchFailure")]
    for s in launch:
        if s not in codes:
            codes.append(s)
    entities = [e for e in (nhc.get("entities") or []) if e.get("entity")]
    for e in entities:
        ent, outcome = str(e["entity"]).lower(), str(e.get("outcome") or "").lower()
        if outcome in ("dns_error", "dns_failure"):
            signals["dns_failure"] = True
        if "tunnel." in ent or ent.startswith("tunnel"):
            signals["tunnel_failure"] = True
        if ".s3." in ent or ent.startswith("s3.") or "amazonaws.com" in ent and "s3" in ent:
            signals["storage_unreachable"] = True
        if "cloud.databricks.com" in ent and not ent.startswith("tunnel"):
            signals["control_plane_unreachable"] = True
    if not codes and (nhc.get("is_nhc") and ("network health check" in t.lower()
                                             or "network configuration failure" in t.lower())):
        codes.append("NETWORK_HEALTH_CHECK")
        signals["health_check"] = True
    error_code = next((c for c in codes if not c.startswith("CLUSTER_")), codes[0] if codes else "")
    network_codes = [c for c in codes if not _is_not_network(c)]
    if signals.get("not_network") and network_codes and any(
            not _is_not_network(c) and not c.startswith("CLUSTER_") for c in codes):
        # Both kinds present: the network code is the one to chase, but keep the flag.
        error_code = next(c for c in codes if not _is_not_network(c) and not c.startswith("CLUSTER_"))
    if _signal_of(error_code) == "cloud_provider":
        # "Cloud provider launch failure" only wraps the AWS error; report the AWS code it carries.
        specific = [c for c in codes if c != error_code and not c.startswith("CLUSTER_")
                    and _signal_of(c) not in ("cloud_provider", "")]
        if specific:
            error_code = specific[0]
    return {"is_cluster_start": bool(codes), "error_code": error_code, "signatures": codes,
            "signals": signals, "entities": entities}


def _signal_of(code):
    return next((sig for pat, sig in _AWS_CODES if _re.fullmatch(pat, code or "")), "")


def _is_not_network(code):
    return any(_re.fullmatch(p, code) and s == "not_network" for p, s in _AWS_CODES)


def not_network_meaning(code):
    for k, v in _NOT_NETWORK_MEANING.items():
        if code.startswith(k):
            return v
    return ""


# ---------------------------------------------------------------------------
# The Databricks account's record of the workspace network
# ---------------------------------------------------------------------------

def get_aws_workspace_network(account_host, account_id, workspace_id, token):
    """The workspace's network objects, as the Databricks account API records them.

    Returns {"ok", "error", "kind", "workspace", "network_id", "network",
    "private_access", "endpoints", "region", "vpc_id", "subnet_ids",
    "security_group_ids", "vpc_status", "managed_vpc"}. `managed_vpc=True` means the
    workspace runs in a Databricks-managed VPC: the customer-VPC checks do not apply.
    """
    from serverless_ncc_checks import _account_get, account_api_url
    host = account_host or AWS_ACCOUNT_HOST
    out = {"ok": False, "error": "", "kind": "", "workspace": {}, "network_id": "", "network": {},
           "private_access": {}, "endpoints": {}, "region": "", "vpc_id": "", "subnet_ids": [],
           "security_group_ids": [], "vpc_status": "", "managed_vpc": False,
           "credentials": {}, "credentials_unread": ""}
    ws = _account_get(account_api_url(host, account_id, "workspaces", workspace_id), token)
    if not ws["ok"]:
        return dict(out, error=ws["error"], kind=ws.get("kind", "http"))
    w = ws["data"] or {}
    out.update(workspace=w, region=w.get("aws_region", ""), network_id=w.get("network_id", ""))
    cred_id = w.get("credentials_id", "")
    if cred_id:
        cr = _account_get(account_api_url(host, account_id, "credentials", cred_id), token)
        if cr["ok"]:
            sts_role = (((cr["data"] or {}).get("aws_credentials") or {}).get("sts_role") or {})
            out["credentials"] = {"credentials_id": cred_id,
                                  "credentials_name": (cr["data"] or {}).get("credentials_name", ""),
                                  "role_arn": sts_role.get("role_arn", ""),
                                  "external_id": sts_role.get("external_id", "")}
        else:
            out["credentials_unread"] = ("the Databricks account API did not return the workspace's "
                                         f"credential configuration ({str(cr.get('error', ''))[:120]})")
    else:
        out["credentials_unread"] = "the workspace record names no credential configuration"
    if not out["network_id"]:
        return dict(out, ok=True, managed_vpc=True)
    net = _account_get(account_api_url(host, account_id, "networks", out["network_id"]), token)
    if not net["ok"]:
        return dict(out, error=net["error"], kind=net.get("kind", "http"))
    n = net["data"] or {}
    out.update(network=n, vpc_id=n.get("vpc_id", ""), subnet_ids=list(n.get("subnet_ids") or []),
               security_group_ids=list(n.get("security_group_ids") or []),
               vpc_status=str(n.get("vpc_status", "")).upper())
    pas_id = w.get("private_access_settings_id", "")
    if pas_id:
        pas = _account_get(account_api_url(host, account_id, "private-access-settings", pas_id), token)
        out["private_access"] = pas["data"] if pas["ok"] else {"_unread": pas["error"]}
    ids = list(((n.get("vpc_endpoints") or {}).get("rest_api") or [])) + \
        list(((n.get("vpc_endpoints") or {}).get("dataplane_relay") or []))
    for rid in ids:
        reg = _account_get(account_api_url(host, account_id, "vpc-endpoints", rid), token)
        out["endpoints"][rid] = reg["data"] if reg["ok"] else {"_unread": reg["error"]}
    out["ok"] = True
    return out


def _backend_endpoint_ids(ws_net):
    ve = ((ws_net or {}).get("network") or {}).get("vpc_endpoints") or {}
    return list(ve.get("rest_api") or []), list(ve.get("dataplane_relay") or [])


# ---------------------------------------------------------------------------
# Individual checks
# ---------------------------------------------------------------------------

def check_workspace_network_object(ws_net):
    t0 = time.time()
    if ws_net.get("managed_vpc"):
        return CheckResult(
            "Workspace Network Configuration", "account", Status.SKIP,
            ("This workspace runs in a Databricks-managed VPC (it has no customer network "
             "configuration), so the customer-VPC checks below do not apply."),
            metadata={SKIP_KIND_META: SKIP_NOT_APPLICABLE, "managed_vpc": True})
    n = ws_net.get("network") or {}
    status = ws_net.get("vpc_status") or "UNKNOWN"
    errs = [f"{e.get('error_type', '')}: {e.get('error_message', '')}".strip(": ")
            for e in n.get("error_messages") or []]
    warns = [f"{w.get('warning_type', '')}: {w.get('warning_message', '')}".strip(": ")
             for w in n.get("warning_messages") or []]
    meta = {"network_id": ws_net.get("network_id"), "network_name": n.get("network_name", ""),
            "vpc_id": ws_net.get("vpc_id"), "subnet_ids": ws_net.get("subnet_ids"),
            "security_group_ids": ws_net.get("security_group_ids"), "vpc_status": status,
            "errors": errs, "warnings": warns}
    base = (f"Network configuration `{n.get('network_name') or ws_net.get('network_id')}`: VPC "
            f"{ws_net.get('vpc_id')}, subnets {', '.join(ws_net.get('subnet_ids') or []) or '(none)'}, "
            f"security groups {', '.join(ws_net.get('security_group_ids') or []) or '(none)'}; "
            f"Databricks validation status `{status}`")
    ms = (time.time() - t0) * 1000
    if status == "BROKEN":
        return CheckResult(
            "Workspace Network Configuration", "account", Status.FAIL,
            base + ". Databricks itself reports this network configuration as BROKEN"
            + (": " + "; ".join(errs) if errs else "") + ".",
            duration_ms=ms, metadata=meta,
            recommendation=("Fix what Databricks reports above in AWS (each message names the "
                            "object), then re-validate: Account Console > Cloud resources > "
                            "Network > your configuration. A network configuration cannot be "
                            "edited; if an id in it is wrong, create a new one and update the "
                            "workspace to use it."))
    if status == "WARNED" or warns:
        return CheckResult("Workspace Network Configuration", "account", Status.WARN,
                           base + (". Databricks warnings: " + "; ".join(warns) if warns else "") + ".",
                           duration_ms=ms, metadata=meta)
    return CheckResult("Workspace Network Configuration", "account", Status.PASS, base + ".",
                       duration_ms=ms, metadata=meta)


def check_vpc_dns_attributes(checker):
    t0 = time.time()
    attrs = {}
    for attr, key in (("enableDnsSupport", "EnableDnsSupport"),
                      ("enableDnsHostnames", "EnableDnsHostnames")):
        got = checker.api.call("ec2", "describe_vpc_attribute", VpcId=checker.vpc_id, Attribute=attr)
        if not got["ok"]:
            return aws_unread_row("VPC DNS Settings", checker.vpc_id, got,
                                  f"the DNS settings of {checker.vpc_id}")
        attrs[attr] = bool(((got["data"] or {}).get(key) or {}).get("Value"))
    off = [a for a, v in attrs.items() if not v]
    meta = {"dns_support": attrs["enableDnsSupport"], "dns_hostnames": attrs["enableDnsHostnames"],
            "off": off}
    ms = (time.time() - t0) * 1000
    if not off:
        return CheckResult("VPC DNS Settings", checker.vpc_id, Status.PASS,
                           f"DNS resolution and DNS hostnames are both on for {checker.vpc_id}.",
                           duration_ms=ms, metadata=meta)
    label = {"enableDnsSupport": "DNS resolution", "enableDnsHostnames": "DNS hostnames"}
    fixes = [f"aws ec2 modify-vpc-attribute --vpc-id {checker.vpc_id} --{_kebab(a)} "
             f"'{{\"Value\":true}}' --region {checker.api.region}" for a in off]
    return CheckResult(
        "VPC DNS Settings", checker.vpc_id, Status.FAIL,
        (f"{' and '.join(label[a] for a in off)} {'is' if len(off) == 1 else 'are'} turned OFF on "
         f"{checker.vpc_id}. Databricks requires both on; "
         + ("without DNS resolution the nodes cannot resolve the control plane at all."
            if "enableDnsSupport" in off else
            "without DNS hostnames the nodes get no private DNS names, which the cluster's own "
            "node-to-node addressing relies on.")),
        duration_ms=ms, metadata=meta, recommendation="\n".join(fixes))


def _kebab(attr):
    return {"enableDnsSupport": "enable-dns-support",
            "enableDnsHostnames": "enable-dns-hostnames"}[attr]


_LOW_FREE_IPS = 16


def check_workspace_subnets(checker):
    t0 = time.time()
    got = checker.subnets()
    if not got["ok"]:
        return aws_unread_row("Workspace Subnets", checker.vpc_id, got, "the VPC's subnets")
    smap = {s.get("SubnetId"): s for s in got["data"]}
    ids = list(checker.subnet_ids)
    if not ids:
        # Found by VPC id with no Databricks instance running: the workspace's subnets
        # cannot be told apart from the VPC's others. Unknown, not "zero subnets".
        return CheckResult(
            "Workspace Subnets", checker.vpc_id, Status.SKIP,
            ("Not checked — I could not tell which of the VPC's subnets the workspace uses (no "
             "Databricks instance is running in it, and the workspace's network configuration was "
             "not read). Give me the Databricks account id so I can read it, and re-run."),
            metadata={SKIP_KIND_META: SKIP_UNVERIFIED, "vpc_subnets": sorted(smap)})
    missing = [s for s in ids if s not in smap]
    subs = [smap[s] for s in ids if s in smap]
    zones = sorted({s.get("AvailabilityZone") for s in subs})
    problems, warns = [], []
    if missing:
        problems.append(f"subnet(s) {', '.join(missing)} named in the network configuration do not "
                        f"exist in {checker.vpc_id}")
    if len(subs) < 2:
        problems.append(f"only {len(subs)} usable subnet(s); Databricks needs at least two, each in "
                        "a different Availability Zone")
    elif len(zones) < 2:
        problems.append(f"all workspace subnets are in one Availability Zone ({zones[0]}); they must "
                        "be in different zones")
    free = {}
    for s in subs:
        n = _net(s.get("CidrBlock"))
        if n is not None and not (17 <= n.prefixlen <= 26):
            problems.append(f"subnet {s.get('SubnetId')} is a /{n.prefixlen}; Databricks requires a "
                            "netmask between /17 and /26")
        cnt = int(s.get("AvailableIpAddressCount") or 0)
        free[s.get("SubnetId")] = cnt
        if cnt == 0:
            problems.append(f"subnet {s.get('SubnetId')} has NO free IP addresses left")
        elif cnt < _LOW_FREE_IPS:
            warns.append(f"subnet {s.get('SubnetId')} has only {cnt} free IP addresses")
        if s.get("MapPublicIpOnLaunch"):
            warns.append(f"subnet {s.get('SubnetId')} assigns public IPs on launch; workspace "
                         "subnets must be private")
    meta = {"subnets": [{"id": s.get("SubnetId"), "az": s.get("AvailabilityZone"),
                         "cidr": s.get("CidrBlock"), "free_ips": free.get(s.get("SubnetId"))}
                        for s in subs],
            "zones": zones, "missing": missing, "exhausted": [k for k, v in free.items() if v == 0],
            "low": [k for k, v in free.items() if 0 < v < _LOW_FREE_IPS]}
    ms = (time.time() - t0) * 1000
    desc = ", ".join(f"{s.get('SubnetId')} ({s.get('AvailabilityZone')}, {s.get('CidrBlock')}, "
                     f"{free.get(s.get('SubnetId'))} free)" for s in subs)
    if problems:
        return CheckResult(
            "Workspace Subnets", checker.vpc_id, Status.FAIL,
            "Workspace subnets: " + (desc or "(none)") + ". Problem: " + "; ".join(problems) + ".",
            duration_ms=ms, metadata=meta,
            recommendation=("Give the workspace at least two private subnets in different "
                            "Availability Zones, each /17-/26 with free addresses. A network "
                            "configuration cannot be edited: create new subnets, create a new "
                            "network configuration that names them (Account Console > Cloud "
                            "resources > Network), and update the workspace to use it."))
    return CheckResult(
        "Workspace Subnets", checker.vpc_id, Status.WARN if warns else Status.PASS,
        "Workspace subnets: " + desc + "." + (" Note: " + "; ".join(warns) + "." if warns else ""),
        duration_ms=ms, metadata=meta,
        recommendation=("A subnet that runs out of addresses stops new nodes from launching; "
                        "terminate idle clusters or move the workspace to larger subnets."
                        if meta["low"] else ""))


# The required egress. (label, ports, severity) — `critical` rules are ones without
# which the node cannot talk to the control plane at all.
_REQUIRED_EGRESS = [
    ("HTTPS to Databricks, S3 and other AWS services", (443, 443), "critical"),
    ("the compute-to-control-plane API", (8443, 8445), "critical"),
    ("the legacy Hive metastore", (3306, 3306), "warn"),
    ("ports Databricks reserves for future use", (8446, 8451), "warn"),
]
_PUBLIC_SAMPLE = "52.95.110.1"     # an address in 0.0.0.0/0 and nowhere narrower


def _covers_all(perm):
    return str(perm.get("IpProtocol")) == "-1"


def _perm_ports(perm):
    if _covers_all(perm):
        return 0, 65535
    f, t = perm.get("FromPort"), perm.get("ToPort")
    if f is None:
        return 0, 65535
    return int(f), int(t)


def _sg_port_coverage(sgs, lo, hi, direction="egress", own_groups=()):
    """'any' (0.0.0.0/0), 'narrow' (some CIDR / prefix list / group) or 'none'.

    A rule that only points back at the workspace's own group is node-to-node traffic,
    not a path to the control plane, so it covers nothing here. A rule to ANOTHER group
    (a PrivateLink endpoint's, say) is a legitimate but narrow destination.
    """
    key = "IpPermissionsEgress" if direction == "egress" else "IpPermissions"
    best = "none"
    for g in sgs:
        for p in g.get(key) or []:
            if str(p.get("IpProtocol")).lower() not in ("-1", "tcp", "6"):
                continue
            f, t = _perm_ports(p)
            if not (f <= lo and hi <= t):
                continue
            if any(r.get("CidrIp") == "0.0.0.0/0" for r in p.get("IpRanges") or []):
                return "any"
            others = [x for x in p.get("UserIdGroupPairs") or []
                      if x.get("GroupId") not in set(own_groups)]
            if p.get("IpRanges") or p.get("PrefixListIds") or others:
                best = "narrow"
    return best


def _sg_self_reference(sgs, group_ids, direction):
    """Does some group allow all TCP and all UDP to/from a workspace group?"""
    key = "IpPermissionsEgress" if direction == "egress" else "IpPermissions"
    tcp = udp = False
    for g in sgs:
        for p in g.get(key) or []:
            refs = {x.get("GroupId") for x in p.get("UserIdGroupPairs") or []}
            if not refs & set(group_ids):
                continue
            proto = str(p.get("IpProtocol")).lower()
            f, t = _perm_ports(p)
            full = f <= 0 and t >= 65535
            if proto == "-1":
                return True
            if proto in ("tcp", "6") and full:
                tcp = True
            if proto in ("udp", "17") and full:
                udp = True
    return tcp and udp


def check_required_security_group_rules(checker, privatelink=False, custom_dns=False):
    t0 = time.time()
    target = ", ".join(checker.security_group_ids) or checker.vpc_id
    if not checker.security_group_ids:
        return CheckResult("Workspace Security Group Rules", target, Status.SKIP,
                           "Not checked — the workspace's security group is not known.",
                           metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    got = checker.security_groups()
    if not got["ok"]:
        return aws_unread_row("Workspace Security Group Rules", target, got, "the security groups")
    sgs, gids = got["data"], checker.security_group_ids
    missing, narrow = [], []
    if not _sg_self_reference(sgs, gids, "egress"):
        missing.append(("all TCP and UDP to the workspace security group itself (node-to-node)",
                        "critical", "egress-self"))
    if not _sg_self_reference(sgs, gids, "ingress"):
        missing.append(("all TCP and UDP from the workspace security group itself (node-to-node)",
                        "critical", "ingress-self"))
    required = list(_REQUIRED_EGRESS)
    if privatelink:
        required.append(("the secure cluster connectivity relay over PrivateLink", (6666, 6666),
                         "critical"))
    if custom_dns:
        required.append(("DNS to your custom DNS servers", (53, 53), "warn"))
    for label, (lo, hi), sev in required:
        cov = _sg_port_coverage(sgs, lo, hi, own_groups=gids)
        ports = f"{lo}" if lo == hi else f"{lo}-{hi}"
        if cov == "none":
            missing.append((f"outbound TCP {ports} ({label})", sev, ports))
        elif cov == "narrow":
            narrow.append(f"TCP {ports} is allowed only to specific destinations")
    crit = [m for m in missing if m[1] == "critical"]
    meta = {"security_group_ids": gids, "missing": [m[0] for m in missing],
            "missing_critical": [m[0] for m in crit], "missing_ports": [m[2] for m in missing],
            "narrow": narrow, "privatelink": privatelink}
    ms = (time.time() - t0) * 1000
    g0 = gids[0]
    if missing:
        fixes = []
        for _label, _sev, p in missing:
            if p == "egress-self":
                fixes.append(f"aws ec2 authorize-security-group-egress --group-id {g0} --ip-permissions "
                             f"IpProtocol=-1,UserIdGroupPairs='[{{GroupId={g0}}}]' --region {checker.api.region}")
            elif p == "ingress-self":
                fixes.append(f"aws ec2 authorize-security-group-ingress --group-id {g0} --ip-permissions "
                             f"IpProtocol=-1,UserIdGroupPairs='[{{GroupId={g0}}}]' --region {checker.api.region}")
            else:
                lo, _, hi = p.partition("-")
                fixes.append(f"aws ec2 authorize-security-group-egress --group-id {g0} --ip-permissions "
                             f"IpProtocol=tcp,FromPort={lo},ToPort={hi or lo},IpRanges='[{{CidrIp=0.0.0.0/0}}]' "
                             f"--region {checker.api.region}")
        return CheckResult(
            "Workspace Security Group Rules", target, Status.FAIL if crit else Status.WARN,
            (f"Security group(s) {', '.join(gids)} are missing rule(s) Databricks requires: "
             + "; ".join(m[0] for m in missing) + "."
             + (" Without the first of these a node cannot reach the control plane or its peers, "
                "so the cluster cannot start." if crit else "")),
            duration_ms=ms, metadata=meta, recommendation="\n".join(fixes))
    return CheckResult(
        "Workspace Security Group Rules", target, Status.WARN if narrow else Status.PASS,
        ("Security group(s) " + ", ".join(gids) + " carry every rule Databricks requires"
         + ("; note: " + "; ".join(narrow) + " — confirm those destinations include the Databricks "
            "control plane and S3 for your region" if narrow else "") + "."),
        duration_ms=ms, metadata=meta)


def check_required_nacl_rules(checker, privatelink=False):
    t0 = time.time()
    got = checker.nacls()
    if not got["ok"]:
        return aws_unread_row("Workspace Network ACLs", checker.vpc_id, got, "the network ACLs")
    vpc = checker.vpc()
    vpc_cidr = (vpc.get("data") or {}).get("CidrBlock") if vpc.get("ok") else ""
    inside = ""
    n = _net(vpc_cidr)
    if n is not None:
        inside = str(n.network_address + 10)
    ports = [443, 3306, 8443, 8444, 8445] + ([6666] if privatelink else [])
    blocked = []
    if not checker.subnet_ids:
        return CheckResult(
            "Workspace Network ACLs", checker.vpc_id, Status.SKIP,
            "Not checked — which subnets the workspace uses is unknown, so I cannot tell which "
            "network ACLs apply.", metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    for sid in checker.subnet_ids:
        acl = nacl_for_subnet(got["data"], sid)
        if not acl:
            continue
        aid, entries = acl.get("NetworkAclId"), acl.get("Entries")
        for p in ports:
            v = nacl_verdict(entries, _PUBLIC_SAMPLE, p, egress=True)
            if not v["allowed"]:
                blocked.append((sid, aid, f"outbound TCP {p} to 0.0.0.0/0", v["rule_number"]))
        back = nacl_verdict(entries, _PUBLIC_SAMPLE, (1024, 65535), egress=False)
        if not back["allowed"]:
            blocked.append((sid, aid, "inbound return traffic (TCP 1024-65535) from 0.0.0.0/0",
                            back["rule_number"]))
        if inside:
            for egress in (True, False):
                v = nacl_verdict(entries, inside, 8080, egress=egress)
                if not v["allowed"]:
                    blocked.append((sid, aid, ("outbound" if egress else "inbound")
                                    + f" traffic within the VPC ({vpc_cidr})", v["rule_number"]))
    meta = {"blocked": [{"subnet": b[0], "acl": b[1], "what": b[2], "rule_number": b[3]}
                        for b in blocked], "vpc_cidr": vpc_cidr}
    ms = (time.time() - t0) * 1000
    if not blocked:
        return CheckResult("Workspace Network ACLs", checker.vpc_id, Status.PASS,
                           "The network ACLs on the workspace subnets allow the traffic Databricks "
                           "requires, in both directions.", duration_ms=ms, metadata=meta)
    first = blocked[0]
    rule = (f"rule {first[3]}" if first[3] is not None and first[3] < 32767
            else "the default deny")
    return CheckResult(
        "Workspace Network ACLs", checker.vpc_id, Status.FAIL,
        (f"Network ACL {first[1]} on subnet {first[0]} denies {first[2]} ({rule})"
         + (f", and {len(blocked) - 1} more required flow(s)" if len(blocked) > 1 else "")
         + ". Network ACLs are stateless and Databricks requires them not to deny this traffic."),
        duration_ms=ms, metadata=meta,
        recommendation=(f"In network ACL {first[1]}, allow — with rule numbers LOWER than any deny that "
                        "covers them — exactly the flows listed as denied above: outbound all traffic "
                        "to the VPC CIDR and TCP 443, 3306, 8443-8445" + (", 6666" if privatelink else "")
                        + " to 0.0.0.0/0, and inbound all traffic from the VPC CIDR plus TCP 1024-65535 "
                        "from 0.0.0.0/0 for the replies. (Databricks' customer-managed VPC guide asks "
                        "that these ACLs not deny any of this traffic.)"))


def check_cluster_egress(checker, backend_pl_ok=False):
    """The default route, wrapped so its verdict is phrased for a cluster start."""
    r = checker.check_subnet_egress()
    md = dict(r.metadata or {}, backend_privatelink=backend_pl_ok)
    r.metadata = md
    r.check_name = "Workspace Subnet Egress"
    if r.status == Status.FAIL and backend_pl_ok:
        r.status = Status.WARN
        r.message += (" Back-end PrivateLink carries the control-plane traffic, so this matters "
                      "only if the cluster also needs the internet (libraries, external data) or "
                      "S3/STS/Kinesis have no VPC endpoint.")
    return r


def check_regional_endpoints(checker, egress_check=None):
    """S3 / STS / Kinesis VPC endpoints: recommended, and required when egress is broken."""
    t0 = time.time()
    region = checker.api.region
    rows, broken, absent = [], [], []
    for short in ("s3", "sts", "kinesis"):
        host = f"{short}.{region}.amazonaws.com"
        r = checker.check_vpc_endpoints(host)
        if r.status == Status.SKIP and (r.metadata or {}).get(SKIP_KIND_META) == SKIP_UNVERIFIED:
            return aws_unread_row("Regional VPC Endpoints (S3 / STS / Kinesis)", checker.vpc_id,
                                  {"kind": r.metadata.get("aws_unread"),
                                   "error": r.metadata.get("aws_error")}, "the VPC endpoints")
        rows.append({"service": short, "status": r.status.value,
                     "endpoints": [e.get("id") for e in (r.metadata or {}).get("endpoints") or []]})
        if r.status == Status.FAIL:
            broken.append((short, r))
        elif not (r.metadata or {}).get("has_endpoint"):
            absent.append(short)
    egress_ok = egress_check is None or egress_check.status == Status.PASS
    meta = {"services": rows, "broken": [b[0] for b in broken], "absent": absent,
            "egress_ok": egress_ok}
    ms = (time.time() - t0) * 1000
    if broken:
        return CheckResult(
            "Regional VPC Endpoints (S3 / STS / Kinesis)", checker.vpc_id, Status.FAIL,
            "; ".join(f"{s.upper()}: {r.message}" for s, r in broken), duration_ms=ms, metadata=meta,
            recommendation="\n".join(r.recommendation for _s, r in broken if r.recommendation))
    if absent and not egress_ok:
        return CheckResult(
            "Regional VPC Endpoints (S3 / STS / Kinesis)", checker.vpc_id, Status.WARN,
            (f"No VPC endpoint for {', '.join(a.upper() for a in absent)} and the subnets' internet "
             "egress is not working (see the egress row), so the nodes have no path to "
             f"{' / '.join(absent)} at all."),
            duration_ms=ms, metadata=meta,
            recommendation=("Fix the internet egress, or add the endpoints: an S3 gateway endpoint "
                            "on the workspace route tables, and STS / Kinesis interface endpoints "
                            "in the workspace subnets with private DNS on."))
    return CheckResult(
        "Regional VPC Endpoints (S3 / STS / Kinesis)", checker.vpc_id, Status.PASS,
        ("VPC endpoints present: " + (", ".join(r["service"].upper() for r in rows
                                                if r["service"] not in absent) or "none")
         + (f". {', '.join(a.upper() for a in absent)} go over the NAT gateway instead (Databricks "
            "recommends an endpoint for each; it is not required while internet egress works)"
            if absent else "") + "."),
        duration_ms=ms, metadata=meta)


def check_backend_privatelink(checker, ws_net):
    t0 = time.time()
    rest_ids, relay_ids = _backend_endpoint_ids(ws_net)
    pas = (ws_net or {}).get("private_access") or {}
    if not rest_ids and not relay_ids:
        if pas and pas.get("public_access_enabled") is False:
            return CheckResult(
                "Back-end PrivateLink", "account", Status.FAIL,
                ("The workspace's private access settings block public access "
                 "(public_access_enabled=false), but its network configuration registers no "
                 "back-end VPC endpoints, so the cluster has no private path to the control plane."),
                metadata={"configured": False, "public_access_enabled": False},
                recommendation=("Register the workspace (REST API) and secure cluster connectivity "
                                "relay VPC endpoints and add them to a new network configuration, "
                                "or allow public access in the private access settings."))
        return _skip_na("Back-end PrivateLink", "account",
                        "Back-end PrivateLink is not configured for this workspace (no VPC endpoints "
                        "in its network configuration); the cluster reaches the control plane over "
                        "the internet path checked above.", configured=False)
    regs = (ws_net or {}).get("endpoints") or {}
    aws_ids, problems, unread = {}, [], []
    for use, ids in (("REST API (workspace)", rest_ids), ("SCC relay", relay_ids)):
        if not ids:
            problems.append(f"no {use} endpoint is registered in the network configuration")
        for rid in ids:
            reg = regs.get(rid) or {}
            if reg.get("_unread"):
                unread.append(f"registration {rid} ({reg['_unread'][:80]})")
                continue
            if reg.get("state") and str(reg["state"]).lower() not in ("available",):
                problems.append(f"{use} endpoint registration {rid} is `{reg['state']}`")
            if reg.get("aws_vpc_endpoint_id"):
                aws_ids[reg["aws_vpc_endpoint_id"]] = use
    if not aws_ids and unread:
        return CheckResult("Back-end PrivateLink", "account", Status.SKIP,
                           "Not read — the VPC endpoint registrations could not be read: "
                           + "; ".join(unread) + ".",
                           metadata={SKIP_KIND_META: SKIP_UNVERIFIED, "configured": True})
    eps = checker.endpoints()
    if not eps["ok"]:
        return aws_unread_row("Back-end PrivateLink", checker.vpc_id, eps, "the VPC endpoints")
    by_id = {e.get("VpcEndpointId"): e for e in eps["data"]}
    sg_ids = set()
    for vid, use in aws_ids.items():
        e = by_id.get(vid)
        if not e:
            problems.append(f"{use} endpoint {vid} is not in workspace VPC {checker.vpc_id}")
            continue
        if str(e.get("State", "")).lower() != "available":
            problems.append(f"{use} endpoint {vid} is `{e.get('State')}`, not available")
        if not e.get("PrivateDnsEnabled"):
            problems.append(f"{use} endpoint {vid} has private DNS names OFF, so the workspace "
                            "hostnames still resolve to public addresses")
        sg_ids.update(g.get("GroupId") for g in e.get("Groups") or [])
    if sg_ids:
        from aws_infra_checks import sg_ingress_verdict
        sgs = checker.api.collect("ec2", "describe_security_groups", "SecurityGroups",
                                  GroupIds=sorted(sg_ids))
        if sgs["ok"]:
            for port in (443, 6666, 8443):
                v = sg_ingress_verdict(sgs["data"], "", port,
                                       source_group_ids=checker.security_group_ids)
                if v["allowed"] is False:
                    problems.append(f"the endpoint security group(s) {', '.join(sorted(sg_ids))} do "
                                    f"not allow inbound TCP {port} from the workspace security group")
    meta = {"configured": True, "rest_api": rest_ids, "dataplane_relay": relay_ids,
            "aws_endpoints": aws_ids, "problems": problems, "unread": unread,
            "public_access_enabled": pas.get("public_access_enabled")}
    ms = (time.time() - t0) * 1000
    if problems:
        return CheckResult(
            "Back-end PrivateLink", checker.vpc_id, Status.FAIL,
            "Back-end PrivateLink is configured but not usable: " + "; ".join(problems) + ".",
            duration_ms=ms, metadata=meta,
            recommendation=("For each endpoint named above: it must be in the workspace VPC, "
                            "`available`, with 'Enable private DNS name' on, and its security group "
                            "must allow inbound TCP 443, 6666 and 8443-8451 from the workspace "
                            "security group. A registration cannot be updated; register a "
                            "replacement endpoint if the AWS endpoint itself changed."))
    return CheckResult(
        "Back-end PrivateLink", checker.vpc_id, Status.WARN if unread else Status.PASS,
        ("Back-end PrivateLink endpoints " + ", ".join(sorted(aws_ids)) + " are available with "
         "private DNS on" + ("; not read: " + "; ".join(unread) if unread else "") + "."),
        duration_ms=ms, metadata=meta)


def databricks_egress_hosts(region, workspace_host=""):
    """The names a booting cluster must reach, for a firewall allow-list check."""
    relay = ("tunnel.cloud.databricks.com" if region in ("us-west-1", "us-west-2")
             else f"tunnel.{region}.cloud.databricks.com")
    hosts = [(workspace_host or "your-workspace.cloud.databricks.com", "the workspace / control plane"),
             (relay, "the secure cluster connectivity relay"),
             (f"s3.{region}.amazonaws.com", "S3 (root storage and runtime artifacts)"),
             (f"sts.{region}.amazonaws.com", "STS"),
             (f"kinesis.{region}.amazonaws.com", "Kinesis (logs and usage)")]
    return hosts


def check_egress_firewall_for_bootstrap(checker, egress_check, workspace_host="",
                                        endpoint_check=None, backend_pl_ok=False):
    t0 = time.time()
    parent = getattr(egress_check, "metadata", None) or {}
    if egress_check is None or parent.get(SKIP_KIND_META) == SKIP_UNVERIFIED:
        return CheckResult("Egress Network Firewall", checker.vpc_id, Status.SKIP,
                           "Not checked — the subnets' egress route was not read, so whether a firewall "
                           "is on the path is unknown.", metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    fw = parent.get("firewall") or {}
    if fw.get("unread"):
        return aws_unread_row("Egress Network Firewall", checker.vpc_id,
                              {"kind": fw.get("kind"), "error": fw.get("unread")}, "the network firewalls")
    if not fw.get("arn"):
        return _skip_na("Egress Network Firewall", checker.vpc_id,
                        "No AWS Network Firewall is on the workspace subnets' egress path.")
    pol = checker.api.call("network-firewall", "describe_firewall_policy",
                           FirewallPolicyArn=fw.get("policy_arn"))
    if not pol["ok"]:
        return aws_unread_row("Egress Network Firewall", checker.vpc_id, pol,
                              f"the policy of firewall {fw.get('name')}")
    policy = (pol["data"] or {}).get("FirewallPolicy") or {}
    groups = {}
    for ref in policy.get("StatefulRuleGroupReferences") or []:
        arn = ref.get("ResourceArn", "")
        g = checker.api.call("network-firewall", "describe_rule_group", RuleGroupArn=arn)
        if not g["ok"]:
            return aws_unread_row("Egress Network Firewall", checker.vpc_id, g,
                                  f"rule group {arn.split('/')[-1]}")
        groups[arn.split("/")[-1]] = (g["data"] or {}).get("RuleGroup") or {}
    via_endpoint = set()
    for s in ((getattr(endpoint_check, "metadata", None) or {}).get("services") or []):
        if s.get("endpoints") and s.get("status") == "pass":
            via_endpoint.add(s["service"])
    denied, unknown, checked = [], [], []
    for host, what in databricks_egress_hosts(checker.api.region, workspace_host):
        short = host.split(".")[0]
        if short in via_endpoint or (backend_pl_ok and "databricks.com" in host):
            continue
        v = firewall_domain_verdict(policy, groups, host)
        checked.append(host)
        if v["verdict"] in ("denied", "not_listed"):
            denied.append((host, what, v))
        elif v["verdict"] == "unknown":
            unknown.append((host, what, v))
    meta = {"firewall": fw, "denied": [d[0] for d in denied], "unknown": [u[0] for u in unknown],
            "checked": checked, "rule_groups": sorted(groups)}
    ms = (time.time() - t0) * 1000
    name = fw.get("name") or "the network firewall"
    if denied:
        return CheckResult(
            "Egress Network Firewall", checker.vpc_id, Status.FAIL,
            (f"Firewall `{name}` is on the workspace subnets' egress path and does not let through "
             + "; ".join(f"`{h}` ({w}): {v['why']}" for h, w, v in denied) + "."),
            duration_ms=ms, metadata=meta,
            recommendation=(f"Add these to an ALLOWLIST domain list of firewall `{name}` (target "
                            "types TLS_SNI and HTTP_HOST): " + ", ".join(
                                "`.cloud.databricks.com`" if "databricks.com" in h else f"`{h}`"
                                for h, _w, _v in denied)
                            + ". The full per-region list is at docs.databricks.com/aws/en/resources/"
                              "ip-domain-region."))
    if unknown:
        return CheckResult(
            "Egress Network Firewall", checker.vpc_id, Status.WARN,
            (f"Firewall `{name}` is on the egress path; whether it lets "
             + ", ".join(f"`{h}`" for h, _w, _v in unknown) + f" through is undecided: {unknown[0][2]['why']}."),
            duration_ms=ms, metadata=meta)
    return CheckResult("Egress Network Firewall", checker.vpc_id, Status.PASS,
                       f"Firewall `{name}` lets every Databricks destination it carries through "
                       f"({', '.join(checked) or 'none — all go through endpoints'}).",
                       duration_ms=ms, metadata=meta)


def _skip_na(name, target, message, **meta):
    return CheckResult(name, target, Status.SKIP, message,
                       metadata=dict(meta, **{SKIP_KIND_META: SKIP_NOT_APPLICABLE}))


# ---------------------------------------------------------------------------
# Rows and rules
# ---------------------------------------------------------------------------

AWS_CLUSTER_START_ROWS = (
    ("aws_ws_network", "Workspace Network Configuration"),
    ("aws_vpc_dns", "VPC DNS Settings"),
    ("aws_subnets", "Workspace Subnets"),
    ("aws_sg_rules", "Workspace Security Group Rules"),
    ("aws_nacl_rules", "Workspace Network ACLs"),
    ("aws_subnet_egress", "Workspace Subnet Egress"),
    ("aws_regional_endpoints", "Regional VPC Endpoints (S3 / STS / Kinesis)"),
    ("aws_backend_privatelink", "Back-end PrivateLink"),
    ("aws_egress_firewall", "Egress Network Firewall"),
)


def _parse(checks):
    return ((getattr(_find(checks, "cluster_error_parse"), "metadata", None)) or {})


def _sig(checks, name):
    return bool((_parse(checks).get("signals") or {}).get(name))


def _diag(pid, title, sev, root, evidence, steps, confidence="high", needs_confirmation=False,
          follow_up=None, layer=AWS_LAYER_CLASSIC):
    return Diagnosis(pattern_id=pid, title=title, severity=sev, confidence=confidence,
                     root_cause=root, evidence=evidence, prescription=steps,
                     follow_up_questions=list(follow_up or []), fix_order=1,
                     needs_confirmation=needs_confirmation, layer=layer)


def _steps(check):
    rec = (getattr(check, "recommendation", "") or "").strip()
    return [x for x in rec.split("\n") if x.strip()]


# Termination codes whose cause is an IAM object this run reads.
_IAM_CODES = ("AWS_AUTHORIZATION_FAILURE", "AWS_INSTANCE_PROFILE_UPDATE_FAILURE", "UnauthorizedOperation",
              "Client.UnauthorizedOperation")


def _iam_failures(checks):
    return [k for k in IAM_ROW_KEYS if _has_status(_find(checks, k), Status.FAIL)]


def _launched(checks):
    """True / False / None: did EC2 launch an instance for this start?"""
    return _meta(_find(checks, "aws_instance_launch"), "launched", None)


def _rule_not_network(checks):
    p = _parse(checks)
    codes = [c for c in p.get("signatures") or [] if _is_not_network(c)]
    if not codes:
        return None
    if _iam_failures(checks) and any(codes[0].startswith(c) for c in _IAM_CODES):
        return None                  # _rule_launch_iam names the exact object
    meaning = not_network_meaning(codes[0])
    iam_note = ""
    if any(codes[0].startswith(c) for c in _IAM_CODES):
        clean = [k for k in IAM_ROW_KEYS if _has_status(_find(checks, k), Status.PASS)]
        if "aws_xacct_perms" in clean:
            iam_note = (" The cross-account role's own policies allow every documented action, so the "
                        "refusal most likely comes from an AWS Organizations SCP (which must allow "
                        "sts:AssumeRole and the EC2 launch actions) or a condition this run cannot "
                        "decide.")
    d = _diag(
        "aws_cs_not_network", "The cluster failed for an AWS capacity / quota / permission reason",
        Severity.HIGH,
        (f"The termination reason is {codes[0]}: {meaning or 'an AWS-side launch error'}. That is "
         "not a network problem — changing security groups, routes or endpoints would not fix it."),
        [("cluster_error_parse", f"termination code {codes[0]}")],
        {"AWS_INSUFFICIENT_INSTANCE_CAPACITY_FAILURE": [
            "Retry later, choose another instance type, or let the cluster use other Availability "
            "Zones (cluster > Advanced > Instances > Availability zone: auto).",
            "Use a fleet instance type, which can draw on several instance types."],
         "AWS_RESOURCE_QUOTA_EXCEEDED": [
            "Request a higher quota for the instance family in AWS Service Quotas (EC2 > Running "
            "On-Demand instances), or use fewer / smaller workers."],
         "AWS_AUTHORIZATION_FAILURE": [
            "Check the cross-account IAM role in the workspace's credential configuration: its "
            "policy must allow the EC2 launch actions Databricks documents, and no SCP may deny them.",
            "The cluster's event log shows the exact action that was denied."]}.get(
            codes[0], ["Read the cluster's event log for the AWS error message; it names the "
                       "resource and the limit or permission involved."]),
        layer="")
    d.root_cause += iam_note
    return d


def _rule_launch_iam(checks):
    """The cross-account role, its trust or the instance profile refuses the launch."""
    failed = _iam_failures(checks)
    if not failed:
        return None
    rows = [_find(checks, k) for k in failed]
    launched = _launched(checks)
    perms = _find(checks, "aws_xacct_perms")
    only_non_launch = (failed == ["aws_xacct_perms"]
                       and "launch" not in (_meta(perms, "missing", {}) or {}))
    decoded = "aws_auth_message" in failed
    sev = Severity.CRITICAL
    if launched is True and not decoded:
        sev = Severity.MEDIUM
    elif only_non_launch:
        sev = Severity.HIGH
    root = " ".join(getattr(r, "message", "") for r in rows)
    if launched is False:
        root = ("No EC2 instance was launched for this start, and " + root[0].lower() + root[1:])
    elif launched is True and not decoded:
        root += (" Instances did launch for this start, so this did not stop it; it can stop a later "
                 "start, a fleet or spot cluster, or a scale-up.")
    steps = []
    for r in rows:
        steps += _steps(r)
    return _diag(
        "aws_cs_launch_iam",
        ("Databricks is not allowed to launch the cluster's instances (IAM)" if not only_non_launch
         else "The cross-account IAM role is missing permissions Databricks documents"),
        sev, root, [(k, getattr(_find(checks, k), "message", "")[:160]) for k in failed]
        + ([("aws_instance_launch", "no instance launched")] if launched is False else []),
        steps or ["Restore the cross-account policy from the Databricks documentation."], layer="")


def _rule_network_object_broken(checks):
    c = _find(checks, "aws_ws_network")
    if not _has_status(c, Status.FAIL):
        return None
    errs = _meta(c, "errors", []) or []
    return _diag("aws_cs_network_config_broken",
                 "Databricks reports the workspace network configuration as BROKEN",
                 Severity.CRITICAL,
                 ("Databricks validated the workspace's network configuration and marked it BROKEN"
                  + (": " + "; ".join(errs) if errs else "") + ". Clusters cannot start until the "
                  "objects it names are fixed."),
                 [("aws_ws_network", c.message)], _steps(c))


def _rule_subnet_problem(checks):
    c = _find(checks, "aws_subnets")
    if not _has_status(c, Status.FAIL):
        return None
    exhausted = _meta(c, "exhausted", []) or []
    if exhausted:
        return _diag("aws_cs_subnet_exhausted", "A workspace subnet has no free IP addresses",
                     Severity.CRITICAL,
                     (f"Subnet(s) {', '.join(exhausted)} have no free private IP addresses, so AWS "
                      "cannot launch new nodes in them."),
                     [("aws_subnets", c.message)],
                     ["Terminate idle clusters in this workspace to release addresses.",
                      "For a lasting fix, move the workspace to larger subnets (/17-/26) through a "
                      "new network configuration."])
    return _diag("aws_cs_subnet_layout", "The workspace subnets do not meet Databricks' requirements",
                 Severity.CRITICAL, c.message, [("aws_subnets", c.message)], _steps(c))


def _rule_dns_disabled(checks):
    c = _find(checks, "aws_vpc_dns")
    if not _has_status(c, Status.FAIL):
        return None
    support_off = "enableDnsSupport" in (_meta(c, "off", []) or [])
    return _diag("aws_cs_vpc_dns_disabled",
                 "DNS is turned off on the workspace VPC",
                 Severity.CRITICAL if support_off else Severity.HIGH, c.message,
                 [("aws_vpc_dns", c.message)], _steps(c))


def _rule_sg_missing(checks):
    c = _find(checks, "aws_sg_rules")
    if not _has_status(c, Status.FAIL, Status.WARN) or not (_meta(c, "missing", []) or []):
        return None
    crit = _meta(c, "missing_critical", []) or []
    return _diag("aws_cs_sg_missing_rules",
                 "The workspace security group is missing required rules",
                 Severity.CRITICAL if crit else Severity.MEDIUM, c.message,
                 [("aws_sg_rules", c.message)], _steps(c))


def _rule_nacl_blocks(checks):
    c = _find(checks, "aws_nacl_rules")
    if not _has_status(c, Status.FAIL):
        return None
    return _diag("aws_cs_nacl_blocks", "A network ACL denies traffic the cluster needs",
                 Severity.CRITICAL, c.message, [("aws_nacl_rules", c.message)], _steps(c))


def _rule_no_egress(checks):
    c = _find(checks, "aws_subnet_egress")
    if not _has_status(c, Status.FAIL):
        return None
    return _diag("aws_cs_no_internet_egress",
                 "The workspace subnets have no working path out of the VPC",
                 Severity.CRITICAL,
                 (c.message + " A booting node must reach the Databricks control plane and S3; "
                  "with this route it cannot."),
                 [("aws_subnet_egress", c.message)], _steps(c))


def _rule_firewall(checks):
    c = _find(checks, "aws_egress_firewall")
    if not _has_status(c, Status.FAIL):
        return None
    return _diag("aws_cs_firewall_blocks_databricks",
                 "The egress firewall drops destinations the cluster needs to boot",
                 Severity.CRITICAL, c.message, [("aws_egress_firewall", c.message)], _steps(c))


def _rule_backend_pl(checks):
    c = _find(checks, "aws_backend_privatelink")
    if not _has_status(c, Status.FAIL):
        return None
    return _diag("aws_cs_backend_privatelink_broken", "Back-end PrivateLink is not usable",
                 Severity.CRITICAL, c.message, [("aws_backend_privatelink", c.message)], _steps(c))


def _rule_regional_endpoints(checks):
    c = _find(checks, "aws_regional_endpoints")
    if not _has_status(c, Status.FAIL, Status.WARN):
        return None
    return _diag("aws_cs_regional_endpoint_broken",
                 "S3 / STS / Kinesis are not reachable through a VPC endpoint",
                 Severity.HIGH, c.message, [("aws_regional_endpoints", c.message)], _steps(c))


def _rule_egress_unverified(checks):
    c = _find(checks, "aws_subnet_egress")
    if not _has_status(c, Status.WARN) or not _meta(c, "unknown_end"):
        return None
    if not any(_sig(checks, s) for s in ("tunnel_failure", "control_plane_unreachable",
                                         "bootstrap_timeout", "network_configuration",
                                         "storage_unreachable", "health_check")):
        return None
    end = str(_meta(c, "unknown_end", "")).replace("_", " ")
    return _diag(
        "aws_cs_egress_leaves_vpc",
        "Internet egress leaves the VPC through a path this run cannot follow",
        Severity.MEDIUM,
        (f"The cluster failed reaching the control plane or storage, and the workspace subnets' "
         f"default route sends internet traffic out through a {end}. Everything inside this VPC "
         "allows the traffic; the drop is most likely at the far end (a central egress VPC, its "
         "firewall or its NAT)."),
        [("aws_subnet_egress", c.message)],
        ["Check the egress VPC the default route leads to: its route back to this VPC, its NAT "
         "gateway, and any firewall allow-list (the Databricks destinations are listed at "
         "docs.databricks.com/aws/en/resources/ip-domain-region).",
         "Re-run me with a credential that can read that VPC to check it directly."],
        confidence="medium", needs_confirmation=True,
        follow_up=[f"Does the {end} lead to a central egress / inspection VPC that you manage?"])


_RUNNING_STATES = ("RUNNING", "RESIZING")


def _running_now(checks):
    """The cluster's state as read now, when it is up ('' otherwise)."""
    cs = _meta(_find(checks, "cluster_termination"), "cluster_state", {}) or {}
    st = str(cs.get("state") or "").upper()
    return st if st in _RUNNING_STATES else ""


def _cs_correlate(completed):
    """Correlate, then say so when the cluster is up now.

    A required rule that is missing is still worth fixing, but on a RUNNING cluster it did
    not stop the last start, and calling it "blocking" told the customer the opposite of
    what the cluster shows.
    """
    diags = aws_correlate(completed, {}, rules=AWS_CLUSTER_START_RULES)
    state = _running_now(completed)
    if _launched(completed) is False and not state:
        # No instance existed, so nothing a booting instance meets (security groups, NACLs,
        # routes, DNS, endpoints) stopped this start. What blocks the launch call itself stays.
        changed = False
        for d in diags:
            if d.pattern_id not in _BOOT_TIME:
                continue
            if d.severity in (Severity.CRITICAL, Severity.HIGH):
                d.severity = Severity.MEDIUM
                changed = True
            d.root_cause += (" No instance was launched for this start, so this did not stop it; it "
                             "would stop the instances from booting once the launch succeeds.")
        if changed:
            diags.sort(key=lambda d: (_SEV_ORDER.get(d.severity, 9), AWS_PATTERN_PRECEDENCE.get(d.pattern_id, 500)))
            for i, d in enumerate(x for x in diags if x.severity != Severity.INFO):
                d.fix_order = i + 1
    if not state:
        return diags
    for d in diags:
        if d.severity == Severity.INFO:
            continue
        if d.severity in (Severity.CRITICAL, Severity.HIGH):
            d.severity = Severity.MEDIUM
        d.root_cause += (f" The cluster is {state} now, so this did not stop its last start; it still "
                         "differs from what Databricks requires and can break a later start or a "
                         "workload that needs it.")
    return diags


# Findings about what a BOOTING instance meets. When no instance was launched, none of these
# stopped the start. (A BROKEN network configuration or an exhausted / mis-laid subnet stops
# the launch call itself, so those are not in this list.)
_BOOT_TIME = ("aws_cs_vpc_dns_disabled", "aws_cs_sg_missing_rules", "aws_cs_nacl_blocks",
              "aws_cs_no_internet_egress", "aws_cs_firewall_blocks_databricks",
              "aws_cs_backend_privatelink_broken", "aws_cs_regional_endpoint_broken",
              "aws_cs_egress_leaves_vpc")
_SEV_ORDER = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2, Severity.LOW: 3, Severity.INFO: 4}


def _rule_no_cause(checks):
    rows = [c for k, c in (checks or {}).items() if k.startswith("aws_")]
    if not rows:
        return None
    if any(_has_status(c, Status.FAIL) for c in rows):
        return None
    if _parse(checks).get("signals", {}).get("not_network"):
        return None
    unread = [getattr(c, "check_name", k) for k, c in checks.items()
              if k.startswith("aws_") and _has_status(c, Status.SKIP)
              and (getattr(c, "metadata", None) or {}).get(SKIP_KIND_META) == SKIP_UNVERIFIED]
    code = _parse(checks).get("error_code") or "the failure"
    state = _running_now(checks)
    launched = _launched(checks)
    if launched is False and not state:
        iam_ok = [getattr(_find(checks, k), "check_name", k) for k in ("aws_xacct_trust", "aws_xacct_perms",
                                                                       "aws_instance_profile")
                  if _has_status(_find(checks, k), Status.PASS)]
        return Diagnosis(
            pattern_id="aws_cs_no_instance_launched",
            title="No instance was launched, and nothing read refuses the launch",
            severity=Severity.HIGH, confidence="medium",
            root_cause=(f"EC2 has no instance for this start, so {code} happened at the launch call, before "
                        "any network traffic; the VPC's routes and security groups are not the cause"
                        + (f". These allow the launch: {', '.join(iam_ok)}" if iam_ok else "")
                        + (f". Not read: {', '.join(unread)}" if unread else "")
                        + ". What remains: an AWS Organizations SCP denying sts:AssumeRole or an EC2 "
                          "launch action, an AWS quota or capacity limit, a KMS key the role cannot use, "
                          "or a rejected launch parameter."),
            evidence=[("aws_instance_launch", "no instance launched")], fix_order=1, layer="",
            prescription=["Open the cluster's event log and read the AWS error message on the failed "
                          "start: it names the refused action, the quota, or the parameter.",
                          "In AWS CloudTrail (Event history), filter on Event name = RunInstances (or "
                          "CreateFleet) around the failure time: the event's errorCode and errorMessage "
                          "say exactly why EC2 refused.",
                          "If the account is in AWS Organizations, ask the administrator to check the SCPs "
                          "for denies on sts:AssumeRole and ec2:RunInstances / ec2:CreateFleet."]
            + ([f"Settle the layers that were not read: {', '.join(unread)}."] if unread else []))
    if state:
        return Diagnosis(
            pattern_id="aws_cs_no_infra_cause",
            title=f"The cluster is {state} now, and nothing read would stop a start",
            severity=Severity.INFO, confidence="medium",
            root_cause=(f"The cluster is {state} now, so its last start succeeded, and everything this run "
                        "read about the workspace VPC allows what a booting cluster needs. If an earlier "
                        "start failed, nothing in the current configuration explains it"
                        + (f". Not read: {', '.join(unread)}" if unread else "") + "."),
            evidence=[], fix_order=99, layer="",
            prescription=["No network change is needed for the cluster to start.",
                          "If a start fails again, run me with that cluster while it is in the failed "
                          "state, so its termination reason is read with the configuration of that moment."]
            + ([f"Settle the layers that were not read: {', '.join(unread)}."] if unread else []))
    return Diagnosis(
        pattern_id="aws_cs_no_infra_cause",
        title="No customer-side network cause found in what was read",
        severity=Severity.INFO, confidence="low",
        root_cause=(f"Everything this run read about the workspace VPC allows what a booting cluster "
                    f"needs, so it does not explain {code}"
                    + (f". Not read: {', '.join(unread)}" if unread else "") + "."),
        evidence=[], fix_order=99, layer="",
        prescription=["Retry the cluster once: a transient AWS or control-plane condition can cause "
                      "a single failed start.",
                      "If it fails again, open a Databricks support case with the cluster id and "
                      "this report; it shows which customer-side layers were verified."]
        + ([f"First settle the layers that were not read: {', '.join(unread)}."] if unread else []))


AWS_CLUSTER_START_RULES = [
    _rule_launch_iam, _rule_not_network, _rule_network_object_broken, _rule_subnet_problem, _rule_dns_disabled,
    _rule_sg_missing, _rule_nacl_blocks, _rule_no_egress, _rule_firewall, _rule_backend_pl,
    _rule_regional_endpoints, _rule_egress_unverified, _rule_no_cause,
]

aws_rule_precedence({
    "aws_cs_launch_iam": 5, "aws_cs_no_instance_launched": 8,
    "aws_cs_network_config_broken": 10, "aws_cs_subnet_exhausted": 15, "aws_cs_subnet_layout": 16,
    "aws_cs_vpc_dns_disabled": 20, "aws_cs_sg_missing_rules": 30, "aws_cs_nacl_blocks": 35,
    "aws_cs_no_internet_egress": 40, "aws_cs_firewall_blocks_databricks": 45,
    "aws_cs_backend_privatelink_broken": 50, "aws_cs_regional_endpoint_broken": 60,
    "aws_cs_not_network": 70, "aws_cs_egress_leaves_vpc": 80,
})


# ---------------------------------------------------------------------------
# The two diagnoses
# ---------------------------------------------------------------------------

def _parse_row(error_text, cluster_state=None):
    cs = cluster_state or {}
    tr = cs.get("termination_reason") or {}
    api_text = " ".join(str(x) for x in (tr.get("code", ""),
                                          (tr.get("parameters") or {}).get("databricks_error_message", ""),
                                          (tr.get("parameters") or {}).get("aws_error_message", ""))
                        if x)
    p = parse_aws_cluster_error(api_text) if api_text.strip() else {}
    if not p.get("is_cluster_start"):
        p = parse_aws_cluster_error(error_text)
    else:
        extra = parse_aws_cluster_error(error_text)
        p["signals"] = dict(extra.get("signals") or {}, **(p.get("signals") or {}))
    code = p.get("error_code") or ""
    row = CheckResult(
        "Cluster Error Parse", code or "(unknown)",
        Status.PASS if p.get("is_cluster_start") else Status.WARN,
        (f"Recognised {code}" + (f" (also: {', '.join(s for s in p['signatures'] if s != code)})"
                                 if len(p.get("signatures") or []) > 1 else "")
         if p.get("is_cluster_start") else
         "No AWS cluster-start error code was recognised in the text; checking the workspace "
         "network anyway."), metadata=p)
    return p, row


def _termination_row(cluster_state):
    from orchestrator import _last_start_chain
    cs = cluster_state or {}
    if cs.get("cluster_id"):
        tr = cs.get("termination_reason") or {}
        bits = [f"state={cs.get('state') or '?'}"]
        if tr.get("code"):
            bits.append(f"termination_reason={tr.get('code')} ({tr.get('type') or '?'})")
            msg = (tr.get("parameters") or {}).get("databricks_error_message") or \
                (tr.get("parameters") or {}).get("aws_error_message")
            if msg:
                bits.append('"' + str(msg)[:200] + '"')
        elif cs.get("state_message"):
            bits.append('"' + str(cs["state_message"])[:160] + '"')
        chain = _last_start_chain(cs.get("events") or [])
        if chain:
            bits.append("last start: " + chain)
        return CheckResult("Cluster Termination Reason", cs["cluster_id"],
                           Status.FAIL if tr.get("code") else Status.WARN, " ; ".join(bits),
                           metadata={"cluster_state": cs})
    if cs.get("error"):
        return CheckResult("Cluster Termination Reason", cs.get("cluster_id_asked") or "(cluster)",
                           Status.SKIP, f"Not read — {cs['error']}",
                           metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    return None


def _report(target, completed, diagnoses):
    from correlation_engine import generate_summary
    rows = merge_gate_skips(completed, [])
    return DiagnosticReport(target=target, host="", port=443, checks=rows, diagnoses=diagnoses,
                            skipped=[], overall_status=derive_overall_status(rows, diagnoses),
                            summary=generate_summary(diagnoses, rows))


def diagnose_aws_cluster_start(error_text, api, network, ws_net=None, ws_net_unread_reason="",
                               cluster_state=None, workspace_host="", databricks_account_id=""):
    """The full AWS cluster-start diagnosis. `network` = {"vpc_id", "subnet_ids",
    "security_group_ids", "source"}, discovered by the caller."""
    from aws_infra_checks import AwsInfraChecker
    completed = {}
    _p, completed["cluster_error_parse"] = _parse_row(error_text, cluster_state)
    term = _termination_row(cluster_state)
    if term is not None:
        completed["cluster_termination"] = term
    wn = ws_net if (ws_net and ws_net.get("ok")) else {}
    net0 = dict(network or {})
    completed.update(run_launch_iam_checks(
        api, error_text, cluster_state, wn.get("credentials") or {},
        databricks_account_id=databricks_account_id, region=wn.get("region", ""),
        vpc_id=net0.get("vpc_id", ""), sg_ids=net0.get("security_group_ids") or (),
        managed_vpc=bool(wn.get("managed_vpc")),
        credentials_unread=(wn.get("credentials_unread") or ws_net_unread_reason
                            or "the Databricks account API was not consulted, so the workspace's "
                               "cross-account role is not known")))
    if ws_net and ws_net.get("ok"):
        completed["aws_ws_network"] = check_workspace_network_object(ws_net)
        if ws_net.get("managed_vpc"):
            for key, label in AWS_CLUSTER_START_ROWS[1:]:
                completed[key] = _skip_na(label, "(Databricks-managed VPC)",
                                          "Not applicable — the workspace runs in a "
                                          "Databricks-managed VPC.")
            diags = _cs_correlate(completed)
            return _report(workspace_host or "cluster start", completed, diags)
    else:
        completed["aws_ws_network"] = CheckResult(
            "Workspace Network Configuration", "account", Status.SKIP,
            "Not read — " + (ws_net_unread_reason or (ws_net or {}).get("error")
                             or "the Databricks account API was not consulted") + ".",
            metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    net = dict(network or {})
    if not net.get("vpc_id"):
        for key, label in AWS_CLUSTER_START_ROWS[1:]:
            completed[key] = CheckResult(label, "(no VPC)", Status.SKIP,
                                         "Not checked — the workspace VPC is not known.",
                                         metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
        diags = _cs_correlate(completed)
        return _report(workspace_host or "cluster start", completed, diags)
    checker = AwsInfraChecker(api, net["vpc_id"], net.get("subnet_ids") or [],
                              net.get("security_group_ids") or [], source=net.get("source", ""))
    pl_configured = any(_backend_endpoint_ids(ws_net or {}))
    completed["aws_vpc_dns"] = check_vpc_dns_attributes(checker)
    completed["aws_subnets"] = check_workspace_subnets(checker)
    dns_cfg = checker.check_dns_config(workspace_host or "cloud.databricks.com")
    custom_dns = bool((dns_cfg.metadata or {}).get("custom_dns"))
    completed["aws_sg_rules"] = check_required_security_group_rules(
        checker, privatelink=pl_configured, custom_dns=custom_dns)
    completed["aws_nacl_rules"] = check_required_nacl_rules(checker, privatelink=pl_configured)
    completed["aws_backend_privatelink"] = check_backend_privatelink(checker, ws_net or {})
    pl_ok = completed["aws_backend_privatelink"].status == Status.PASS
    completed["aws_subnet_egress"] = check_cluster_egress(checker, backend_pl_ok=pl_ok)
    completed["aws_regional_endpoints"] = check_regional_endpoints(checker, completed["aws_subnet_egress"])
    completed["aws_egress_firewall"] = check_egress_firewall_for_bootstrap(
        checker, completed["aws_subnet_egress"], workspace_host=workspace_host,
        endpoint_check=completed["aws_regional_endpoints"], backend_pl_ok=pl_ok)
    diags = _cs_correlate(completed)
    return _report(workspace_host or net["vpc_id"], completed, diags)


def diagnose_aws_cluster_start_databricks_only(error_text, cluster_state=None, not_checked_reason="",
                                               prescription=None, target=""):
    """What Databricks recorded about the failed start. Makes no AWS call."""
    completed = {}
    p, completed["cluster_error_parse"] = _parse_row(error_text, cluster_state)
    term = _termination_row(cluster_state)
    if term is not None:
        term.metadata = dict(term.metadata or {}, explained_by="aws_cs_not_checked")
        completed["cluster_termination"] = term
    reason = not_checked_reason or "no AWS credential was provided"
    completed.update(launch_iam_unread_rows(cluster_state, reason, error_text))
    for key, label in AWS_CLUSTER_START_ROWS:
        completed[key] = CheckResult(label, "(not read)", Status.SKIP, f"Not checked — {reason}.",
                                     metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    code = p.get("error_code") or ""
    nn = not_network_meaning(code) if _is_not_network(code) else ""
    if nn:
        root = (f"The cluster's start failed with {code}: {nn}. That is not a network problem, "
                f"so the AWS network was not needed to name it. Not read: {reason}.")
        diag = Diagnosis(pattern_id="aws_cs_not_network",
                         title="The cluster failed for an AWS capacity / quota / permission reason",
                         severity=Severity.HIGH, confidence="high", root_cause=root,
                         evidence=[("cluster_error_parse", f"termination code {code}")],
                         prescription=["Read the cluster's event log for the AWS error message; it "
                                       "names the resource and the limit or permission involved."],
                         fix_order=1, layer="")
    else:
        launched = _meta(completed.get("aws_instance_launch"), "launched", None)
        phase = (" Databricks recorded an instance for this start, so it failed after launch (boot / "
                 "network), not at the IAM launch call." if launched else "")
        root = ("The cluster's start failed" + (f" ({code})" if code else "")
                + "; the AWS side (the cross-account IAM role and the network) that decides this was not "
                  "read, so no cause is named." + phase + f" Not read: {reason}.")
        diag = Diagnosis(
            pattern_id="aws_cs_not_checked",
            title="Cluster start failed — the AWS network side was not checked",
            severity=Severity.INFO, confidence="low", root_cause=root,
            evidence=[("cluster_error_parse", f"error code: {code}")] if code else [],
            prescription=list(prescription or [
                "Re-run with a read-only AWS credential in a Databricks secret scope — that run reads "
                "the cross-account IAM role and the workspace VPC and names the exact object and fix."]),
            fix_order=1, layer="")
    return _report(target or "cluster start", completed, [diag])
