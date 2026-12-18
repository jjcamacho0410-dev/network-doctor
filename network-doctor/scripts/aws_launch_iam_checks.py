"""Path C on AWS, the launch side: can Databricks launch the cluster's EC2 instances at all?

A classic cluster start has two phases, and they fail for different reasons:

  * LAUNCH. Databricks assumes the workspace's cross-account IAM role (the credential
    configuration) and calls EC2 RunInstances / CreateFleet in the customer's account,
    passing the cluster's instance profile. If that is refused, NO instance ever exists,
    and no security group, route or endpoint is involved yet.
  * BOOT. The instances exist and must reach the control plane, the SCC relay and S3.
    That is the network side (aws_cluster_start_checks.py).

"No instance was launched" is evidence for the launch phase, never proof of IAM: AWS
capacity, quotas, KMS, an exhausted subnet and a rejected launch parameter also stop
the launch. So this module reads the IAM objects themselves and names a cause only
from what they say.

What it reads (docs.databricks.com/aws/en/admin/workspace/create-uc-workspace,
docs.databricks.com/aws/en/admin/cloud-configurations/aws/permissions):

  * whether EC2 has any instance tagged with the cluster's id (the launch phase result);
  * the encoded authorization failure in the AWS error, decoded with
    sts:DecodeAuthorizationMessage, which names the exact refused action and resource;
  * the cross-account role's trust policy: Databricks' AWS account with
    sts:ExternalId = the Databricks account id;
  * the role's policies (and permission boundary) against the documented action list,
    evaluated with the request context Databricks really sends (Vendor=Databricks tags,
    the workspace VPC, the workspace security groups, the Databricks AMI owner);
  * the cluster's instance profile: it exists, its role trusts EC2, and the cross-account
    role may iam:PassRole it.

Organization SCPs live in the management account and are not readable from here; the
rows say so instead of implying they were evaluated.
"""

import json
import re as _re
import time

from models import CheckResult, Status, SKIP_KIND_META, SKIP_NOT_APPLICABLE, SKIP_UNVERIFIED
from aws_infra_checks import aws_unread_row
from aws_storage_access_checks import (_as_list, _action_matches, _parse_policy,
                                       _role_policy_documents, _statements,
                                       identity_policy_allows)

# Databricks' AWS account that assumes the cross-account role, per partition.
DATABRICKS_AWS_ACCOUNTS = {"aws": ("414351767826",),
                           "aws-us-gov": ("044793339203", "170661010020")}
# The account the Databricks AMIs are published from.
DATABRICKS_AMI_OWNER = "601306020600"

# Instances stay visible to DescribeInstances for about an hour after they terminate.
# Past that, "no instance found" says nothing about whether one was launched.
_INSTANCE_VISIBILITY_S = 50 * 60

# ---------------------------------------------------------------------------
# The documented action list, grouped by what breaks without it
# ---------------------------------------------------------------------------

# Customer-managed VPC (default and custom restrictions use the same action set).
_LAUNCH = (
    "ec2:RunInstances", "ec2:CreateTags", "ec2:CreateVolume", "ec2:AttachVolume",
    "ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "ec2:DescribeAvailabilityZones",
    "ec2:DescribeSubnets", "ec2:DescribeSecurityGroups", "ec2:DescribeVpcs",
    "ec2:DescribeVpcAttribute", "ec2:DescribeRouteTables", "ec2:DescribeNetworkAcls",
    "ec2:DescribeNatGateways", "ec2:DescribeInternetGateways", "ec2:DescribePrefixLists",
    "ec2:DescribeVolumes", "ec2:AssignPrivateIpAddresses", "ec2:TerminateInstances",
)
# The custom-restrictions policy scopes these to ONE security group, so they are judged
# "allowed on at least one workspace security group", not on every one.
_SG_MODIFY = (
    "ec2:AuthorizeSecurityGroupEgress", "ec2:AuthorizeSecurityGroupIngress",
    "ec2:RevokeSecurityGroupEgress", "ec2:RevokeSecurityGroupIngress",
)
_FLEET = (
    "ec2:CreateFleet", "ec2:ModifyFleet", "ec2:DeleteFleets", "ec2:DescribeFleets",
    "ec2:DescribeFleetHistory", "ec2:DescribeFleetInstances", "ec2:CreateLaunchTemplate",
    "ec2:CreateLaunchTemplateVersion", "ec2:ModifyLaunchTemplate", "ec2:DeleteLaunchTemplate",
    "ec2:DeleteLaunchTemplateVersions", "ec2:DescribeLaunchTemplates",
    "ec2:DescribeLaunchTemplateVersions", "ec2:GetLaunchTemplateData",
)
_SPOT = (
    "ec2:RequestSpotInstances", "ec2:CancelSpotInstanceRequests",
    "ec2:DescribeSpotInstanceRequests", "ec2:DescribeSpotPriceHistory",
    "ec2:GetSpotPlacementScores", "ec2:DescribeReservedInstancesOfferings",
    "iam:CreateServiceLinkedRole", "iam:PutRolePolicy",
)
_POOLS = (
    "ec2:AssociateIamInstanceProfile", "ec2:DisassociateIamInstanceProfile",
    "ec2:ReplaceIamInstanceProfileAssociation", "ec2:DescribeIamInstanceProfileAssociations",
    "ec2:DeleteTags",
)
_EBS = ("ec2:DetachVolume", "ec2:DeleteVolume")
# Only the Databricks-managed VPC policy has these: Databricks builds and tears down the VPC.
_MANAGED_VPC_ONLY = (
    "ec2:AllocateAddress", "ec2:ReleaseAddress", "ec2:AssociateDhcpOptions",
    "ec2:CreateDhcpOptions", "ec2:DeleteDhcpOptions", "ec2:AssociateRouteTable",
    "ec2:DisassociateRouteTable", "ec2:AttachInternetGateway", "ec2:DetachInternetGateway",
    "ec2:CreateInternetGateway", "ec2:DeleteInternetGateway", "ec2:CreateNatGateway",
    "ec2:DeleteNatGateway", "ec2:CreateRoute", "ec2:DeleteRoute", "ec2:CreateRouteTable",
    "ec2:DeleteRouteTable", "ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup",
    "ec2:CreateSubnet", "ec2:DeleteSubnet", "ec2:CreateVpc", "ec2:DeleteVpc",
    "ec2:CreateVpcEndpoint", "ec2:DeleteVpcEndpoints", "ec2:ModifyVpcAttribute",
)

_CUSTOMER_VPC_ONLY = ("ec2:DescribeNetworkAcls", "ec2:DescribeVpcAttribute", "ec2:DetachVolume")

_GROUP_EFFECT = {
    "launch": "Databricks cannot launch or start the cluster's instances",
    "sg": "Databricks cannot add the security group rules it needs when they are missing",
    "fleet": "fleet instance types (and some launches that use launch templates) fail",
    "spot": "spot and spot-with-fallback clusters cannot request spot capacity",
    "pools": "instance pools cannot hand an instance to a cluster with a different instance profile or tags",
    "ebs": "EBS autoscaling cannot detach or delete volumes",
    "managed_vpc": "Databricks cannot maintain the Databricks-managed VPC it built",
}


def required_actions(managed_vpc=False):
    """[(action, group)] in the documented cross-account policy for this VPC type."""
    out = [(a, "launch") for a in _LAUNCH] + [(a, "sg") for a in _SG_MODIFY] + \
        [(a, "fleet") for a in _FLEET] + \
        [(a, "spot") for a in _SPOT] + [(a, "pools") for a in _POOLS] + [(a, "ebs") for a in _EBS]
    if managed_vpc:
        # The managed-VPC policy does not carry these three: Databricks owns that VPC's ACLs
        # and attributes, and the policy predates EBS detach.
        out = [(a, g) for a, g in out if a not in _CUSTOMER_VPC_ONLY]
        out += [(a, "managed_vpc") for a in _MANAGED_VPC_ONLY]
    return out


def _partition(arn_or_region):
    return "aws-us-gov" if "aws-us-gov" in str(arn_or_region) or "-gov-" in str(arn_or_region) else "aws"


def _account_of(arn):
    parts = str(arn or "").split(":")
    return parts[4] if len(parts) > 5 else ""


def _resources(action, region, account, partition, sg_ids):
    """The ARNs one request for `action` is authorized against.

    Describe actions do not support resource-level permissions, so AWS authorizes them on
    `*`. The rest are tested on a representative ARN of each resource type the call
    touches, so a policy scoped the documented way is judged as AWS would judge it.
    """
    ec2 = f"arn:{partition}:ec2:{region}:{account}"
    name = action.split(":", 1)[1]
    if name == "RunInstances":
        return [f"{ec2}:instance/i-databricks", f"{ec2}:volume/vol-databricks",
                f"arn:{partition}:ec2:{region}::image/ami-databricks",
                f"{ec2}:network-interface/eni-databricks", f"{ec2}:subnet/subnet-databricks"] + \
            [f"{ec2}:security-group/{g}" for g in (sg_ids or ["sg-databricks"])]
    if name in ("TerminateInstances", "AssociateIamInstanceProfile", "DisassociateIamInstanceProfile",
                "ReplaceIamInstanceProfileAssociation"):
        return [f"{ec2}:instance/i-databricks"]
    if name in ("AttachVolume", "DetachVolume"):
        return [f"{ec2}:instance/i-databricks", f"{ec2}:volume/vol-databricks"]
    if name in ("CreateVolume", "DeleteVolume"):
        return [f"{ec2}:volume/vol-databricks"]
    if name in ("CreateTags", "DeleteTags"):
        return [f"{ec2}:instance/i-databricks"]
    if name in ("AuthorizeSecurityGroupEgress", "AuthorizeSecurityGroupIngress",
                "RevokeSecurityGroupEgress", "RevokeSecurityGroupIngress"):
        return [f"{ec2}:security-group/{g}" for g in (sg_ids or ["sg-databricks"])]
    if name == "AssignPrivateIpAddresses":
        return [f"{ec2}:network-interface/eni-databricks"]
    if name in ("CreateFleet", "ModifyFleet", "DeleteFleets"):
        return [f"{ec2}:fleet/fleet-databricks"]
    if name in ("CreateLaunchTemplate", "CreateLaunchTemplateVersion", "ModifyLaunchTemplate",
                "DeleteLaunchTemplate", "DeleteLaunchTemplateVersions", "GetLaunchTemplateData"):
        return [f"{ec2}:launch-template/lt-databricks"]
    if name in ("RequestSpotInstances", "CancelSpotInstanceRequests"):
        return [f"{ec2}:spot-instances-request/sir-databricks"]
    if action in ("iam:CreateServiceLinkedRole", "iam:PutRolePolicy"):
        return [f"arn:{partition}:iam::{account}:role/aws-service-role/spot.amazonaws.com/"
                "AWSServiceRoleForEC2Spot"]
    return ["*"]


def launch_request_context(role_arn, region, account, partition, vpc_id=""):
    """The condition keys a Databricks launch request carries, as far as they are known.

    Databricks tags what it creates Vendor=Databricks, launches into the workspace VPC and
    uses AMIs owned by its AMI account. A key left out here is unknown, and any condition
    on it is undecided rather than guessed.
    """
    ctx = {"aws:PrincipalArn": role_arn,
           "aws:RequestTag/Vendor": "Databricks", "ec2:ResourceTag/Vendor": "Databricks",
           "aws:ResourceTag/Vendor": "Databricks", "ec2:Owner": DATABRICKS_AMI_OWNER,
           "iam:AWSServiceName": "spot.amazonaws.com", "ec2:Region": region,
           "aws:RequestedRegion": region}
    if vpc_id:
        ctx["ec2:Vpc"] = f"arn:{partition}:ec2:{region}:{account}:vpc/{vpc_id}"
    return ctx


def _one(docs, boundary, action, arn, ctx):
    v = identity_policy_allows(docs, action, arn, ctx)
    if v is not False and boundary is not None:
        b = identity_policy_allows(boundary, action, arn, ctx)
        v = False if b is False else (None if (b is None or v is None) else v)
    return v


def _allows(docs, boundary, action, resources, ctx, any_of=False):
    """True / False / None over the resources the call touches: all must be allowed, or
    with `any_of` at least one (a call that targets one of several alternatives)."""
    verdicts = [_one(docs, boundary, action, arn, ctx) for arn in resources]
    if any_of:
        if True in verdicts:
            return True
        return None if None in verdicts else False
    if False in verdicts:
        return False
    return None if None in verdicts else True


# ---------------------------------------------------------------------------
# Did an instance launch?
# ---------------------------------------------------------------------------

def check_instance_launch(api, cluster_state):
    """The launch-phase result: did EC2 ever create an instance for this cluster?

    `launched` in metadata is True / False / None. True from Databricks' own record (a
    driver instance id) or from EC2; False only when EC2 was asked inside the window in
    which a terminated instance is still listed.
    """
    t0 = time.time()
    cs = cluster_state or {}
    cid = cs.get("cluster_id") or ""
    if not cid:
        return CheckResult("Cluster Instance Launch", "(no cluster)", Status.SKIP,
                           "Not checked — no cluster id was given, so there is no cluster to look up "
                           "in EC2.", metadata={SKIP_KIND_META: SKIP_UNVERIFIED, "launched": None})
    # Databricks' evidence of THIS start: the instance its termination reason names, or the
    # driver while the cluster is live. A stopped cluster's `driver` can be a previous run's.
    params = (cs.get("termination_reason") or {}).get("parameters") or {}
    live = str(cs.get("state") or "").upper() not in ("TERMINATED", "TERMINATING", "ERROR", "")
    db_ids = [i for i in [params.get("instance_id"), cs.get("driver_instance_id") if live else ""] if i]
    since = cs.get("last_start_ms")
    instances, ec2_note = [], ""
    if api is not None:
        got = api.call("ec2", "describe_instances",
                       Filters=[{"Name": "tag:ClusterId", "Values": [cid]}])
        if got["ok"]:
            for r in (got["data"] or {}).get("Reservations") or []:
                for i in r.get("Instances") or []:
                    if not _launched_since(i.get("LaunchTime"), since):
                        continue
                    instances.append({"id": i.get("InstanceId", ""),
                                      "state": (i.get("State") or {}).get("Name", ""),
                                      "reason": (i.get("StateReason") or {}).get("Message", "")
                                      or i.get("StateTransitionReason", ""),
                                      "launch_time": str(i.get("LaunchTime") or "")})
        else:
            ec2_note = got.get("error", "")
    meta = {"cluster_id": cid, "databricks_instance_ids": db_ids, "ec2_instances": instances,
            "launched": None}
    ms = (time.time() - t0) * 1000
    if instances or db_ids:
        meta["launched"] = True
        bits = [f"{x['id']} ({x['state'] or '?'}" + (f": {x['reason'][:120]}" if x["reason"] else "") + ")"
                for x in instances[:5]]
        where = (f"EC2 lists {len(instances)} instance(s) tagged ClusterId={cid}: " + ", ".join(bits)
                 if instances else f"Databricks recorded instance {', '.join(db_ids[:3])} for the cluster")
        return CheckResult(
            "Cluster Instance Launch", cid, Status.PASS,
            (f"{where}. Instances were launched, so the cross-account role let Databricks launch "
             "them: this start failed after the instances existed (boot, network or bootstrap), "
             "not at the launch call."),
            duration_ms=ms, metadata=meta)
    if api is None or ec2_note:
        return CheckResult(
            "Cluster Instance Launch", cid, Status.SKIP,
            ("Not settled — Databricks recorded no instance for the cluster, and EC2 was not "
             + ("asked (no AWS credential)." if api is None else f"readable ({ec2_note[:160]}).")),
            duration_ms=ms, metadata=dict(meta, **{SKIP_KIND_META: SKIP_UNVERIFIED}))
    ended = cs.get("terminated_time")
    age = (time.time() - float(ended) / 1000.0) if ended else None
    if age is not None and age > _INSTANCE_VISIBILITY_S:
        return CheckResult(
            "Cluster Instance Launch", cid, Status.SKIP,
            (f"Not settled — EC2 lists no instance tagged ClusterId={cid}, but the cluster stopped "
             f"{int(age // 60)} minutes ago and EC2 drops terminated instances from the list after "
             "about an hour. Start it again and run me within the hour to settle whether an "
             "instance launches."),
            duration_ms=ms, metadata=dict(meta, age_s=int(age), **{SKIP_KIND_META: SKIP_UNVERIFIED}))
    meta["launched"] = False
    return CheckResult(
        "Cluster Instance Launch", cid, Status.WARN,
        (f"No EC2 instance was ever launched for cluster {cid} (none tagged ClusterId={cid}, and "
         "Databricks recorded none). The start failed at the launch call, before any network "
         "traffic: the cross-account IAM role, the instance profile, an AWS quota or capacity "
         "limit, a KMS key or a launch parameter — not the VPC's routes or security groups."),
        duration_ms=ms, metadata=meta)


# ---------------------------------------------------------------------------
# The encoded authorization failure
# ---------------------------------------------------------------------------

def _launched_since(launch_time, since_ms):
    """False only when the instance provably predates the start being diagnosed."""
    if not since_ms or launch_time is None:
        return True
    try:
        ts = launch_time.timestamp() if hasattr(launch_time, "timestamp") else None
        if ts is None:
            from datetime import datetime
            ts = datetime.fromisoformat(str(launch_time).replace("Z", "+00:00")).timestamp()
        return ts * 1000 >= float(since_ms) - 60_000
    except (ValueError, TypeError):
        return True


_ENCODED_RE = _re.compile(r"[Ee]ncoded authorization failure message:\s*([A-Za-z0-9_\-]{40,})")


def find_encoded_message(*texts):
    for t in texts:
        m = _ENCODED_RE.search(str(t or ""))
        if m:
            return m.group(1)
    return ""


def _cluster_texts(cluster_state):
    cs = cluster_state or {}
    tr = cs.get("termination_reason") or {}
    out = [json.dumps(tr.get("parameters") or {}), cs.get("state_message", "")]
    out += [json.dumps(e.get("details") or {}) for e in cs.get("events") or []]
    return out


def check_authorization_message(api, error_text, cluster_state):
    t0 = time.time()
    enc = find_encoded_message(error_text, *_cluster_texts(cluster_state))
    if not enc:
        return CheckResult("AWS Authorization Failure Detail", "(none)", Status.SKIP,
                           "Not applicable — the error carries no encoded AWS authorization failure "
                           "message.", metadata={SKIP_KIND_META: SKIP_NOT_APPLICABLE})
    if api is None:
        return CheckResult("AWS Authorization Failure Detail", "encoded message", Status.SKIP,
                           ("Not decoded — the error carries an encoded AWS authorization failure, and "
                            "decoding it needs the AWS credential."),
                           metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    # record=False: a credential without this one action still gets the rest of the diagnosis.
    got = api.call("sts", "decode_authorization_message", record=False, EncodedMessage=enc)
    if not got["ok"]:
        why = ("the credential is not allowed sts:DecodeAuthorizationMessage; add it to the read-only "
               "policy to have the exact refused action named" if got["kind"] == "denied"
               else got.get("error", "")[:160])
        return CheckResult("AWS Authorization Failure Detail", "encoded message", Status.SKIP,
                           f"Not decoded — {why}.", metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    try:
        d = json.loads((got["data"] or {}).get("DecodedMessage") or "{}")
    except ValueError:
        d = {}
    ctx = d.get("context") or {}
    action, resource = ctx.get("action", ""), ctx.get("resource", "")
    principal = (ctx.get("principal") or {}).get("arn", "")
    explicit = bool(d.get("explicitDeny"))
    meta = {"action": action, "resource": resource, "principal": principal, "explicit_deny": explicit,
            "allowed": d.get("allowed"), "matched": d.get("matchedStatements") or {}}
    ms = (time.time() - t0) * 1000
    if d.get("allowed"):
        return CheckResult("AWS Authorization Failure Detail", action or "decoded", Status.WARN,
                           "AWS's decoded message says the request was allowed; it does not explain the failure.",
                           duration_ms=ms, metadata=meta)
    if explicit:
        why = ("by an explicit Deny — a Deny statement in the role's own policies, its permission "
               "boundary, or an AWS Organizations SCP. Adding an Allow will not override it")
        fix = ("Find the Deny that matches this action and resource: first the role's own policies and "
               "its permission boundary (IAM > Roles), then the SCPs on the account in AWS Organizations "
               "(the management account). Databricks also requires sts:AssumeRole to stay allowed by SCPs.")
    else:
        why = "because no policy of the principal allows it (an implicit deny)"
        fix = (f"Allow `{action}` on `{resource or '*'}` in the policy of `{principal or 'the role'}`, "
               "exactly as the Databricks cross-account policy for your VPC type grants it.")
    return CheckResult(
        "AWS Authorization Failure Detail", action or "decoded", Status.FAIL,
        (f"AWS refused `{action}` on `{resource or '?'}` for `{principal or '?'}` {why}."),
        duration_ms=ms, metadata=meta, recommendation=fix)


# ---------------------------------------------------------------------------
# The cross-account role
# ---------------------------------------------------------------------------

def _unread(name, target, why):
    return CheckResult(name, target, Status.SKIP, f"Not checked — {why}.",
                       metadata={SKIP_KIND_META: SKIP_UNVERIFIED})


def _other_account(api, arn):
    """The AWS account of `arn` when the read credential is in a different one ('' otherwise)."""
    who = (api.identity() or {}) if api is not None else {}
    acct = _account_of(arn)
    mine = who.get("account", "")
    return acct if (acct and mine and acct != mine) else ""


def check_cross_account_trust(api, role_arn, databricks_account_id):
    t0 = time.time()
    name = "Cross-Account Role Trust Policy"
    if not role_arn:
        return _unread(name, "(no role)", "the workspace's credential configuration (its cross-account "
                                          "role) was not read from the Databricks account API")
    other = _other_account(api, role_arn)
    if other:
        return _unread(name, role_arn, f"the role is in AWS account {other}, not the account of the read "
                                       "credential, so it cannot be read from here")
    rname = role_arn.split("/")[-1]
    got = api.call("iam", "get_role", RoleName=rname)
    if got["kind"] == "not_found":
        return CheckResult(
            name, role_arn, Status.FAIL,
            (f"The cross-account role `{rname}` named by the workspace's credential configuration does "
             "not exist, so Databricks cannot assume it and launches nothing."),
            metadata={"exists": False, "role": role_arn},
            recommendation=("Re-create the role with the name in the credential configuration, or "
                            "create a new credential configuration with an existing role and update "
                            "the workspace to use it (Account Console > Cloud resources > Credential "
                            "configuration)."))
    if not got["ok"]:
        return aws_unread_row(name, role_arn, got, f"IAM role `{rname}`")
    role = (got["data"] or {}).get("Role") or {}
    part = _partition(role_arn)
    accounts = DATABRICKS_AWS_ACCOUNTS[part]
    trusted, ext_ids, conditions_ok = False, set(), False
    for st in _statements(role.get("AssumeRolePolicyDocument")):
        if st.get("Effect") != "Allow" or not _action_matches(st, "sts:AssumeRole"):
            continue
        p = st.get("Principal")
        princ = [str(x) for x in _as_list(p.get("AWS") if isinstance(p, dict) else p)]
        if not any(x == "*" or x in accounts or _account_of(x) in accounts for x in princ):
            continue
        trusted = True
        ids = [str(v) for blk in (st.get("Condition") or {}).values()
               for k, vals in (blk or {}).items() if k.lower() == "sts:externalid" for v in _as_list(vals)]
        ext_ids.update(ids)
        if not databricks_account_id or databricks_account_id in ids:
            conditions_ok = True
    meta = {"role": role_arn, "databricks_principals": list(accounts), "trusted": trusted,
            "external_ids": sorted(ext_ids), "expected_external_id": databricks_account_id,
            "permissions_boundary": (role.get("PermissionsBoundary") or {}).get("PermissionsBoundaryArn", "")}
    ms = (time.time() - t0) * 1000
    fix = (f"Edit the trust policy of `{rname}` (IAM > Roles > {rname} > Trust relationships) to allow "
           f"sts:AssumeRole for principal `arn:{part}:iam::{accounts[0]}:root` with condition "
           f"StringEquals sts:ExternalId = `{databricks_account_id or '<your Databricks account id>'}`.")
    if not trusted:
        return CheckResult(
            name, role_arn, Status.FAIL,
            (f"The trust policy of `{rname}` does not let Databricks' AWS account "
             f"({' or '.join(accounts)}) assume it, so Databricks cannot launch any instance."),
            duration_ms=ms, metadata=meta, recommendation=fix)
    if not conditions_ok:
        return CheckResult(
            name, role_arn, Status.FAIL,
            (f"The trust policy of `{rname}` trusts Databricks' AWS account, but its sts:ExternalId "
             f"({', '.join(sorted(ext_ids)) or 'none'}) is not your Databricks account id "
             f"`{databricks_account_id}`, so the assume-role call is refused."),
            duration_ms=ms, metadata=meta, recommendation=fix)
    return CheckResult(
        name, role_arn, Status.PASS,
        (f"`{rname}` trusts Databricks' AWS account" + (f" with external id `{databricks_account_id}`"
                                                         if databricks_account_id else "")
         + ". An SCP that denies sts:AssumeRole would still block it; SCPs are not readable from here."),
        duration_ms=ms, metadata=meta)


def _boundary_docs(api, boundary_arn):
    if not boundary_arn:
        return None, None
    meta = api.call("iam", "get_policy", PolicyArn=boundary_arn)
    if not meta["ok"]:
        return None, meta
    ver = ((meta["data"] or {}).get("Policy") or {}).get("DefaultVersionId")
    v = api.call("iam", "get_policy_version", PolicyArn=boundary_arn, VersionId=ver)
    if not v["ok"]:
        return None, v
    return [_parse_policy(((v["data"] or {}).get("PolicyVersion") or {}).get("Document"))], None


def check_cross_account_permissions(api, role_arn, region, vpc_id="", sg_ids=(), managed_vpc=False,
                                    uses_spot=False, boundary_arn=""):
    t0 = time.time()
    name = "Cross-Account Role Permissions"
    if not role_arn:
        return _unread(name, "(no role)", "the workspace's cross-account role is not known")
    other = _other_account(api, role_arn)
    if other:
        return _unread(name, role_arn, f"the role is in AWS account {other}, not the account of the read "
                                       "credential")
    rname = role_arn.split("/")[-1]
    docs, err = _role_policy_documents(api, rname)
    if docs is None:
        if err and err.get("kind") == "not_found":
            return _unread(name, role_arn, f"role `{rname}` does not exist (see the trust policy row)")
        return aws_unread_row(name, role_arn, err, f"the policies of role `{rname}`")
    boundary, berr = _boundary_docs(api, boundary_arn)
    just_docs = [d for _n, d in docs]
    account, part = _account_of(role_arn), _partition(role_arn)
    ctx = launch_request_context(role_arn, region, account, part, vpc_id=vpc_id)
    missing, undecided = {}, {}
    for action, group in required_actions(managed_vpc=managed_vpc):
        v = _allows(just_docs, boundary, action, _resources(action, region, account, part, list(sg_ids)),
                    ctx, any_of=(group == "sg"))
        if v is False:
            missing.setdefault(group, []).append(action)
        elif v is None:
            undecided.setdefault(group, []).append(action)
    if "spot" in missing and not uses_spot:
        undecided.setdefault("spot_unused", []).extend(missing.pop("spot"))
    meta = {"role": role_arn, "policies": [n for n, _d in docs], "missing": missing,
            "undecided": undecided, "managed_vpc": managed_vpc, "uses_spot": uses_spot,
            "permissions_boundary": boundary_arn, "boundary_unread": bool(berr),
            "context_vpc": ctx.get("ec2:Vpc", ""), "security_groups": list(sg_ids)}
    ms = (time.time() - t0) * 1000
    caveat = " Organization SCPs are not evaluated here."
    if berr:
        caveat += f" The permission boundary `{boundary_arn}` could not be read, so it is not evaluated."
    pols = ", ".join(meta["policies"]) or "none attached"
    if missing:
        parts = [f"{', '.join(acts)} — {_GROUP_EFFECT[g]}" for g, acts in missing.items()]
        lead = "launch" in missing
        scoped = ""
        if lead and vpc_id and any(a in missing["launch"] for a in
                                   ("ec2:RunInstances", "ec2:AuthorizeSecurityGroupIngress")):
            scoped = (f" If the policy uses the custom-restrictions variant, check that its VPC and "
                      f"security-group conditions name this workspace's VPC `{vpc_id}`"
                      + (f" and security group(s) {', '.join(sg_ids)}" if sg_ids else "")
                      + ": a role restricted that way cannot be reused for another workspace.")
        return CheckResult(
            name, role_arn, Status.FAIL,
            (f"The cross-account role `{rname}` (policies: {pols}"
             + (f"; boundary `{boundary_arn}`" if boundary_arn and not berr else "")
             + ") is not allowed: " + "; ".join(parts) + "." + scoped + caveat),
            duration_ms=ms, metadata=meta,
            recommendation=_permissions_fix(rname, missing, managed_vpc))
    notes = []
    if undecided.get("spot_unused"):
        notes.append(f"it lacks the spot actions ({', '.join(undecided.pop('spot_unused'))}); this cluster "
                     "does not use spot, but a spot cluster would fail")
    rest = [a for acts in undecided.values() for a in acts]
    if rest:
        notes.append(f"{', '.join(rest[:8])}{' …' if len(rest) > 8 else ''} depend on policy conditions "
                     "this run cannot decide")
    return CheckResult(
        name, role_arn, Status.WARN if notes else Status.PASS,
        (f"The cross-account role `{rname}` is allowed every action Databricks documents for a "
         f"{'Databricks-managed' if managed_vpc else 'customer-managed'} VPC" + (
             "; but " + "; ".join(notes) if notes else "") + "." + caveat
         + " Databricks validated this role only when the credential configuration was created; a later "
           "edit to the role is not re-validated."),
        duration_ms=ms, metadata=meta)


def _permissions_fix(role_name, missing, managed_vpc):
    acts = sorted({a for g in missing.values() for a in g if a.startswith("ec2:")})
    lines = [f"Add the missing actions to the policy on `{role_name}` (IAM > Roles > {role_name} > "
             "Permissions). The complete policy for your VPC type is on "
             "docs.databricks.com/aws/en/admin/workspace/create-uc-workspace (Create a credential "
             f"configuration > Step 2, \"{'Databricks-managed VPC' if managed_vpc else 'Customer-managed VPC'}\")."]
    if acts:
        lines.append(json.dumps({"Version": "2012-10-17", "Statement": [
            {"Sid": "DatabricksMissingActions", "Effect": "Allow", "Action": acts, "Resource": "*"}]}))
    if any(a.startswith("iam:") for g in missing.values() for a in g):
        lines.append("Also restore the spot service-linked-role statement (iam:CreateServiceLinkedRole, "
                     "iam:PutRolePolicy on the AWSServiceRoleForEC2Spot role) from the same page.")
    lines.append("If a Deny statement or the role's permission boundary is what refuses them, an Allow "
                 "will not help: remove or narrow the Deny.")
    return "\n".join(lines)


# ---------------------------------------------------------------------------
# The cluster's instance profile
# ---------------------------------------------------------------------------

def check_instance_profile(api, instance_profile_arn, cross_account_role_arn=""):
    t0 = time.time()
    name = "Cluster Instance Profile"
    if not instance_profile_arn:
        return CheckResult(name, "(none)", Status.SKIP,
                           "Not applicable — the cluster has no instance profile.",
                           metadata={SKIP_KIND_META: SKIP_NOT_APPLICABLE})
    if api is None:
        return _unread(name, instance_profile_arn, "no AWS credential was provided")
    other = _other_account(api, instance_profile_arn)
    if other:
        return _unread(name, instance_profile_arn, f"the instance profile is in AWS account {other}, not "
                                                   "the account of the read credential")
    pname = instance_profile_arn.split("/")[-1]
    got = api.call("iam", "get_instance_profile", InstanceProfileName=pname)
    if got["kind"] == "not_found":
        return CheckResult(
            name, instance_profile_arn, Status.FAIL,
            f"Instance profile `{pname}` on the cluster does not exist, so EC2 rejects the launch.",
            metadata={"exists": False},
            recommendation=("Re-create the instance profile, or pick an existing one on the cluster "
                            "(Compute > the cluster > Advanced > Instance profile) and register it in "
                            "the workspace (Settings > Security > Instance profiles)."))
    if not got["ok"]:
        return aws_unread_row(name, instance_profile_arn, got, f"instance profile `{pname}`")
    roles = ((got["data"] or {}).get("InstanceProfile") or {}).get("Roles") or []
    if not roles:
        return CheckResult(
            name, instance_profile_arn, Status.FAIL,
            f"Instance profile `{pname}` contains no IAM role, so EC2 cannot attach it.",
            metadata={"roles": []},
            recommendation=(f"Add the role to the profile: `aws iam add-role-to-instance-profile "
                            f"--instance-profile-name {pname} --role-name <role>`."))
    role = roles[0]
    role_arn = role.get("Arn", "")
    problems, fix = [], []
    ec2_trusted = any(
        st.get("Effect") == "Allow" and _action_matches(st, "sts:AssumeRole")
        and "ec2.amazonaws.com" in [str(x) for x in _as_list(
            (st.get("Principal") or {}).get("Service") if isinstance(st.get("Principal"), dict) else [])]
        for st in _statements(role.get("AssumeRolePolicyDocument")))
    if not ec2_trusted:
        problems.append(f"its role `{role.get('RoleName')}` does not trust `ec2.amazonaws.com`, so the "
                        "instances cannot use it")
        fix.append(f"Add ec2.amazonaws.com as a trusted service of `{role.get('RoleName')}` "
                   "(IAM > Roles > Trust relationships).")
    pass_ok = None
    if cross_account_role_arn and not _other_account(api, cross_account_role_arn):
        xname = cross_account_role_arn.split("/")[-1]
        docs, err = _role_policy_documents(api, xname)
        if docs is not None:
            pass_ok = identity_policy_allows([d for _n, d in docs], "iam:PassRole", role_arn,
                                             {"aws:PrincipalArn": cross_account_role_arn,
                                              "iam:PassedToService": "ec2.amazonaws.com"})
            if pass_ok is False:
                problems.append(f"the cross-account role `{xname}` is not allowed iam:PassRole on "
                                f"`{role_arn}`, so Databricks cannot launch instances with it")
                fix.append(f"Add to the policy of `{xname}`: " + json.dumps(
                    {"Effect": "Allow", "Action": "iam:PassRole", "Resource": role_arn}))
    meta = {"instance_profile": instance_profile_arn, "role": role_arn, "ec2_trusted": ec2_trusted,
            "pass_role_allowed": pass_ok}
    ms = (time.time() - t0) * 1000
    if problems:
        return CheckResult(name, instance_profile_arn, Status.FAIL,
                           f"Instance profile `{pname}`: " + "; ".join(problems) + ".",
                           duration_ms=ms, metadata=meta, recommendation="\n".join(fix))
    msg = f"Instance profile `{pname}` holds role `{role.get('RoleName')}`, which trusts EC2"
    if pass_ok is True:
        msg += ", and the cross-account role may pass it"
    elif pass_ok is None:
        msg += "; whether the cross-account role may pass it was not decided"
    return CheckResult(name, instance_profile_arn, Status.PASS if pass_ok else Status.WARN, msg + ".",
                       duration_ms=ms, metadata=meta)


# ---------------------------------------------------------------------------
# The rows, together
# ---------------------------------------------------------------------------

AWS_LAUNCH_IAM_ROWS = (
    ("aws_instance_launch", "Cluster Instance Launch"),
    ("aws_auth_message", "AWS Authorization Failure Detail"),
    ("aws_xacct_trust", "Cross-Account Role Trust Policy"),
    ("aws_xacct_perms", "Cross-Account Role Permissions"),
    ("aws_instance_profile", "Cluster Instance Profile"),
)
IAM_ROW_KEYS = tuple(k for k, _l in AWS_LAUNCH_IAM_ROWS if k != "aws_instance_launch")


def run_launch_iam_checks(api, error_text, cluster_state, credentials, databricks_account_id="",
                          region="", vpc_id="", sg_ids=(), managed_vpc=False, credentials_unread=""):
    """{row_key: CheckResult} for the launch side. `credentials` = {"role_arn", ...} from the
    workspace's credential configuration, or {} when it was not read."""
    cs = cluster_state or {}
    attrs = cs.get("aws_attributes") or {}
    role = (credentials or {}).get("role_arn", "")
    rows = {"aws_instance_launch": check_instance_launch(api, cs),
            "aws_auth_message": check_authorization_message(api, error_text, cs)}
    if not role:
        why = credentials_unread or "the workspace's credential configuration was not read"
        rows["aws_xacct_trust"] = _unread("Cross-Account Role Trust Policy", "(no role)", why)
        rows["aws_xacct_perms"] = _unread("Cross-Account Role Permissions", "(no role)", why)
    else:
        rows["aws_xacct_trust"] = check_cross_account_trust(api, role, databricks_account_id)
        boundary = (rows["aws_xacct_trust"].metadata or {}).get("permissions_boundary", "")
        rows["aws_xacct_perms"] = check_cross_account_permissions(
            api, role, region or getattr(api, "region", ""), vpc_id=vpc_id, sg_ids=sg_ids,
            managed_vpc=managed_vpc, boundary_arn=boundary,
            uses_spot=str(attrs.get("availability") or "").upper().startswith("SPOT"))
    rows["aws_instance_profile"] = check_instance_profile(api, attrs.get("instance_profile_arn", ""), role)
    return rows


def launch_iam_unread_rows(cluster_state, reason, error_text=""):
    """The rows for a run that makes no AWS call: what Databricks alone can say."""
    rows = {"aws_instance_launch": check_instance_launch(None, cluster_state),
            "aws_auth_message": check_authorization_message(None, error_text, cluster_state)}
    for key, label in AWS_LAUNCH_IAM_ROWS[2:]:
        rows[key] = CheckResult(label, "(not read)", Status.SKIP, f"Not checked — {reason}.",
                                metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    return rows
