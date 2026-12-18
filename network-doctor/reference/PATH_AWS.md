# Databricks on AWS (reference)

Open this when `run_network_doctor()` returns `"cloud": "aws"` (every AWS result carries it, and
`result["reference_doc"]` points here). The driver detects the cloud from the workspace hostname
(`*.cloud.databricks.com` is AWS), so you never choose it. The call protocol is the one in SKILL.md
Step 1b — NEED_INPUT → IN_PROGRESS → DONE, one question at a time, relayed VERBATIM — and every SKILL.md
STOP rule applies unchanged. This file covers only what is different on AWS.

## What is read, and with which credential

| Layer | What it holds | Credential (by secret-scope KEY NAME only) |
|---|---|---|
| **Workspace VPC** (classic compute) | security groups, network ACLs, route tables, NAT / internet / transit gateways, peering, VPC endpoints, VPC DNS settings, Route 53 private zones and Resolver rules, AWS Network Firewall | a **read-only AWS credential**: `aws-access-key-id`, `aws-secret-access-key`, and optionally `aws-role-arn` (a read-only role the key assumes) |
| **S3 / IAM / KMS** (storage errors) | the bucket, its policy and encryption, the S3 endpoint policy, the storage credential's IAM role (trust + permissions), the KMS key policy | the same read-only AWS credential |
| **IAM launch side** (cluster start) | the workspace's cross-account IAM role (trust + permissions + permission boundary), the cluster's instance profile and its role, the EC2 instances tagged with the cluster id | the same read-only AWS credential (the role must be in the credential's AWS account; otherwise those rows read "Not checked") |
| **Databricks account** (accounts.cloud.databricks.com; `.us` for GovCloud) | the workspace's credential configuration (which cross-account IAM role it uses), the workspace network configuration and Databricks' own validation of it, back-end PrivateLink registrations, private access settings, the serverless network policy, NCC private endpoint rules | a **Databricks service principal that is an account admin**: `databricks-client-id`, `databricks-client-secret` (OAuth M2M; create the OAuth secret with scope **All APIs** and access **Read-only**: every account call is a read. The driver asks for the token with `all-apis:read`, and with `all-apis` only if the secret refuses that scope). This is a Databricks grant; no AWS permission reads this layer |

Pass only names: `answers={'aws_scope': '<scope>'}` for the AWS credential, and
`answers={'account_id': '<uuid>', 'account_scope': '<scope>'}` for the account layer (`account_scope`
may be omitted when both live in the same scope). The Azure key names (`sp_scope`, `sp_declined`) are
accepted as aliases, but prefer the AWS ones. Never pass a value; if the customer pastes one, stop, do not
echo it, and tell them to rotate it (SKILL.md rule 6).

## Questions the driver asks (relay each one verbatim)

| Path | In order |
|---|---|
| **A** connectivity | `analysis_depth` → `target_host` (if not in the message) → `compute_type` → classic: `cluster_id` → deep classic: `aws_scope` → `vpc_id` (only if no running cluster) → `aws_region` (only if no cluster names it). Serverless: after the probes FAIL, ONE offer for the account layer (`account_id` + `account_scope`), with `result["interim_finding"]`, relay the finding first. |
| **B** storage / UC | `analysis_depth` → `full_table` or `bucket` → `compute_type` → deep: `aws_scope` → serverless: `account_id` (optional) → classic: `vpc_id` / `cluster_id` |
| **C** cluster start | `cluster_id` (if not in the message) → `aws_scope` (`none` = the Databricks-only report) → `account_id` (`none` = the driver asks for `vpc_id` + `security_group_id` instead) → `aws_region` (only without the account) |

`create` on any credential question returns the setup walkthrough as a NEED_INPUT question: relay it
verbatim; the ask stays open. A question two replies did not answer gets a default (`deep`; no
credential → `simple`; no cluster → `none`), except the compute plane, which stops the run — never pick
`serverless` or `classic` for the customer.

## The read-access check (`aws_gate`)

Before any finding, on a deep run, the driver checks the AWS credential can read what the diagnosis
reads (EC2 `DryRun` for the VPC reads; cheap real reads for Route 53, Network Firewall, S3 and IAM). On
a gap it returns NEED_INPUT with ONE question whose id is `aws_gate`: the missing actions, what each one
holds, the complete read-only policy below as JSON, and the exact `aws iam put-user-policy` /
`put-role-policy` command for the principal in use. Relay it VERBATIM, present NO diagnosis, and pass
`answers={'aws_gate': 'retry'}` once attached, or `{'aws_gate': 'simple'}`. A refusal met DURING the
checks discards them and returns the same question.

Two outcomes are NOT permission findings and the driver says so: AWS rejecting the credential itself
(wrong key, expired session — granting more access would not help), and **no network path to the AWS
API** from this runtime. The latter returns NEED_INPUT `egress_enabled`: relay the hosts to allow
(`ec2.<region>.amazonaws.com`, `sts.<region>.amazonaws.com`, `s3.<region>.amazonaws.com`,
`route53.amazonaws.com`, `iam.amazonaws.com`), then `ready` to retry or `none` to continue with the AWS
layer reported as not inspected. On serverless with a restricted network policy, the policy must list
those exact names: an allowed destination `amazonaws.com` does not cover its subdomains (verified on a
live workspace: with only `amazonaws.com` allowed, `ec2.<region>.amazonaws.com` was unreachable). When
the doctor runs on a classic cluster inside the workspace VPC, the block can be the fault being
diagnosed (for example an interface endpoint whose security group drops the cluster's subnet); run it
from serverless to read the VPC from outside.

## The read-only IAM policy

Every action is Describe / Get / List on configuration metadata; none reads object data, and none
writes. This is what the `aws_gate` question hands over (generated from `aws_api.AWS_READ_ACTIONS`).

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "NetworkDoctorReadOnly",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeDhcpOptions",
        "ec2:DescribeInstances",
        "ec2:DescribeInternetGateways",
        "ec2:DescribeManagedPrefixLists",
        "ec2:DescribeNatGateways",
        "ec2:DescribeNetworkAcls",
        "ec2:DescribeNetworkInterfaces",
        "ec2:DescribeRouteTables",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSubnets",
        "ec2:DescribeTransitGatewayAttachments",
        "ec2:DescribeTransitGatewayRouteTables",
        "ec2:DescribeVpcAttribute",
        "ec2:DescribeVpcEndpoints",
        "ec2:DescribeVpcPeeringConnections",
        "ec2:DescribeVpcs",
        "ec2:GetManagedPrefixListEntries",
        "ec2:SearchTransitGatewayRoutes",
        "iam:GetInstanceProfile",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:GetRole",
        "iam:GetRolePolicy",
        "iam:ListAttachedRolePolicies",
        "iam:ListRolePolicies",
        "kms:DescribeKey",
        "kms:GetKeyPolicy",
        "network-firewall:DescribeFirewall",
        "network-firewall:DescribeFirewallPolicy",
        "network-firewall:DescribeRuleGroup",
        "network-firewall:ListFirewalls",
        "route53:GetHostedZone",
        "route53:ListHostedZonesByVPC",
        "route53:ListResourceRecordSets",
        "route53resolver:ListResolverEndpoints",
        "route53resolver:ListResolverRuleAssociations",
        "route53resolver:ListResolverRules",
        "s3:GetBucketLocation",
        "s3:GetBucketPolicy",
        "s3:GetBucketPublicAccessBlock",
        "s3:GetEncryptionConfiguration"
      ],
      "Resource": "*"
    }
  ]
}
```

**Optional, Path C:** `sts:DecodeAuthorizationMessage`. It changes nothing, but it is not a Describe /
Get / List call, so it is not in the policy above. When a cluster's AWS error carries an "Encoded
authorization failure message", this one action lets the doctor decode it and name the exact refused
action, resource and principal, and whether an explicit Deny (an SCP or a permission boundary) refused
it. Without it, that row reads "Not decoded" and the rest of the diagnosis still runs.

`AmazonVPCReadOnlyAccess` + `AmazonRoute53ReadOnlyAccess` + `AWSNetworkFirewallReadOnlyAccess` cover
most of it but not the transit gateway, Resolver, S3, IAM or KMS reads. Do not suggest `ReadOnlyAccess`:
it also grants data reads (DynamoDB items, log events) that this tool never needs.

## What each path checks

**Path A, classic** — the probes run on the customer's running cluster (never this session, never a
cluster we create). Then, on deep runs: VPC DNS (DNS resolution / hostnames, custom DHCP DNS servers,
private hosted zones that shadow the name, Resolver forwarding rules), the security group (allows only;
a rule to an unresolvable group or prefix list is "undecided", not "blocked"), the network ACL (stateless:
the reply needs its own inbound rule), the route (longest prefix, blackhole, a public destination sent
straight to an internet gateway), peering / transit gateway (state, return route, transit gateway route
table), VPC endpoints (gateway endpoint on the workspace route tables; interface endpoint private DNS and
security group; custom endpoint policy), the default egress path followed hop by hop (NAT gateway in its
own public subnet → internet gateway, or through a Network Firewall endpoint), and the firewall's
domain-list verdict for the destination.

**Path A, serverless** — serverless never uses the customer VPC, so no VPC row applies. The probes run
in this session; on failure the account layer decides: the network policy's egress allow-list (public
destinations), the NCC private endpoint rules (a destination in a VPC or a private AWS service — rules
must be ESTABLISHED and enabled), and otherwise the destination's own firewall, which must allow the
Databricks serverless addresses published at https://www.databricks.com/networking/v1/ip-ranges.json.

**Path B** — network before IAM. The Unity Catalog chain (table → external location by longest prefix →
storage credential → IAM role), read with GETs only. Unity Catalog's `validate-storage-credentials` is
deliberately NOT called: it is a POST that, on a live workspace, tried to provision file-event resources
(`sns:CreateTopic`) in the customer's account even with `read_only: true`. Then: the bucket (exists, region, SSE-KMS),
the serverless network policy (a restricted policy allows external-location buckets in the workspace's
region implicitly; cross-region buckets and direct paths must be listed), the **bucket policy**, evaluated
against the compute plane in use — classic arrives through the workspace's S3 gateway endpoint or its NAT
address, serverless through Databricks-managed endpoints whose ids are not the customer's — the S3
endpoint policy (classic), the role's trust policy (Unity Catalog master role + itself, with the
credential's external id; `0000` left in place is the classic failure), its S3 permissions, and the KMS
key policy. A bucket policy that excludes one plane is why the same table works on classic and fails on
serverless.

**Path C** — first, the LAUNCH side: a classic start fails either at the launch call (Databricks
assumes the cross-account role and calls EC2 RunInstances / CreateFleet; refused → no instance ever
exists) or after it (the instances boot and must reach the control plane). The driver settles which
by asking EC2 for instances tagged `ClusterId=<cluster id>` (terminated ones stay listed for about an
hour; after that the row says "Not settled" rather than "none launched") and by the instance id
Databricks names in the termination reason. "No instance" is evidence, not proof of IAM: capacity,
quota, KMS, a full subnet and a rejected launch parameter also stop the launch. So it reads the IAM
objects themselves: the encoded authorization failure in the error, decoded (exact action and
resource; explicit vs implicit deny); the cross-account role from the workspace's credential
configuration: its trust (Databricks' AWS account `414351767826` — GovCloud `044793339203` /
`170661010020` — with `sts:ExternalId` = the Databricks account id) and its policies plus permission
boundary against the documented action list for the VPC type
(docs.databricks.com/aws/en/admin/workspace/create-uc-workspace), evaluated with the context
Databricks really sends (`Vendor=Databricks` tags, the workspace VPC and security groups, the AMI
owner `601306020600`), so the custom-restrictions variant scoped to another VPC or region is caught; a
missing action is reported by what it breaks (launch, fleet, spot — only for a spot cluster — pools,
EBS autoscaling); and the cluster's instance profile (exists, holds a role, the role trusts
`ec2.amazonaws.com`, the cross-account role may `iam:PassRole` it). When no instance launched,
boot-time network findings (security groups, ACLs, routes, DNS, endpoints) are kept but demoted: they
did not stop this start. Then the network side: the termination code (capacity / quota codes are
named as NOT network), the workspace network configuration from the account API (Databricks marks it `BROKEN` with its own
messages), VPC DNS settings, the subnets (two or more, distinct zones, /17–/26, free addresses), the
required security-group rules (all TCP/UDP to and from itself; outbound 443, 8443–8445, 3306, 8446–8451;
6666 with PrivateLink), network ACLs, the default egress path, the S3 / STS / Kinesis endpoints,
back-end PrivateLink (registered endpoints present, available, private DNS on, reachable on 443 / 6666 /
8443), and a Network Firewall's allow-list for what a booting cluster needs. `none` to the credential
gives the Databricks-only report: the termination reason and events, every AWS row "Not checked", no
AWS object named as the cause.

## Presenting

Exactly as SKILL.md rule 3: confirmation questions first, then `result["chat_prescription"]` verbatim,
then `displayHTML(nd_render_dashboard(result["session_path"]))`, then `result["dashboard_pointer"]`.
On Path C, never restate "no instance was launched" as "so it is IAM", or "an instance launched" as
"so it is the network": the report already says which phase failed and what that rules in and out,
and names a cause only where an object it read says so.
Lead every call cell with the `# Safe: ...` comment the driver prints for AWS (it names AWS
Describe/Get/List calls instead of Azure ARM GETs).

## Known limits (say them when they matter; do not guess past them)

- Organization SCPs are not evaluated (they live in the management account); the IAM rows say so. On
  Path C, when the cross-account role allows everything documented but the launch was refused or no
  instance launched, the report names an SCP denying `sts:AssumeRole` or an EC2 launch action as what
  remains, and points at the CloudTrail `RunInstances` / `CreateFleet` event, which carries the exact
  refusal. Permission boundaries ARE evaluated for the cross-account role; on Path B they are not.
- Databricks validates the cross-account role only when the credential configuration is created; an
  edit to the role afterwards is not re-validated by Databricks, which is why this is read live.
- The peer side of a peering connection or a transit gateway in another account is not read; those rows
  are WARN, naming what was not verified.
- AWS Network Firewall: only stateful domain-list rule groups are evaluated; Suricata and 5-tuple rules
  give "undecided".
- Serverless egress to an AWS API endpoint (EC2, STS, IAM, Route 53) under a restricted network policy is
  not documented; if the reachability probe fails, the driver says so and asks for the egress.
- A credential value pasted into any answer is dropped, never stored or repeated, and the customer is
  told to rotate it (SKILL.md rule 6 holds on AWS too).
- Google Cloud workspaces are refused with a plain message; there is no GCP engine.
- Account-console click paths in the prescriptions follow the documentation at the time of writing and
  are not verified against every account-console version.
- Not field-verified yet: the AWS engine is covered by offline tests against the AWS API's own request
  schemas, not yet by runs against real broken workspaces.
