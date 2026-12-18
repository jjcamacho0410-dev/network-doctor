# Changelog

The version shown in the footer of every report is the version you are running.
Quote it if you need help with a result.

## Unreleased

### Changed

- **The skill's description fits the Agent Skills limit.** It is now a short summary
  of what it does and when to use it (under the 1,024-character limit of the Agent Skills
  specification Genie Code follows); it was about 11,000 characters. The rules it held are
  unchanged and now sit at the top of the skill's instructions, which Genie Code reads in full
  once it picks the skill.

### Fixed

- **The dashboard no longer fails to render** for a run whose only unsettled layers were not
  individual checks (for example a skipped access check); it raised an error instead.
- **"Cloud provider launch failure: UnauthorizedOperation …" on AWS is diagnosed as a cluster that
  will not start.** It was routed to the connectivity diagnosis.

### Added

- **A cluster that will not start on AWS: the IAM side.** The cluster-start diagnosis now first
  settles whether EC2 launched an instance at all. A start refused at the launch call never creates
  one, so security groups and routes cannot have caused it. It then reads the IAM objects that decide
  the launch: the workspace's cross-account role (its trust in Databricks' AWS account with your
  account id as external id, and its policies and permission boundary against the action list
  Databricks documents for your VPC type, including the custom-restrictions variant scoped to one VPC
  and security group), the cluster's instance profile (it exists, trusts EC2, and the cross-account
  role may pass it), and, when the error carries one, AWS's encoded authorization failure, decoded
  into the exact refused action. A missing action is reported by what it breaks: launch, fleet
  clusters, spot, pools, or EBS autoscaling. When nothing it reads refuses the launch, it says so and
  names what is left (an AWS Organizations SCP, a quota, a KMS key) instead of guessing. The read-only
  policy gains `iam:GetInstanceProfile`; `sts:DecodeAuthorizationMessage` is optional.

- **Databricks on AWS.** The same three diagnoses — connectivity, storage / Unity Catalog access,
  and a cluster that will not start — now run on AWS workspaces, through the same conversation and
  the same report. The cloud is detected from the workspace hostname. On classic compute it reads
  the workspace VPC (security groups, network ACLs, routes, NAT and transit gateways, peering, VPC
  endpoints, Route 53, AWS Network Firewall); on serverless, the Databricks account's network policy
  and NCC private endpoint rules; for storage errors, the bucket policy against the compute plane
  in use, the storage credential's IAM role, and the KMS key. It needs a read-only AWS credential in
  a secret scope (the exact Describe / Get / List policy is in `reference/PATH_AWS.md`), and checks
  that credential can read everything before it diagnoses. Verified on a live AWS workspace with
  a customer-managed VPC, against faults injected one at a time on all three paths, and by offline
  tests. Azure diagnoses are unchanged (an offline snapshot of their behaviour is part of the
  tests). One visible effect on Azure: a diagnosis saved before this update is reported as produced
  by an older build and is re-run rather than shown again, as after any update of the engine.

- **The tool checks it can read your Azure setup before it diagnoses.** On a deep run it
  confirms the service principal can read every resource the diagnosis uses. If something is
  missing it stops, with no diagnosis, and asks one question: which resources, what lives
  there and why, and one read-only Reader command per resource. Answer `retry` once granted,
  or `simple` to continue without reading Azure. Reader on the resource groups that cover
  everything is enough; the subscription is read only where something is listed across it,
  and the question says why. A connectivity run on a classic cluster always
  needs read on the subscription, because private DNS zones are listed across it and a list
  limited to some resource groups cannot show that no other zone exists.
- **A cluster that will not start now has a Databricks-only report.** Choosing `simple` at that
  question, or answering `none` to the credential, reads only your error text and the
  cluster's termination reason and events from Databricks. Every Azure row says "Not checked"
  and the diagnosis never blames an Azure object. Before, `none` produced a failed Azure read.
  If you name the cluster in your message, it is found by name; otherwise you are asked
  once for its id.

### Fixed

- **The grant command in the access check runs as printed.** It names the service
  principal by its object id. Before, it used the application id from your secret scope,
  which Databricks hides in notebook output, so the command showed `[REDACTED]`.
- **The cluster-start report without Azure reads quotes what Databricks recorded.** It uses
  the cluster's own termination reason and health-check code, shows its last start as one
  line of events, and its headline says the start failed instead of "nothing blocking".

- **An unreadable route table is no longer reported as clean.** "Outbound to www.databricks.com"
  and "Forced-Tunnel Firewall Egress" now say "Not checked" instead of passing.
- **The firewall and storage account are now found with Reader on resource groups only.** The
  search always includes the workspace's subscription and each peered network's subscription.

- **Installation now works as documented, entirely in the UI.** Genie Code loads a skill
  from a subfolder of a registered skills folder. With `SKILL.md` at the repository root, a
  Git folder clone was never loaded, and Genie answered with generic "possible causes"
  instead of running the diagnosis. The skill now lives in `network-doctor/` inside the
  repository. You clone the repository as a Git folder and register that folder under
  Genie Code → Customizations → Skills → Add skill. Updating is a `Pull`. If you installed
  with the old steps, delete the Git folder you cloned into `.assistant/skills` and follow
  the README again.
- **A storage error on a table now runs the storage diagnosis.** When a query such as
  `SELECT * FROM catalog.schema.table` failed on serverless with the error Databricks reports
  for a rejected storage read (`cloud: adlgen2 … statusCode: 403, statusMessage: Forbidden`),
  the tool treated the table name as a network host. It probed it as one and never looked at
  the storage account. The table is now recognised, resolved to its storage account, and the
  storage firewall, network perimeter and Access Connector rules are checked.
- **You confirm the compute.** The question "serverless or classic?" is always put to you,
  even when your message already names one, because it decides where every probe runs.
- **A serverless egress answer is what did not get through, and where.** When serverless
  cannot reach a destination, the chat says which network policy attached to your workspace
  does not allow it and where that list is in the Account Console, and nothing else: no
  other destination to allow, no advice on how to set the policy. When your Databricks
  account could not be read, the chat says so in one line with the path of the read-only
  script an account admin can run. The full options are in the dashboard.
- **A table's Access Connector is the one Unity Catalog actually uses.** The storage
  diagnosis traced the identity from the catalog or the metastore default, so a table under
  an external location with its own credential had its role assignments read for the wrong
  connector, or not at all, and the run ended without a cause. The connector now comes from
  the external location that covers the table's path, and a missing role is reported with
  the connector, the credential and the external location named.

## 1.1.0 — 2026-09-07

### Changed

- **The Azure configuration is read only LIVE — there is no offline snapshot mode.** A
  cluster-start or connectivity problem is read from your configuration as it is now. When the
  notebook cannot reach Azure Resource Manager, the tool names the exact egress to enable —
  outbound HTTPS to `management.azure.com` and `login.microsoftonline.com` (serverless: Account
  Console > Settings > Network; classic: the data-plane subnet's route table / NSG / firewall)
  — and you re-run for a live diagnosis. If your security policy forbids that egress, the report
  says the Azure layer was not inspected.

### Fixed

- **Cluster-start error codes route to the cluster-start diagnosis.** A paste of only the Azure
  termination code — `NPIP_TUNNEL_SETUP_FAILURE`, `NETWORK_CONFIGURATION_FAILURE`,
  `SUBNET_EXHAUSTED_FAILURE`, `CONTROL_PLANE_REQUEST_FAILURE`, `DRIVER_UNREACHABLE`,
  `SECURITY_DAEMON_REGISTRATION_EXCEPTION` — with no prose is classified as a cluster-start
  (Azure-config) problem rather than a connectivity one.
- **A blackhole default route leads the cluster-start diagnosis.** When the data-plane subnet's
  `0.0.0.0/0` route is a blackhole (next hop `None`), it is named as the root cause of a cluster
  that cannot bootstrap, with the fix (correct the route table) named first.

## 1.0.0 — 2026-09-01

First release for customers outside Databricks.

### What it does

- Diagnoses three families of Azure Databricks network failure, classified from your own
  description in any language: **connectivity** from a cluster or serverless warehouse to a
  data source, **storage / Unity Catalog access** errors that look like permissions problems
  but are not, and **classic cluster start / NHC** failures.
- Reads your real Azure configuration through a read-only service principal — NSGs, route
  tables, peerings, Azure Firewall policies, Private Endpoints, Private DNS zones, storage
  network settings — plus the serverless NCC and egress policy at the Databricks account
  layer, and traces the actual egress path rather than checking layers in isolation.
- Correlates the results with deterministic rules into a ranked diagnosis: the same evidence
  produces the same primary cause every run, with a stable fix order.
- Reports what it could **not** verify. A layer it had no credentials for, or no permission
  to read, is listed as unverified rather than quietly passed.
- Saves an HTML dashboard and a structured JSON report in your workspace.

### Behaviour worth knowing

- **It asks one question at a time**, and never proposes a cause before it has run checks
  against your infrastructure.
- **The diagnosis is delivered as text in the chat.** The dashboard is extra detail, not the
  deliverable: it is drawn by a notebook cell, and if that does not render you still have the
  complete answer — the cause, the fix, the checks that failed with their messages, and every
  layer that was not checked, all named in the conversation.
- **One diagnosis covers one compute plane — serverless or classic, never both.** They are
  different networks: classic egresses through your VNet, serverless does not touch it and is
  governed by your Databricks account's network policy. If both are failing, run one
  diagnosis for each and get two correct answers instead of one that mixes them up.
- **It asks how far to go before it asks you for anything.** On a connectivity or storage
  problem the first question is `simple` (needs no Azure credential — probes from inside
  your workspace, and on classic from inside your VNet) or `deep` (that plus your Azure
  network configuration, which needs the workspace resource id and a read-only service
  principal). The report always names the layers left unverified. Two honest caveats: the
  upgrade from simple to deep is a **fresh run**, not a continuation; and on a storage /
  Unity Catalog error `simple` is thin, because almost everything that decides those is read
  from Azure. A cluster-start problem is not asked at all, because it has no credential-free
  version.
- **"I don't have a service principal" is an answer.** It replies with the exact CLI
  commands to create the secret scope, keeps the question open, and continues where it left
  off when you come back with the scope name. If you still can't produce one, it stops
  asking and gives you the simple analysis rather than the same question again.
- **Credentials are handled by name only.** You give it the name of a Databricks secret
  scope; values are read at runtime and never printed, logged, or written into a report.
- **Azure is read-only** — GET requests only, nothing in Azure is ever modified. On the
  Databricks side the only thing written is the saved report, and **no compute is ever
  created**: the classic probes run on a cluster you started, addressed by the id you gave.
  Declining to start one costs you the in-VNet probes and nothing else.
- **Every check row says which network it was measured on.** The report's checks table has a
  **Measured on** column: for the classic probes it names the cluster that ran them and
  whether that machine was confirmed to be inside your VNet. A probe measures the network of
  the machine that runs it, so this is what makes a diagnosis checkable by hand.
- **`Reader` is the only Azure role it needs.** Subscription scope gives the fullest
  coverage; resource-group scope works with less.

### Known limitations

- **Azure only.** The Azure-configuration and NCC checks are specific to Azure Databricks.
- **Classic-compute probes need a cluster you start.** The probes must run inside your VNet,
  so they run on one of your classic clusters and the tool asks for its id — it never creates
  compute. Without a running cluster the network-path probes do not run, and the report says
  which layers that leaves unverified. An id that is not actually RUNNING produces those same
  unverified rows rather than a measurement taken somewhere else.
- **Serverless diagnosis is account-layer.** Serverless compute does not egress through your
  workspace VNet, so VNet findings do not apply to it and the tool will not claim they do.
  Inspecting the NCC needs a service principal that is a Databricks account admin; without
  it the NCC is reported as not inspected.
- **Coverage follows the service principal's scope.** Anything outside it comes back
  unverified, by design rather than as a failure.
- **Public Azure only.** The Azure endpoints are `management.azure.com` and
  `login.microsoftonline.com`; sovereign clouds (Azure Government, Azure China) are neither
  supported nor tested.
- **Reports accumulate.** They are written to
  `/Workspace/Users/<you>/network_doctor_reports/` and never cleaned up automatically. A
  report names the Azure resources it read (subnets, NSGs, storage accounts, IP ranges), so
  review one before sending it outside your organisation.
