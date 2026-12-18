"""Read-only access to the customer's AWS account, for Databricks on AWS.

The AWS counterpart of the Azure ARM helpers: credentials are read from a Databricks
secret scope BY KEY NAME, every call is a Describe/Get/List, and nothing in AWS is ever
created, modified or deleted.

Three things live here because every AWS check needs them:

  * `load_aws_credentials_from_secrets` - the secret-scope contract (names only).
  * `AwsApi` - one funnel for every AWS call. It classifies a failure as DENIED (the
    credential is valid but may not read this), CREDENTIALS (AWS rejected the
    credential itself) or UNREACHABLE (this runtime has no network path to the AWS
    endpoint), and records denials in a ledger. Those three are different findings with
    different fixes, and an unreadable object must never be reported as an absent one.
  * `aws_read_gate` - before any check runs, verify the credential can read what the
    diagnosis reads, so a permission gap stops the run instead of shaping its answer.

Uses `boto3`, which is preinstalled on Databricks Runtime and on the serverless
environment - there is still nothing to `%pip install`. The import is deferred and
guarded so a runtime without it yields an honest "not checked" instead of a traceback.
"""

import json
import re as _re


class AwsSecretReferenceError(ValueError):
    """Raised when AWS credential secret references are missing or unreadable."""


# Key NAMES inside the secret scope. The first two are required; the others are
# optional and simply absent in the common case.
DEFAULT_AWS_SECRET_KEYS = {
    "access_key_id_key": "aws-access-key-id",
    "secret_access_key_key": "aws-secret-access-key",
    "session_token_key": "aws-session-token",
    "role_arn_key": "aws-role-arn",
}
_OPTIONAL_AWS_SECRET_KEYS = ("session_token_key", "role_arn_key")

# The Databricks service principal that reads the ACCOUNT API on AWS. On Azure one
# Entra principal serves both layers; on AWS the account API is authenticated with
# Databricks OAuth, so it is a second pair of names (same scope by default).
DEFAULT_ACCOUNT_SECRET_KEYS = {
    "client_id_key": "databricks-client-id",
    "client_secret_key": "databricks-client-secret",
}

AWS_ACCOUNT_HOST = "https://accounts.cloud.databricks.com"

_REGION_RE = _re.compile(r"^(?:us|eu|ap|sa|ca|me|af|il|mx)(?:-gov)?-[a-z]+-\d$")


def is_aws_region(value):
    return bool(_REGION_RE.match(str(value or "").strip().lower()))


def aws_partition(region):
    r = str(region or "").lower()
    if r.startswith("us-gov-"):
        return "aws-us-gov"
    if r.startswith("cn-"):
        return "aws-cn"
    return "aws"


def normalize_aws_secret_ref(secret_ref):
    """Validate and normalize a secret-scope reference for the AWS read credential.

    `secret_ref` carries NAMES only: {"scope": ..., and optionally the *_key names}.
    """
    if not isinstance(secret_ref, dict):
        raise AwsSecretReferenceError("AWS credential secret reference must be a dictionary.")
    scope = str(secret_ref.get("scope") or "").strip()
    if not scope:
        raise AwsSecretReferenceError(
            "AWS credential secret reference is missing the secret scope name.")
    out = {"scope": scope}
    for field, default in DEFAULT_AWS_SECRET_KEYS.items():
        out[field] = str(secret_ref.get(field) or default).strip()
    return out


def _read_secret(dbutils_obj, scope, key):
    value = dbutils_obj.secrets.get(scope=scope, key=key)
    return str(value).strip() if value is not None else ""


def load_aws_credentials_from_secrets(dbutils_obj, secret_ref):
    """Load the AWS read credential from Databricks Secrets using key NAMES.

    Returns {"access_key_id", "secret_access_key", "session_token", "role_arn"}. Values
    are held in memory for the run and never printed or persisted.
    """
    if dbutils_obj is None or not hasattr(dbutils_obj, "secrets"):
        raise AwsSecretReferenceError("dbutils.secrets is required to load AWS credentials.")
    ref = normalize_aws_secret_ref(secret_ref)
    out = {}
    for field, name in (("access_key_id_key", "access_key_id"),
                        ("secret_access_key_key", "secret_access_key")):
        try:
            value = _read_secret(dbutils_obj, ref["scope"], ref[field])
        except Exception as exc:
            raise AwsSecretReferenceError(
                f"Could not read `{ref[field]}` from secret scope '{ref['scope']}'. Verify the "
                "scope name, the key name and the secret ACLs.") from exc
        if not value:
            raise AwsSecretReferenceError(
                f"`{ref[field]}` in secret scope '{ref['scope']}' is empty.")
        out[name] = value
    for field in _OPTIONAL_AWS_SECRET_KEYS:
        name = field[:-len("_key")]
        try:
            out[name] = _read_secret(dbutils_obj, ref["scope"], ref[field])
        except Exception:
            out[name] = ""     # optional: absent is the common case
    return out


def load_account_sp_from_secrets(dbutils_obj, secret_ref):
    """Load the Databricks service principal (OAuth client id/secret) for the account API."""
    if dbutils_obj is None or not hasattr(dbutils_obj, "secrets"):
        raise AwsSecretReferenceError("dbutils.secrets is required to load the account credential.")
    scope = str((secret_ref or {}).get("scope") or "").strip()
    if not scope:
        raise AwsSecretReferenceError("The account credential is missing the secret scope name.")
    out = {}
    for field, default in DEFAULT_ACCOUNT_SECRET_KEYS.items():
        key = str((secret_ref or {}).get(field) or default).strip()
        try:
            value = _read_secret(dbutils_obj, scope, key)
        except Exception as exc:
            raise AwsSecretReferenceError(
                f"Could not read `{key}` from secret scope '{scope}'. Verify the scope name, "
                "the key name and the secret ACLs.") from exc
        if not value:
            raise AwsSecretReferenceError(f"`{key}` in secret scope '{scope}' is empty.")
        out[field[:-len("_key")]] = value
    return out


class _TokenResult(str):
    """The token IS the value (empty on failure); `.error` carries why it failed.

    Same shape as storage_access_checks._ArmTokenResult so callers treat both alike.
    """

    def __new__(cls, token, error=""):
        obj = super().__new__(cls, token or "")
        obj._error = error or ""
        return obj

    @property
    def token(self):
        return str(self)

    @property
    def error(self):
        return self._error

    def __getitem__(self, key):
        if key == "token":
            return str(self)
        if key == "error":
            return self._error
        return super().__getitem__(key)


def get_aws_account_token(account_id, client_id, client_secret, account_host=AWS_ACCOUNT_HOST,
                          timeout=15):
    """Mint a Databricks ACCOUNT API token (OAuth M2M, client credentials) on AWS.

    The service principal must be an account admin to read the network objects. A 401
    here is a wrong client id/secret or account id; it says nothing about roles.

    Every account call the doctor makes is a GET, so it asks for the read-only scope
    `all-apis:read` first. A token cannot exceed the scopes of the secret it is minted
    from, and an older secret created before scope selection may carry only `all-apis`;
    only when the endpoint refuses the scope itself does it ask for `all-apis`.
    """
    if not (account_id and client_id and client_secret):
        return _TokenResult("", "account id, client id and client secret are all required")
    try:
        import requests
    except Exception as exc:
        return _TokenResult("", f"the requests library is unavailable ({exc.__class__.__name__})")
    resp = None
    for scope in ACCOUNT_TOKEN_SCOPES:
        try:
            resp = requests.post(
                f"{account_host.rstrip('/')}/oidc/accounts/{account_id}/v1/token",
                auth=(client_id, client_secret),
                data={"grant_type": "client_credentials", "scope": scope},
                timeout=timeout)
        except Exception as exc:
            return _TokenResult("", f"{account_host} was not reachable from this runtime "
                                    f"({exc.__class__.__name__})")
        if resp.status_code == 200 or not _is_scope_refusal(resp):
            break
    if resp.status_code != 200:
        return _TokenResult("", f"HTTP {resp.status_code} from the Databricks token endpoint "
                                f"({(resp.text or '')[:160]})")
    try:
        return _TokenResult(resp.json().get("access_token", ""))
    except Exception:
        return _TokenResult("", "the Databricks token endpoint returned a non-JSON body")


# Narrowest first: every account read is a GET, which `all-apis:read` covers.
ACCOUNT_TOKEN_SCOPES = ("all-apis:read", "all-apis")


def _is_scope_refusal(resp):
    """True when the token endpoint refused the requested scope, not the credential.

    A wrong client id/secret is also a 4xx, but retrying with another scope cannot fix it,
    so only a body that names the scope earns the fallback.
    """
    if resp.status_code not in (400, 401, 403):
        return False
    text = (resp.text or "").lower()
    return "invalid_scope" in text or ("scope" in text and ("not assigned" in text or "invalid" in text))


# ---------------------------------------------------------------------------
# The one funnel for AWS reads
# ---------------------------------------------------------------------------

_DENIED_CODES = frozenset((
    "UnauthorizedOperation", "Client.UnauthorizedOperation", "AccessDenied",
    "AccessDeniedException", "AuthorizationError", "UnauthorizedAccess",
    "AuthorizationErrorException", "NotAuthorized",
))
_CREDENTIAL_CODES = frozenset((
    "AuthFailure", "InvalidClientTokenId", "SignatureDoesNotMatch", "ExpiredToken",
    "ExpiredTokenException", "UnrecognizedClientException", "InvalidAccessKeyId",
    "RequestExpired", "TokenRefreshRequired", "IncompleteSignature",
))

# IAM service prefix per boto3 client name, where the two differ.
_IAM_PREFIX = {"route53resolver": "route53resolver", "network-firewall": "network-firewall",
               "elbv2": "elasticloadbalancing"}

# Operations whose IAM action is not simply <service>:<OperationName>.
_ACTION_OVERRIDES = {
    ("s3", "GetBucketEncryption"): "s3:GetEncryptionConfiguration",
    ("s3", "GetPublicAccessBlock"): "s3:GetBucketPublicAccessBlock",
    ("s3", "HeadBucket"): "s3:ListBucket",
    ("route53", "ListHostedZonesByVpc"): "route53:ListHostedZonesByVPC",
}

# A denial must never be silent: a check that swallowed one would report an unreadable
# object as absent. Every denial lands here and the driver drains it after the checks.
_AWS_DENIALS = []


def aws_action_name(service, operation):
    """`ec2` + `describe_route_tables` -> `ec2:DescribeRouteTables`."""
    op = "".join(p.capitalize() for p in str(operation).split("_")) if "_" in str(operation) \
        else str(operation)
    op = op[0].upper() + op[1:] if op else op
    override = _ACTION_OVERRIDES.get((service, op))
    if override:
        return override
    return f"{_IAM_PREFIX.get(service, service)}:{op}"


def record_aws_denial(action, resource="", message=""):
    entry = {"action": action, "resource": resource or "", "message": (message or "")[:300]}
    if entry not in _AWS_DENIALS:
        _AWS_DENIALS.append(entry)


def drain_aws_denials():
    """Return and clear the denials recorded since the last drain."""
    out = list(_AWS_DENIALS)
    del _AWS_DENIALS[:]
    return out


def _snake(operation):
    op = str(operation)
    if "_" in op or op.islower():
        return op
    return _re.sub(r"(?<!^)(?=[A-Z])", "_", op).lower()


class AwsApi:
    """Every AWS read goes through `call` / `collect`.

    A result is always a dict: {"ok", "data", "error", "code", "kind"} where kind is
    "" on success or one of "denied" | "credentials" | "unreachable" | "not_found" |
    "error". Checks branch on `kind`, never on exception types.
    """

    def __init__(self, credentials=None, region="", session=None):
        self.region = str(region or "").strip().lower()
        self._credentials = dict(credentials or {})
        self._session = session
        self._clients = {}
        self._identity = None
        self.assumed_role = ""
        self.setup_error = ""

    # -- session ----------------------------------------------------------------
    def _base_session(self):
        import boto3
        c = self._credentials
        return boto3.Session(
            aws_access_key_id=c.get("access_key_id") or None,
            aws_secret_access_key=c.get("secret_access_key") or None,
            aws_session_token=c.get("session_token") or None,
            region_name=self.region or None)

    def session(self):
        if self._session is not None:
            return self._session
        try:
            base = self._base_session()
        except ImportError:
            self.setup_error = ("boto3 is not available on this runtime, so the AWS "
                                "configuration cannot be read from here")
            raise
        role_arn = str(self._credentials.get("role_arn") or "").strip()
        if role_arn:
            # The stored key is only allowed to assume the read-only role; the role is
            # what holds the Describe/Get/List permissions.
            import boto3
            sts = base.client("sts", config=self._config())
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="network-doctor")
            k = got["Credentials"]
            base = boto3.Session(
                aws_access_key_id=k["AccessKeyId"], aws_secret_access_key=k["SecretAccessKey"],
                aws_session_token=k["SessionToken"], region_name=self.region or None)
            self.assumed_role = role_arn
        self._session = base
        return base

    @staticmethod
    def _config():
        from botocore.config import Config
        return Config(connect_timeout=6, read_timeout=20,
                      retries={"max_attempts": 3, "mode": "standard"})

    def client(self, service, region=None):
        """A cached boto3 client. Tests attach a botocore Stubber to the same object."""
        key = (service, region or self.region or "")
        if key not in self._clients:
            kwargs = {"config": self._config()}
            if region or self.region:
                kwargs["region_name"] = region or self.region
            self._clients[key] = self.session().client(service, **kwargs)
        return self._clients[key]

    # -- calls ------------------------------------------------------------------
    def call(self, service, operation, region=None, record=True, **params):
        """One AWS read. Never raises."""
        action = aws_action_name(service, operation)
        try:
            client = self.client(service, region=region)
            data = getattr(client, _snake(operation))(**params)
            if isinstance(data, dict):
                data.pop("ResponseMetadata", None)
            return {"ok": True, "data": data, "error": "", "code": "", "kind": ""}
        except ImportError:
            return {"ok": False, "data": None, "code": "NoBoto3", "kind": "error",
                    "error": self.setup_error or "boto3 is not available on this runtime"}
        except Exception as exc:  # classified below; nothing escapes
            return self._classify(exc, action, record, params)

    def _classify(self, exc, action, record, params):
        code, message = "", str(exc)
        resp = getattr(exc, "response", None)
        if isinstance(resp, dict):
            err = resp.get("Error") or {}
            code = str(err.get("Code") or "")
            message = str(err.get("Message") or message)
        name = exc.__class__.__name__
        if code == "DryRunOperation":
            # EC2's answer to "would this have been allowed?" - yes.
            return {"ok": True, "data": {}, "error": "", "code": code, "kind": ""}
        if code in _DENIED_CODES or code.endswith("AccessDenied"):
            if record:
                record_aws_denial(action, _resource_hint(params), message)
            return {"ok": False, "data": None, "code": code, "kind": "denied",
                    "error": f"{action} was denied ({code})"}
        if code in _CREDENTIAL_CODES:
            return {"ok": False, "data": None, "code": code, "kind": "credentials",
                    "error": f"AWS rejected the credential ({code}): {message[:200]}"}
        if name in ("EndpointConnectionError", "ConnectTimeoutError", "ReadTimeoutError",
                    "ConnectionClosedError", "ProxyConnectionError", "SSLError"):
            return {"ok": False, "data": None, "code": name, "kind": "unreachable",
                    "error": f"the AWS endpoint for {action.split(':')[0]} was not reachable "
                             f"from this runtime ({name})"}
        if name in ("NoCredentialsError", "PartialCredentialsError"):
            return {"ok": False, "data": None, "code": name, "kind": "credentials",
                    "error": "no usable AWS credential was available"}
        if (code.startswith("Invalid") and code.endswith(".NotFound")) or code in (
                "NoSuchBucket", "NoSuchEntity", "NoSuchBucketPolicy", "NotFoundException",
                "ResourceNotFoundException", "NoSuchHostedZone", "404",
                "ServerSideEncryptionConfigurationNotFoundError",
                "NoSuchPublicAccessBlockConfiguration"):
            return {"ok": False, "data": None, "code": code, "kind": "not_found",
                    "error": f"{action}: {message[:200]}"}
        return {"ok": False, "data": None, "code": code or name, "kind": "error",
                "error": f"{action} failed ({code or name}): {message[:200]}"}

    def collect(self, service, operation, key, region=None, record=True, **params):
        """A paginated read, flattened. Returns the same result dict; `data` is a list."""
        items, token_in, token_out = [], None, None
        first = self.call(service, operation, region=region, record=record, **params)
        if not first["ok"]:
            return dict(first, data=[])
        page = first["data"] or {}
        items.extend(page.get(key) or [])
        for cand_out, cand_in in (("NextToken", "NextToken"), ("Marker", "Marker"),
                                  ("NextMarker", "Marker")):
            if page.get(cand_out):
                token_out, token_in = cand_out, cand_in
                break
        guard = 0
        while token_out and page.get(token_out) and guard < 50:
            guard += 1
            nxt = self.call(service, operation, region=region, record=record,
                            **dict(params, **{token_in: page[token_out]}))
            if not nxt["ok"]:
                return dict(nxt, data=items)
            page = nxt["data"] or {}
            items.extend(page.get(key) or [])
        if token_out and page.get(token_out):
            # Stopped by the page guard: a partial list must not read as a complete one.
            return {"ok": False, "data": items, "code": "TooManyPages", "kind": "error",
                    "error": f"{operation} returned more than 50 pages; the list was not read in full"}
        return {"ok": True, "data": items, "error": "", "code": "", "kind": ""}

    def identity(self):
        """{"account", "arn"} of the credential in use, or the failing result's kind."""
        if self._identity is None:
            got = self.call("sts", "get_caller_identity", record=False)
            if got["ok"]:
                self._identity = {"account": got["data"].get("Account", ""),
                                  "arn": got["data"].get("Arn", ""), "kind": "", "error": ""}
            else:
                return {"account": "", "arn": "", "kind": got["kind"], "error": got["error"]}
        return self._identity


def _resource_hint(params):
    for k in ("Bucket", "RoleName", "KeyId", "HostedZoneId", "FirewallArn", "FirewallPolicyArn",
              "VpcId"):
        if params.get(k):
            return str(params[k])
    for k in ("VpcIds", "SubnetIds", "GroupIds", "RouteTableIds", "VpcEndpointIds"):
        if params.get(k):
            return ",".join(str(x) for x in params[k][:3])
    return ""


# ---------------------------------------------------------------------------
# Reachability: is there a network path from THIS runtime to the AWS API at all?
# ---------------------------------------------------------------------------

def aws_api_hosts(region):
    """The endpoints a deep run talks to, for the egress guidance."""
    r = str(region or "<region>")
    return [f"ec2.{r}.amazonaws.com", f"sts.{r}.amazonaws.com", f"s3.{r}.amazonaws.com",
            "route53.amazonaws.com", "iam.amazonaws.com"]


def probe_aws_reachability(region, timeout=5):
    """Can this runtime reach the regional EC2 API? Needs no credential.

    Any HTTP response - including the 4xx an unsigned request gets - proves the network
    path is open. No response at all is an EGRESS block, which is a different finding
    from a permission problem and has a different fix.
    """
    host = f"ec2.{region}.amazonaws.com"
    try:
        import requests
        resp = requests.get(f"https://{host}/", timeout=timeout)
        return {"reachable": True, "host": host, "status": resp.status_code, "reason": ""}
    except Exception as exc:
        return {"reachable": False, "host": host, "status": 0,
                "reason": f"no response from {host} ({exc.__class__.__name__})"}


# ---------------------------------------------------------------------------
# The read-access gate
# ---------------------------------------------------------------------------

# What each diagnosis reads. (service, operation, params, dry_run, what lives there)
# EC2 supports DryRun, which answers "would this be allowed?" without doing the read;
# the other services have no such flag, so the gate makes the cheapest real read.
_GATE_NETWORK = [
    ("ec2", "describe_vpcs", {}, True, "the workspace VPC and its DNS settings"),
    ("ec2", "describe_subnets", {}, True, "the workspace subnets"),
    ("ec2", "describe_route_tables", {}, True, "the route tables that decide where traffic goes"),
    ("ec2", "describe_security_groups", {}, True, "the security group rules"),
    ("ec2", "describe_network_acls", {}, True, "the subnet network ACLs"),
    ("ec2", "describe_nat_gateways", {}, True, "the NAT gateways on the egress path"),
    ("ec2", "describe_vpc_endpoints", {}, True, "the VPC endpoints (S3, STS, Kinesis, PrivateLink)"),
    ("ec2", "describe_vpc_peering_connections", {}, True, "the VPC peering connections"),
    ("ec2", "describe_transit_gateway_attachments", {}, True, "the transit gateway attachments"),
    ("ec2", "describe_dhcp_options", {}, True, "the VPC's DNS servers (DHCP options)"),
]
_GATE_DNS = [
    ("route53", "list_hosted_zones_by_vpc", None, False, "the private hosted zones associated with the VPC"),
    ("route53resolver", "list_resolver_rules", {"MaxResults": 1}, False, "the Route 53 Resolver forwarding rules"),
]
_GATE_FIREWALL = [
    ("network-firewall", "list_firewalls", {"MaxResults": 1}, False, "the AWS Network Firewall on the egress path"),
]
_GATE_STORAGE = [
    ("s3", "get_bucket_policy", None, False, "the bucket policy"),
    ("s3", "get_bucket_location", None, False, "the bucket's region"),
    ("iam", "get_role", None, False, "the IAM role being diagnosed and its trust policy"),
]


def aws_read_gate(api, vpc_id="", dns=False, firewall=False, bucket="", role_name=""):
    """Can this credential read what the diagnosis reads?

    Returns {"status": "ok" | "fail" | "credentials" | "unreachable" | "error",
             "missing": [{"action", "holds"}], "identity": arn, "detail": str}.
    A throttle or a 5xx is "error" (could not verify) - never "grant more access".
    """
    who = api.identity()
    if who.get("kind") == "credentials":
        return {"status": "credentials", "missing": [], "identity": "", "detail": who["error"]}
    if who.get("kind") == "unreachable":
        return {"status": "unreachable", "missing": [], "identity": "", "detail": who["error"]}
    if who.get("kind") == "error":
        return {"status": "error", "missing": [], "identity": "", "detail": who["error"]}
    # sts:GetCallerIdentity needs no permission, so `denied` there means an explicit deny
    # on the principal; carry on and let the reads below say what is missing.
    plan = list(_GATE_NETWORK)
    if dns:
        plan += _GATE_DNS
    if firewall:
        plan += _GATE_FIREWALL
    if bucket or role_name:
        plan += _GATE_STORAGE
    missing, other = [], ""
    for service, op, params, dry, holds in plan:
        p = dict(params or {})
        if service == "route53" and op == "list_hosted_zones_by_vpc":
            if not vpc_id:
                continue
            p = {"VPCId": vpc_id, "VPCRegion": api.region, "MaxItems": "1"}
        if service == "s3":
            if not bucket:
                continue
            p = {"Bucket": bucket}
        if service == "iam" and op == "get_role":
            if not role_name:
                continue
            p = {"RoleName": role_name}
        if dry:
            p["DryRun"] = True
        got = api.call(service, op, record=False, **p)
        if got["ok"] or got["kind"] == "not_found":
            continue    # readable (a missing bucket policy is an answer, not a refusal)
        if got["kind"] == "denied":
            missing.append({"action": aws_action_name(service, op), "holds": holds})
        elif got["kind"] in ("credentials", "unreachable"):
            return {"status": got["kind"], "missing": [], "identity": who.get("arn", ""),
                    "detail": got["error"]}
        else:
            other = other or got["error"]
    if missing:
        return {"status": "fail", "missing": missing, "identity": who.get("arn", ""),
                "detail": ""}
    if other:
        return {"status": "error", "missing": [], "identity": who.get("arn", ""),
                "detail": other}
    return {"status": "ok", "missing": [], "identity": who.get("arn", ""), "detail": ""}


# The read-only policy a customer attaches to the IAM user or role. Everything in it is
# Describe / Get / List on configuration metadata; none of it reads object data.
AWS_READ_ACTIONS = (
    "ec2:DescribeVpcs", "ec2:DescribeVpcAttribute", "ec2:DescribeSubnets",
    "ec2:DescribeRouteTables", "ec2:DescribeSecurityGroups", "ec2:DescribeNetworkAcls",
    "ec2:DescribeNatGateways", "ec2:DescribeInternetGateways", "ec2:DescribeVpcEndpoints",
    "ec2:DescribeVpcPeeringConnections", "ec2:DescribeTransitGatewayAttachments",
    "ec2:DescribeTransitGatewayRouteTables", "ec2:SearchTransitGatewayRoutes",
    "ec2:DescribeDhcpOptions", "ec2:DescribeInstances", "ec2:DescribeNetworkInterfaces",
    "ec2:DescribeManagedPrefixLists", "ec2:GetManagedPrefixListEntries",
    "route53:ListHostedZonesByVPC", "route53:ListResourceRecordSets", "route53:GetHostedZone",
    "route53resolver:ListResolverRules", "route53resolver:ListResolverRuleAssociations",
    "route53resolver:ListResolverEndpoints",
    "network-firewall:ListFirewalls", "network-firewall:DescribeFirewall",
    "network-firewall:DescribeFirewallPolicy", "network-firewall:DescribeRuleGroup",
    "s3:GetBucketLocation", "s3:GetBucketPolicy", "s3:GetEncryptionConfiguration",
    "s3:GetBucketPublicAccessBlock",
    "iam:GetRole", "iam:ListRolePolicies", "iam:GetRolePolicy",
    "iam:ListAttachedRolePolicies", "iam:GetPolicy", "iam:GetPolicyVersion",
    "iam:GetInstanceProfile",
    "kms:DescribeKey", "kms:GetKeyPolicy",
)

# Not in the default policy, because it is not a Describe / Get / List call, though it
# changes nothing: it decodes the "Encoded authorization failure message" in a refused AWS
# call, naming the exact action and resource. Path C asks for it only when the error
# carries such a message.
AWS_OPTIONAL_READ_ACTIONS = ("sts:DecodeAuthorizationMessage",)


def aws_read_policy_document(actions=None):
    """The IAM policy JSON, as text, for the customer to attach."""
    acts = sorted(set(actions or AWS_READ_ACTIONS))
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "NetworkDoctorReadOnly", "Effect": "Allow", "Action": acts, "Resource": "*"}]},
        indent=2)
