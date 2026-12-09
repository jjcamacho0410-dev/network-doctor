"""Path B on AWS: a Unity Catalog / S3 access error.

The AWS counterpart of storage_access_checks.py and doctor._stage_B. An S3 access
denial reaches the customer as `AccessDenied` / `403 Forbidden` / `PERMISSION_DENIED`
whatever the cause, and the cause sits in one of two places:

  * The NETWORK side of S3: a bucket policy that denies requests not arriving through a
    named VPC endpoint or from named addresses, an S3 endpoint policy, or the serverless
    network policy. These decide by WHERE the request comes from, which is why the same
    table can work on classic and fail on serverless.
  * The IDENTITY side: the storage credential's IAM role (its trust policy, its
    permissions) and the KMS key.

Network first: when the network side blocks, the identity findings are reported but
are not the headline. The diagnosis is selected in code. An object that could not be
read is never reported as absent.
"""

import fnmatch as _fnmatch
import ipaddress as _ip
import json
import re as _re
import time
from urllib.parse import unquote

from models import (CheckResult, DiagnosticReport, Diagnosis, Severity, Status,
                    SKIP_KIND_META, SKIP_NOT_APPLICABLE, SKIP_UNVERIFIED,
                    derive_overall_status, merge_gate_skips)
from aws_infra_checks import aws_unread_row
from aws_correlation import AWS_LAYER_STORAGE
from aws_api import AWS_ACCOUNT_HOST, aws_partition

# Unity Catalog's master role, which assumes the storage credential's role.
UC_MASTER_ROLE = {
    "aws": "arn:aws:iam::414351767826:role/unity-catalog-prod-UCMasterRole-14S5ZJVKOTYTL",
    "aws-us-gov": "arn:aws-us-gov:iam::044793339203:role/unity-catalog-prod-UCMasterRole-1QRFA8SGY15OJ",
}
UC_MASTER_ROLE_GOV_DOD = ("arn:aws-us-gov:iam::170661010020:role/"
                          "unity-catalog-prod-UCMasterRole-1DI6DL6ZP26AS")
# The AWS Organizations path of the VPCs Databricks serverless compute uses for S3
# in the workspace's region (docs: serverless firewall configuration).
SERVERLESS_VPCE_ORG_PATH = "o-g29axo4oyt/r-gu8r/ou-gu8r-g4va1rkr/ou-gu8r-hvyilq7g/"

# ---------------------------------------------------------------------------
# Recognising the problem
# ---------------------------------------------------------------------------

_S3_URL_RE = _re.compile(r"\bs3[an]?://([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])(/[^\s`'\"),]*)?", _re.I)
_S3_VHOST_RE = _re.compile(
    r"\b([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])\.s3(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com"
    r"(/[^\s`'\"),]*)?", _re.I)
_S3_PATH_RE = _re.compile(
    r"\bs3(?:[.-][a-z0-9-]+)?\.amazonaws\.com/([a-z0-9][a-z0-9.\-]{1,61}[a-z0-9])(/[^\s`'\"),]*)?", _re.I)


def parse_s3_reference(text):
    """(bucket, prefix) named in the text, or ("", "")."""
    t = text or ""
    for rx in (_S3_URL_RE, _S3_VHOST_RE, _S3_PATH_RE):
        m = rx.search(t)
        if m:
            bucket = m.group(1).lower()
            if bucket in ("s3", "www") or bucket.startswith("s3-") or bucket.startswith("s3."):
                continue
            return bucket, (m.group(2) or "").lstrip("/").rstrip(".")
    return "", ""


_DENIED_SIGNS = ("accessdenied", "access denied", "acesso negado", "403", "forbidden",
                 "permission_denied", "not authorized", "unauthorized", "aws_access_denied",
                 "accessdeniedexception", "is not authorized to perform", "permiss",
                 "uc_serverless_untrusted_domain_storage_token_minting", "invalidaccesskeyid",
                 "signaturedoesnotmatch", "expiredtoken")
_STORAGE_CONTEXT = ("s3://", "s3a://", "s3n://", "s3exception", "amazons3exception", "bucket",
                    "external location", "storage credential", "unity catalog", "volume",
                    "external table", ".s3.", "s3.amazonaws.com", "table", "tabela", "catalog")
_DECISIVE = ("amazons3exception", "s3exception", "java.nio.file.accessdeniedexception",
             "uc_serverless_untrusted_domain_storage_token_minting",
             "is not authorized to perform: sts:assumerole")
_CONNECTIVITY_ONLY = ("timed out", "timeout", "unknownhostexception", "could not resolve",
                      "name or service not known", "connection refused", "no route to host")


def looks_like_aws_storage_problem(text):
    """An S3 / Unity Catalog ACCESS failure (not a timeout to an S3 hostname)."""
    low = (text or "").lower()
    denied = any(s in low for s in _DENIED_SIGNS)
    if any(s in low for s in _DECISIVE):
        return True
    context = any(s in low for s in _STORAGE_CONTEXT) or bool(parse_s3_reference(text)[0])
    if denied and context:
        return True
    if any(s in low for s in _CONNECTIVITY_ONLY) and not denied:
        return False
    return False


# ---------------------------------------------------------------------------
# The Unity Catalog side (cloud-neutral REST, AWS-specific parsing)
# ---------------------------------------------------------------------------

def _uc_request(method, workspace_url, token, path, params=None, body=None, timeout=20):
    """One Unity Catalog REST call. Returns (status, json_or_None, error)."""
    import requests
    base = workspace_url if str(workspace_url).startswith("http") else f"https://{workspace_url}"
    try:
        resp = requests.request(method, f"{base}{path}", params=params, json=body, timeout=timeout,
                                headers={"Authorization": f"Bearer {token}"})
    except Exception as exc:
        return 0, None, f"{exc.__class__.__name__}: {exc}"
    try:
        data = resp.json()
    except Exception:
        data = None
    if resp.status_code != 200:
        msg = (data or {}).get("message") if isinstance(data, dict) else ""
        return resp.status_code, data, f"HTTP {resp.status_code}" + (f": {msg}" if msg else "")
    return 200, data, ""


def _s3_key(url):
    u = str(url or "").strip()
    if "://" in u:
        scheme, rest = u.split("://", 1)
        bucket, _, path = rest.partition("/")
        u = f"s3://{bucket.lower()}/{path}"
    return u.rstrip("/") + "/"


def aws_resolve_storage_target(workspace_url, token, full_table="", bucket="", prefix=""):
    """The UC chain for a table (or a bare bucket): path → external location → credential."""
    out = {"bucket": bucket or "", "prefix": prefix or "", "url": "", "table_info": {},
           "external_location": "", "credential": {}, "error": "", "degraded": False}
    if full_table:
        st, data, err = _uc_request("GET", workspace_url, token,
                                    f"/api/2.1/unity-catalog/tables/{full_table.replace('`', '')}")
        if err:
            out["error"] = f"Unity Catalog would not resolve table `{full_table}` ({err})"
        else:
            loc = (data or {}).get("storage_location", "") or ""
            out["table_info"] = {"full_name": full_table, "storage_location": loc,
                                 "table_type": (data or {}).get("table_type", ""),
                                 "catalog_name": (data or {}).get("catalog_name", "")}
            b, p = parse_s3_reference(loc)
            if b:
                out["bucket"], out["prefix"], out["url"] = b, p, loc
            elif loc:
                out["error"] = f"table `{full_table}` is stored at `{loc}`, which is not an S3 path"
    if out["bucket"] and not out["url"]:
        out["url"] = f"s3://{out['bucket']}/{out['prefix']}".rstrip("/")
    if not out["bucket"]:
        out["degraded"] = True
        out["error"] = out["error"] or "no S3 bucket could be identified"
        return out
    want, best, page = _s3_key(out["url"]), None, ""
    for _ in range(20):
        st, data, err = _uc_request("GET", workspace_url, token,
                                    "/api/2.1/unity-catalog/external-locations",
                                    params={"max_results": 1000, **({"page_token": page} if page else {})})
        if err:
            out["chain_error"] = f"external locations could not be listed ({err})"
            break
        for loc in (data or {}).get("external_locations") or []:
            key = _s3_key(loc.get("url"))
            if want.startswith(key) and (best is None or len(key) > len(_s3_key(best.get("url")))):
                best = loc
        page = (data or {}).get("next_page_token") or ""
        if not page:
            break
    if best is None:
        out["degraded"] = True
        out.setdefault("chain_error", f"no Unity Catalog external location covers {out['url']}")
        return out
    out["external_location"] = best.get("name", "")
    cname = best.get("credential_name", "")
    st, cred, err = _uc_request("GET", workspace_url, token,
                                f"/api/2.1/unity-catalog/storage-credentials/{cname}")
    if err:
        out["credential"] = {"name": cname, "error": err}
        out["degraded"] = True
        return out
    role = (cred or {}).get("aws_iam_role") or {}
    out["credential"] = {"name": cname, "role_arn": role.get("role_arn", ""),
                         "external_id": role.get("external_id", ""),
                         "unity_catalog_iam_arn": role.get("unity_catalog_iam_arn", ""),
                         "read_only": bool((cred or {}).get("read_only"))}
    if not out["credential"]["role_arn"]:
        out["credential"]["error"] = f"storage credential `{cname}` is not an IAM role credential"
        out["degraded"] = True
    return out


def check_uc_storage_validation(workspace_url, token, target):
    """Unity Catalog's own read-only test of the credential against the path."""
    t0 = time.time()
    cred = (target or {}).get("credential") or {}
    label = (target or {}).get("url") or (target or {}).get("bucket") or "(storage)"
    if not cred.get("name") or not (target or {}).get("external_location"):
        return _na("Unity Catalog Credential Validation", label,
                   "Not run — no external location / storage credential covers this path, so "
                   "there is no Unity Catalog credential to validate.")
    st, data, err = _uc_request("POST", workspace_url, token,
                                "/api/2.1/unity-catalog/validate-storage-credentials",
                                body={"storage_credential_name": cred["name"],
                                      "url": target["url"], "read_only": True})
    if err:
        return CheckResult("Unity Catalog Credential Validation", label, Status.SKIP,
                           f"Not read — Unity Catalog did not run the validation ({err}).",
                           metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    results = (data or {}).get("results") or []
    failed = [r for r in results if str(r.get("result", "")).upper() == "FAIL"]
    meta = {"results": results, "failed": [r.get("operation") for r in failed],
            "credential": cred.get("name"), "url": target["url"]}
    ms = (time.time() - t0) * 1000
    ran = ", ".join(f"{r.get('operation')}={r.get('result')}" for r in results) or "no results"
    note = (" This test runs from the Databricks control plane, not from your compute, so a "
            "block that depends on where the request comes from (a VPC endpoint or address "
            "condition) can pass here and still fail on your cluster.")
    if failed:
        return CheckResult(
            "Unity Catalog Credential Validation", label, Status.FAIL,
            (f"Unity Catalog's own read-only test of credential `{cred['name']}` on {target['url']} "
             f"failed: " + "; ".join(f"{r.get('operation')}: {r.get('message') or 'FAIL'}" for r in failed)
             + "."), duration_ms=ms, metadata=meta)
    return CheckResult("Unity Catalog Credential Validation", label, Status.PASS,
                       f"Unity Catalog's read-only test of credential `{cred['name']}` passed ({ran})."
                       + note, duration_ms=ms, metadata=meta)


# ---------------------------------------------------------------------------
# A small IAM policy evaluator
# ---------------------------------------------------------------------------

class Opaque:
    """A request value this run does not know, but knows something about.

    `foreign=True` means it is certainly NOT any identifier the customer owns (the VPC
    endpoint of Databricks-managed serverless compute is not in the customer's account),
    so an exact comparison against the customer's own ids is decidable: it does not match.
    A wildcard or address comparison stays undecidable.
    """

    def __init__(self, label, foreign=False):
        self.label, self.foreign = label, foreign

    def __repr__(self):
        return f"<{self.label}>"


def _as_list(v):
    if v is None:
        return []
    return list(v) if isinstance(v, (list, tuple)) else [v]


def _str_match(op, value, pattern):
    """True / False / None for one value against one pattern."""
    if isinstance(value, Opaque):
        if op in ("StringEquals", "StringEqualsIgnoreCase", "ArnEquals"):
            return False if value.foreign else None
        if op in ("StringLike", "ArnLike"):
            if pattern == "*":
                return True
            return None
        return None
    v, p = str(value), str(pattern)
    if op == "StringEqualsIgnoreCase":
        return v.lower() == p.lower()
    if op in ("StringLike", "ArnLike"):
        return _fnmatch.fnmatchcase(v, p.replace("[", "[[]"))
    return v == p


def _ip_match(value, cidr):
    if isinstance(value, Opaque):
        return None
    try:
        return _ip.ip_address(str(value)) in _ip.ip_network(str(cidr), strict=False)
    except ValueError:
        return False


_NEGATED = {"StringNotEquals": "StringEquals", "StringNotEqualsIgnoreCase": "StringEqualsIgnoreCase",
            "StringNotLike": "StringLike", "ArnNotEquals": "ArnEquals", "ArnNotLike": "ArnLike",
            "NotIpAddress": "IpAddress"}


ABSENT = object()   # the key is known NOT to be in the request


def evaluate_condition(condition, context):
    """Does a policy Condition block hold for this request? True / False / None (undecided).

    `context` maps condition keys (case-insensitive) to a value, a list of values, an
    `Opaque`, or `ABSENT` (the key is known not to be in the request). A key that is not
    in `context` at all is UNKNOWN — this run does not know what AWS would send — and any
    operator on it is undecided rather than guessed.

    Absent-key rules (AWS IAM documentation): a single-valued positive operator is false
    and a negated one (StringNotEquals, NotIpAddress, ...) is true; `...IfExists` is true;
    `ForAllValues:` is true on an absent key, `ForAnyValue:` false; `Null: true` is true.
    """
    ctx = {str(k).lower(): v for k, v in (context or {}).items()}
    undecided = False
    for raw_op, block in (condition or {}).items():
        op, set_mode, if_exists = raw_op, "", False
        if ":" in op:
            set_mode, op = op.split(":", 1)
        if op.endswith("IfExists"):
            op, if_exists = op[:-len("IfExists")], True
        for key, patterns in (block or {}).items():
            r = _eval_key(op, set_mode, if_exists, ctx, str(key).lower(), _as_list(patterns))
            if r is False:
                return False
            if r is None:
                undecided = True
    return None if undecided else True


def _eval_key(op, set_mode, if_exists, ctx, key, patterns):
    if key not in ctx:
        return None                              # unknown: do not guess
    raw = ctx[key]
    if raw is ABSENT or raw is None or raw == []:
        if op == "Null":
            return str(patterns[0]).lower() == "true"
        if if_exists or set_mode == "ForAllValues":
            return True
        if set_mode == "ForAnyValue":
            return False
        return op in _NEGATED
    if op == "Null":
        return str(patterns[0]).lower() != "true"
    values = _as_list(raw)
    if op == "Bool":
        v = values[0]
        if isinstance(v, Opaque):
            return None
        return str(v).lower() == str(patterns[0]).lower()
    negated = op in _NEGATED
    base = _NEGATED.get(op, op)

    def one(v):
        hits = [(_ip_match(v, p) if base == "IpAddress" else _str_match(base, v, p)) for p in patterns]
        if True in hits:
            return True
        return None if None in hits else False

    per_value = [one(v) for v in values]
    if negated:
        per_value = [None if x is None else (not x) for x in per_value]
    if set_mode == "ForAllValues":
        if False in per_value:
            return False
        return None if None in per_value else True
    if True in per_value:
        return True
    return None if None in per_value else False


def _parse_policy(doc):
    if doc is None:
        return {}
    if isinstance(doc, dict):
        return doc
    s = str(doc)
    if s.startswith("%7B") or "%22" in s:
        s = unquote(s)
    try:
        return json.loads(s)
    except ValueError:
        return {}


def _statements(policy):
    st = _parse_policy(policy).get("Statement") or []
    return [st] if isinstance(st, dict) else list(st)


def _action_matches(stmt, action):
    a = action.lower()
    if "NotAction" in stmt:
        return not any(_fnmatch.fnmatchcase(a, str(p).lower()) for p in _as_list(stmt["NotAction"]))
    return any(_fnmatch.fnmatchcase(a, str(p).lower()) for p in _as_list(stmt.get("Action")))


def _resource_matches(stmt, arn):
    if "NotResource" in stmt:
        return not any(_fnmatch.fnmatchcase(arn, str(p)) for p in _as_list(stmt["NotResource"]))
    res = _as_list(stmt.get("Resource"))
    return not res or any(_fnmatch.fnmatchcase(arn, str(p)) for p in res)


def _principal_matches(stmt, principal_arn, account=""):
    """True / False / None for a resource-policy principal."""
    if "NotPrincipal" in stmt:
        return None
    p = stmt.get("Principal")
    if p in ("*", {"AWS": "*"}):
        return True
    if not isinstance(p, dict):
        return False
    for arn in _as_list(p.get("AWS")):
        arn = str(arn)
        if arn == "*" or (principal_arn and arn == principal_arn):
            return True
        if account and arn in (account, f"arn:aws:iam::{account}:root",
                               f"arn:aws-us-gov:iam::{account}:root"):
            return True
        if not principal_arn:
            return None
    return False


def bucket_policy_denies(policy, context, principal_arn="", account="", bucket="", key="",
                         action="s3:GetObject"):
    """Is the request explicitly denied by the bucket policy?

    Returns {"denied": True | False | None, "statement": sid, "conditions": [keys]}.
    """
    arn = f"arn:aws:s3:::{bucket}/{key}" if action != "s3:ListBucket" else f"arn:aws:s3:::{bucket}"
    undecided = None
    for i, st in enumerate(_statements(policy)):
        if st.get("Effect") != "Deny" or not _action_matches(st, action) or not _resource_matches(st, arn):
            continue
        who = _principal_matches(st, principal_arn, account)
        if who is False:
            continue
        cond = evaluate_condition(st.get("Condition") or {}, context)
        sid = st.get("Sid") or f"statement {i + 1}"
        keys = sorted({k for blk in (st.get("Condition") or {}).values() for k in (blk or {})})
        if cond is True and who is True:
            return {"denied": True, "statement": sid, "conditions": keys, "raw": st}
        if cond is not False:
            undecided = undecided or {"denied": None, "statement": sid, "conditions": keys, "raw": st}
    return undecided or {"denied": False, "statement": "", "conditions": []}


def identity_policy_allows(documents, action, resource_arn, context=None):
    """True / False / None: do these identity policies allow `action` on `resource_arn`?

    Keys missing from `context` are unknown, so a condition on them is undecided — never
    a "not allowed" that would send the customer to add an unconditional Allow.
    """
    ctx = {"aws:SecureTransport": "true"}
    ctx.update(context or {})
    allowed, maybe, deny_maybe = False, False, False
    for doc in documents:
        for st in _statements(doc):
            if not (_action_matches(st, action) and _resource_matches(st, resource_arn)):
                continue
            cond = evaluate_condition(st.get("Condition") or {}, ctx)
            if st.get("Effect") == "Deny":
                if cond is True:
                    return False
                if cond is None:
                    deny_maybe = True
            elif st.get("Effect") == "Allow":
                if cond is True:
                    allowed = True
                elif cond is None:
                    maybe = True
    if deny_maybe:
        return None
    return True if allowed else (None if maybe else False)


# ---------------------------------------------------------------------------
# AWS checks
# ---------------------------------------------------------------------------

def _na(name, target, msg, **meta):
    return CheckResult(name, target, Status.SKIP, msg,
                       metadata=dict(meta, **{SKIP_KIND_META: SKIP_NOT_APPLICABLE}))


def check_s3_bucket(api, bucket):
    t0 = time.time()
    loc = api.call("s3", "get_bucket_location", Bucket=bucket)
    if loc["kind"] == "not_found":
        return CheckResult("S3 Bucket", bucket, Status.FAIL,
                           f"Bucket `{bucket}` does not exist (or the name is misspelled).",
                           metadata={"exists": False},
                           recommendation="Check the bucket name in the table's location / external location URL.")
    if not loc["ok"]:
        return aws_unread_row("S3 Bucket", bucket, loc, f"bucket `{bucket}`")
    region = (loc["data"] or {}).get("LocationConstraint") or "us-east-1"
    region = {"EU": "eu-west-1"}.get(region, region)
    enc = api.call("s3", "get_bucket_encryption", Bucket=bucket)
    kms_key, algo, enc_note = "", "", ""
    if enc["ok"]:
        for rule in ((enc["data"] or {}).get("ServerSideEncryptionConfiguration") or {}).get("Rules") or []:
            d = rule.get("ApplyServerSideEncryptionByDefault") or {}
            algo = d.get("SSEAlgorithm", algo)
            kms_key = d.get("KMSMasterKeyID", kms_key)
    elif enc["kind"] != "not_found":
        enc_note = f" Default encryption not read ({enc['error']})."
    known = getattr(api, "region_known", True)
    meta = {"exists": True, "region": region,
            "cross_region": bool(known and api.region and region != api.region),
            "sse_algorithm": algo, "kms_key": kms_key, "encryption_unread": bool(enc_note)}
    msg = (f"Bucket `{bucket}` is in {region}"
           + (f" (the workspace is in {api.region}: cross-region)" if meta["cross_region"] else "")
           + (f"; default encryption {algo}" + (f" with key {kms_key}" if kms_key else "") if algo else "")
           + "." + enc_note)
    return CheckResult("S3 Bucket", bucket, Status.WARN if enc_note else Status.PASS, msg,
                       duration_ms=(time.time() - t0) * 1000, metadata=meta)


def request_context(compute_type, role_arn="", vpce_ids=(), vpc_id="", nat_ips=(),
                    same_region=True):
    """The condition keys an S3 request from this compute plane carries.

    Keys this run cannot know are left out (undecided); keys it knows are not sent are
    `ABSENT`.
    """
    ctx = {"aws:SecureTransport": "true"}
    if role_arn:
        ctx["aws:PrincipalArn"] = role_arn
        parts = role_arn.split(":")
        if len(parts) > 4 and parts[4]:
            ctx["aws:PrincipalAccount"] = parts[4]
    if compute_type == "serverless":
        if same_region:
            ctx["aws:SourceVpce"] = Opaque("a Databricks serverless VPC endpoint", foreign=True)
            ctx["aws:SourceVpc"] = Opaque("a Databricks serverless VPC", foreign=True)
            ctx["aws:VpceOrgPaths"] = [SERVERLESS_VPCE_ORG_PATH]
            ctx["aws:SourceIp"] = Opaque("a private address in a Databricks VPC")
        else:
            ctx["aws:SourceVpce"] = ABSENT
            ctx["aws:SourceVpc"] = ABSENT
            ctx["aws:VpceOrgPaths"] = ABSENT
            ctx["aws:SourceIp"] = Opaque("a Databricks serverless public address")
        return ctx
    if vpce_ids and same_region:
        ctx["aws:SourceVpce"] = list(vpce_ids)
        if vpc_id:
            ctx["aws:SourceVpc"] = vpc_id
        ctx["aws:SourceIp"] = Opaque("a private address in your VPC")
    elif nat_ips:
        ctx["aws:SourceVpce"] = ABSENT
        ctx["aws:SourceVpc"] = ABSENT
        ctx["aws:VpceOrgPaths"] = ABSENT
        ctx["aws:SourceIp"] = list(nat_ips)
    else:
        ctx["aws:SourceVpce"] = Opaque("unknown")
        ctx["aws:SourceIp"] = Opaque("unknown")
    return ctx


def check_s3_bucket_policy(api, bucket, role_arn="", compute_type="", workspace_vpc_id="",
                           workspace_vpce_ids=(), nat_public_ips=(), same_region=True, key=""):
    t0 = time.time()
    got = api.call("s3", "get_bucket_policy", Bucket=bucket)
    if got["kind"] == "not_found":
        return CheckResult("S3 Bucket Policy", bucket, Status.PASS,
                           f"Bucket `{bucket}` has no bucket policy, so nothing there restricts where "
                           "requests may come from.", metadata={"has_policy": False})
    if not got["ok"]:
        return aws_unread_row("S3 Bucket Policy", bucket, got, f"the policy of bucket `{bucket}`")
    policy = (got["data"] or {}).get("Policy") or "{}"
    account = role_arn.split(":")[4] if role_arn.count(":") >= 5 else ""
    ctx = request_context(compute_type, role_arn, workspace_vpce_ids, workspace_vpc_id,
                          nat_public_ips, same_region)
    verdicts = {}
    for action in ("s3:GetObject", "s3:ListBucket"):
        verdicts[action] = bucket_policy_denies(policy, ctx, role_arn, account, bucket, key, action)
    hard = next((v for v in verdicts.values() if v["denied"] is True), None)
    soft = next((v for v in verdicts.values() if v["denied"] is None), None)
    plane = {"serverless": "serverless compute", "classic": "your classic compute"}.get(
        compute_type, "this compute")
    how = _plane_origin(compute_type, workspace_vpce_ids, nat_public_ips, same_region)
    meta = {"has_policy": True, "compute_type": compute_type, "origin": how,
            "denied": bool(hard), "undecided": bool(soft and not hard),
            "statement": (hard or soft or {}).get("statement", ""),
            "conditions": (hard or soft or {}).get("conditions", []),
            "network_conditions": [c for c in (hard or soft or {}).get("conditions", [])
                                   if c.lower() in ("aws:sourcevpce", "aws:sourcevpc", "aws:sourceip",
                                                    "aws:vpceorgpaths", "aws:vpcsourceip")]}
    ms = (time.time() - t0) * 1000
    if hard:
        conds = ", ".join(hard["conditions"]) or "no condition"
        return CheckResult(
            "S3 Bucket Policy", bucket, Status.FAIL,
            (f"The bucket policy of `{bucket}` explicitly DENIES requests from {plane}: statement "
             f"`{hard['statement']}` denies unless {conds} match, and requests from {plane} "
             f"arrive {how}. An explicit Deny overrides every Allow, including the storage "
             "credential's IAM permissions."),
            duration_ms=ms, metadata=meta,
            recommendation=_bucket_policy_fix(bucket, hard, compute_type, workspace_vpce_ids))
    if soft:
        return CheckResult(
            "S3 Bucket Policy", bucket, Status.WARN,
            (f"The bucket policy of `{bucket}` has a Deny statement (`{soft['statement']}`) conditioned "
             f"on {', '.join(soft['conditions']) or 'its principal'}, and whether requests from "
             f"{plane} (arriving {how}) satisfy it cannot be decided from here."),
            duration_ms=ms, metadata=meta,
            recommendation=_bucket_policy_fix(bucket, soft, compute_type, workspace_vpce_ids))
    return CheckResult("S3 Bucket Policy", bucket, Status.PASS,
                       f"No Deny statement in the bucket policy of `{bucket}` excludes {plane} "
                       f"(requests arrive {how}).", duration_ms=ms, metadata=meta)


def _plane_origin(compute_type, vpce_ids, nat_ips, same_region):
    if compute_type == "serverless":
        return ("through a Databricks-managed S3 VPC endpoint (in your account it is not one of "
                "your endpoints)" if same_region else
                "from Databricks serverless public addresses (cross-region)")
    if vpce_ids and same_region:
        return f"through your S3 gateway endpoint {', '.join(vpce_ids)}"
    if nat_ips:
        return f"from your NAT gateway address {', '.join(nat_ips)}"
    return "by a path this run could not establish"


def _bucket_policy_fix(bucket, verdict, compute_type, vpce_ids):
    conds = {c.lower() for c in verdict.get("conditions") or []}
    sid = verdict.get("statement") or "the Deny statement"
    if compute_type == "serverless" and ("aws:sourcevpce" in conds or "aws:sourcevpc" in conds):
        return (f"Statement `{sid}` of the bucket policy of `{bucket}` allows only your own VPC "
                "endpoints, and serverless reaches S3 through Databricks-managed ones. Change it so "
                "requests from the Databricks serverless VPCs are also allowed — Databricks documents "
                f"identifying them by the AWS Organizations path `{SERVERLESS_VPCE_ORG_PATH}` "
                "(condition key aws:VpceOrgPaths) at docs.databricks.com/aws/en/security/network/"
                "serverless-network-security/serverless-firewall-config. Check the edited policy with "
                "the IAM policy simulator, for a request through your endpoint, one through the "
                "serverless path, and one from the internet, before you save it: a Deny condition "
                "written the wrong way round opens the bucket.")
    if compute_type == "serverless" and "aws:sourceip" in conds:
        return (f"The bucket is in another region, so serverless reaches it from public addresses. "
                f"Add the Databricks serverless ranges for your region (published at "
                "https://www.databricks.com/networking/v1/ip-ranges.json) to the address condition "
                f"of `{sid}`, or move the data to the workspace's region.")
    if "aws:sourcevpce" in conds and not vpce_ids:
        return (f"Statement `{sid}` only allows requests through named VPC endpoints, and the workspace "
                "VPC has no S3 gateway endpoint on its route tables, so its requests come from the NAT "
                "address. Add an S3 gateway endpoint to the workspace route tables and its id to the "
                "condition.")
    return (f"Edit statement `{sid}` in the bucket policy of `{bucket}` (S3 console > the bucket > "
            "Permissions > Bucket policy) so that it does not deny the storage credential's role "
            "from this compute, for example by adding the workspace's S3 VPC endpoint id to "
            "`aws:SourceVpce` or the role ARN to an `aws:PrincipalArn` exception.")


def _get_role(api, role_arn):
    name = role_arn.split("/")[-1] if role_arn else ""
    return name, api.call("iam", "get_role", RoleName=name)


def check_iam_role_trust(api, role_arn, external_id="", unity_catalog_iam_arn=""):
    t0 = time.time()
    if not role_arn:
        return CheckResult("IAM Role Trust Policy", "(no role)", Status.SKIP,
                           "Not checked — no storage credential role was identified.",
                           metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    name, got = _get_role(api, role_arn)
    if got["kind"] == "not_found":
        return CheckResult("IAM Role Trust Policy", role_arn, Status.FAIL,
                           f"IAM role `{name}` named by the storage credential does not exist.",
                           metadata={"exists": False},
                           recommendation="Point the storage credential at an existing role, or re-create the role.")
    if not got["ok"]:
        return aws_unread_row("IAM Role Trust Policy", role_arn, got, f"IAM role `{name}`")
    role = (got["data"] or {}).get("Role") or {}
    doc = role.get("AssumeRolePolicyDocument")
    uc = unity_catalog_iam_arn or UC_MASTER_ROLE.get(aws_partition(_region_of(role_arn)),
                                                     UC_MASTER_ROLE["aws"])
    problems, ext_ids, uc_ok, self_ok = [], set(), False, False
    for st in _statements(doc):
        if st.get("Effect") != "Allow" or not _action_matches(st, "sts:AssumeRole"):
            continue
        princ = [str(p) for p in _as_list((st.get("Principal") or {}).get("AWS")
                                          if isinstance(st.get("Principal"), dict) else st.get("Principal"))]
        conds = st.get("Condition") or {}
        ids = []
        for op, blk in conds.items():
            for k, v in (blk or {}).items():
                if k.lower() == "sts:externalid":
                    ids += [str(x) for x in _as_list(v)]
        ext_ids.update(ids)
        id_ok = (not external_id) or (external_id in ids)
        if any(p == uc or p.endswith("unity-catalog-prod-UCMasterRole-14S5ZJVKOTYTL") for p in princ):
            uc_ok = uc_ok or id_ok
        if role_arn in princ or any(p == role_arn.replace(f":role/{name}", f":role/*") for p in princ):
            self_ok = self_ok or id_ok
    if not uc_ok:
        if "0000" in ext_ids and external_id and external_id != "0000":
            problems.append("its trust policy still carries the placeholder external id `0000`, not "
                            f"the storage credential's external id `{external_id}`")
        elif external_id and ext_ids and external_id not in ext_ids:
            problems.append(f"its trust policy's sts:ExternalId ({', '.join(sorted(ext_ids))}) does not "
                            f"match the storage credential's external id `{external_id}`")
        else:
            problems.append(f"its trust policy does not let the Unity Catalog role `{uc}` assume it"
                            + (f" with external id `{external_id}`" if external_id else ""))
    if not self_ok:
        problems.append("it is not self-assuming (its own ARN is not a trusted principal with the same "
                        "external id), and Databricks blocks storage credentials whose role is not")
    meta = {"role": role_arn, "uc_principal": uc, "external_id": external_id,
            "trust_external_ids": sorted(ext_ids), "uc_trusted": uc_ok, "self_assuming": self_ok,
            "problems": problems}
    ms = (time.time() - t0) * 1000
    if problems:
        return CheckResult(
            "IAM Role Trust Policy", role_arn, Status.FAIL,
            f"Unity Catalog cannot assume IAM role `{name}`: " + "; ".join(problems) + ".",
            duration_ms=ms, metadata=meta,
            recommendation=(f"Set the trust policy of `{name}` (IAM > Roles > {name} > Trust relationships) "
                            "to allow sts:AssumeRole for BOTH principals "
                            f"`{uc}` and `{role_arn}`, with condition StringEquals sts:ExternalId = "
                            f"`{external_id or '<the storage credential external id>'}`. The external id is "
                            "shown on the storage credential in Catalog Explorer."))
    return CheckResult("IAM Role Trust Policy", role_arn, Status.PASS,
                       f"IAM role `{name}` trusts the Unity Catalog role and itself with the credential's "
                       "external id.", duration_ms=ms, metadata=meta)


def _region_of(arn):
    return "us-gov-west-1" if ":aws-us-gov:" in str(arn) else ""


def _role_policy_documents(api, name):
    docs = []
    inline = api.collect("iam", "list_role_policies", "PolicyNames", RoleName=name)
    if not inline["ok"]:
        return None, inline
    for pn in inline["data"]:
        g = api.call("iam", "get_role_policy", RoleName=name, PolicyName=pn)
        if not g["ok"]:
            return None, g
        docs.append((f"inline `{pn}`", _parse_policy((g["data"] or {}).get("PolicyDocument"))))
    att = api.collect("iam", "list_attached_role_policies", "AttachedPolicies", RoleName=name)
    if not att["ok"]:
        return None, att
    for p in att["data"]:
        meta = api.call("iam", "get_policy", PolicyArn=p.get("PolicyArn"))
        if not meta["ok"]:
            return None, meta
        ver = ((meta["data"] or {}).get("Policy") or {}).get("DefaultVersionId")
        v = api.call("iam", "get_policy_version", PolicyArn=p.get("PolicyArn"), VersionId=ver)
        if not v["ok"]:
            return None, v
        docs.append((f"managed `{p.get('PolicyName')}`",
                     _parse_policy(((v["data"] or {}).get("PolicyVersion") or {}).get("Document"))))
    return docs, None


_READ_ACTIONS = (("s3:GetObject", "object"), ("s3:ListBucket", "bucket"),
                 ("s3:GetBucketLocation", "bucket"))
_WRITE_ACTIONS = (("s3:PutObject", "object"), ("s3:DeleteObject", "object"))


def check_iam_role_permissions(api, role_arn, bucket, prefix="", read_only=False, kms_key=""):
    t0 = time.time()
    if not role_arn:
        return CheckResult("IAM Role S3 Permissions", "(no role)", Status.SKIP,
                           "Not checked — no storage credential role was identified.",
                           metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    name = role_arn.split("/")[-1]
    docs, err = _role_policy_documents(api, name)
    if docs is None:
        return aws_unread_row("IAM Role S3 Permissions", role_arn, err, f"the policies of role `{name}`")
    obj = f"arn:aws:s3:::{bucket}/{(prefix.rstrip('/') + '/') if prefix else ''}x"
    res = {"object": obj, "bucket": f"arn:aws:s3:::{bucket}"}
    just_docs = [d for _n, d in docs]
    ictx = {"aws:PrincipalArn": role_arn}
    missing_read, missing_write, undecided = [], [], []
    for action, kind in _READ_ACTIONS:
        v = identity_policy_allows(just_docs, action, res[kind], ictx)
        (missing_read if v is False else undecided if v is None else []).append(action)
    for action, kind in _WRITE_ACTIONS:
        if identity_policy_allows(just_docs, action, res[kind], ictx) is False:
            missing_write.append(action)
    self_assume = identity_policy_allows(just_docs, "sts:AssumeRole", role_arn, ictx)
    kms_missing = []
    if kms_key:
        for action in ("kms:Decrypt", "kms:GenerateDataKey"):
            if identity_policy_allows(just_docs, action, kms_key, ictx) is False:
                kms_missing.append(action)
    meta = {"role": role_arn, "policies": [n for n, _d in docs], "missing_read": missing_read,
            "missing_write": missing_write, "undecided": undecided,
            "self_assume_permission": self_assume, "kms_missing": kms_missing}
    ms = (time.time() - t0) * 1000
    scope = f"`{bucket}`" + (f" under `{prefix}`" if prefix else "")
    caveat = (" Permission boundaries and organization SCPs are not evaluated here.")
    if missing_read:
        return CheckResult(
            "IAM Role S3 Permissions", role_arn, Status.FAIL,
            (f"IAM role `{name}` is not allowed {', '.join(missing_read)} on {scope} by any of its "
             f"policies ({', '.join(meta['policies']) or 'none attached'})." + caveat),
            duration_ms=ms, metadata=meta,
            recommendation=_permission_fix(name, bucket, prefix, missing_read))
    notes = []
    if missing_write and not read_only:
        notes.append(f"it lacks {', '.join(missing_write)}, so writes through this credential fail")
    if self_assume is False:
        notes.append("it does not allow sts:AssumeRole on itself, which Databricks requires of a "
                     "self-assuming role")
    if kms_missing:
        notes.append(f"it lacks {', '.join(kms_missing)} on key {kms_key} (unless the key policy grants it)")
    if undecided:
        notes.append(f"{', '.join(undecided)} depend on policy conditions not decided here")
    return CheckResult(
        "IAM Role S3 Permissions", role_arn, Status.WARN if notes else Status.PASS,
        (f"IAM role `{name}` is allowed to read {scope}" + ("; but " + "; ".join(notes) if notes else "")
         + "." + caveat), duration_ms=ms, metadata=meta,
        recommendation=(f"Add sts:AssumeRole on `{role_arn}` to the role's policy." if self_assume is False else ""))


def _permission_fix(role_name, bucket, prefix, actions):
    obj = f"arn:aws:s3:::{bucket}/{(prefix.rstrip('/') + '/') if prefix else ''}*"
    stmts = []
    objs = [a for a in actions if a in ("s3:GetObject", "s3:PutObject", "s3:DeleteObject")]
    bkt = [a for a in actions if a not in objs]
    if objs:
        stmts.append({"Effect": "Allow", "Action": objs, "Resource": obj})
    if bkt:
        stmts.append({"Effect": "Allow", "Action": bkt, "Resource": f"arn:aws:s3:::{bucket}"})
    return (f"Add the missing permission(s) to a policy on `{role_name}` (IAM > Roles > {role_name} > "
            "Add permissions > Create inline policy):\n"
            + json.dumps({"Version": "2012-10-17", "Statement": stmts}))


def check_kms_key_access(api, key_arn, role_arn, read_only=True):
    t0 = time.time()
    if not key_arn:
        return _na("KMS Key Access", "(no key)", "The bucket does not use a customer KMS key.")
    got = api.call("kms", "get_key_policy", KeyId=key_arn, PolicyName="default")
    if not got["ok"]:
        return aws_unread_row("KMS Key Access", key_arn, got, f"the policy of KMS key {key_arn}")
    policy = (got["data"] or {}).get("Policy") or "{}"
    account = role_arn.split(":")[4] if role_arn.count(":") >= 5 else ""
    key_account = key_arn.split(":")[4] if key_arn.count(":") >= 5 else ""
    direct, root = False, False
    for st in _statements(policy):
        if st.get("Effect") != "Allow" or not _action_matches(st, "kms:Decrypt"):
            continue
        for p in [str(x) for x in _as_list((st.get("Principal") or {}).get("AWS")
                                           if isinstance(st.get("Principal"), dict) else st.get("Principal"))]:
            if p in ("*", role_arn):
                direct = True
            if p.endswith(f"::{account}:root") or p == account:
                root = True
    meta = {"key": key_arn, "direct_grant": direct, "account_delegation": root,
            "cross_account": bool(key_account and account and key_account != account)}
    ms = (time.time() - t0) * 1000
    if direct or (root and not meta["cross_account"]):
        return CheckResult("KMS Key Access", key_arn, Status.PASS,
                           ("The key policy grants kms:Decrypt to the storage credential's role"
                            if direct else "The key policy delegates to IAM in the role's account, so "
                            "the role's own policy decides KMS access") + ".",
                           duration_ms=ms, metadata=meta)
    return CheckResult(
        "KMS Key Access", key_arn, Status.FAIL,
        (f"The bucket is encrypted with KMS key {key_arn}, and the key policy grants kms:Decrypt neither "
         f"to the storage credential's role nor to its account"
         + (" (the key is in another account)" if meta["cross_account"] else "")
         + ". Reading an object then fails with AccessDenied even when the S3 permissions are right."),
        duration_ms=ms, metadata=meta,
        recommendation=(f"Add to the key policy of {key_arn} an Allow of kms:Decrypt for principal "
                        f"`{role_arn}`" + ("" if read_only else
                                          ", plus kms:GenerateDataKey and kms:Encrypt for writes")
                        + "."))


def check_s3_endpoint_policy(checker, bucket):
    t0 = time.time()
    got = checker.endpoints()
    if not got["ok"]:
        return aws_unread_row("S3 VPC Endpoint Policy", bucket, got, "the VPC endpoints")
    s3 = [e for e in got["data"] if str(e.get("ServiceName", "")).endswith(".s3")
          and e.get("VpcEndpointType") == "Gateway"]
    if not s3:
        return _na("S3 VPC Endpoint Policy", bucket, "The workspace VPC has no S3 gateway endpoint, so no "
                   "endpoint policy is on the path.", endpoint_ids=[])
    blocked = []
    for e in s3:
        doc = e.get("PolicyDocument")
        if not doc:
            continue
        if identity_policy_allows([doc], "s3:GetObject", f"arn:aws:s3:::{bucket}/x") is False:
            blocked.append(e.get("VpcEndpointId"))
    meta = {"endpoint_ids": [e.get("VpcEndpointId") for e in s3], "blocked": blocked}
    ms = (time.time() - t0) * 1000
    if blocked:
        return CheckResult(
            "S3 VPC Endpoint Policy", bucket, Status.FAIL,
            (f"The policy on S3 gateway endpoint {', '.join(blocked)} does not allow s3:GetObject on "
             f"`{bucket}`, so requests to it from the workspace subnets are refused at the endpoint."),
            duration_ms=ms, metadata=meta,
            recommendation=(f"Add `arn:aws:s3:::{bucket}` and `arn:aws:s3:::{bucket}/*` to an Allow "
                            f"statement in the policy of {blocked[0]} (VPC console > Endpoints > Policy). "
                            "Databricks also needs its own root and artifact buckets allowed there."))
    return CheckResult("S3 VPC Endpoint Policy", bucket, Status.PASS,
                       f"The S3 gateway endpoint policy allows `{bucket}`.", duration_ms=ms, metadata=meta)


def check_serverless_storage_policy(account_host, account_id, workspace_id, token, bucket,
                                    bucket_region="", workspace_region="", via_external_location=False):
    from serverless_ncc_checks import (_account_get, _product_in_dry_run, account_api_url,
                                       get_workspace_network_policy)
    t0 = time.time()
    host = account_host or AWS_ACCOUNT_HOST
    pid, err, kind = get_workspace_network_policy(host, account_id, workspace_id, token)
    if err:
        return CheckResult(
            "Serverless Network Policy (storage)", bucket, Status.SKIP,
            (f"Not read — the Databricks account API did not answer ({err[:160]}), so which network "
             "policy governs this workspace's serverless egress is UNKNOWN."),
            metadata={SKIP_KIND_META: SKIP_UNVERIFIED, "kind": kind},
            recommendation=("Reading the network policy needs a Databricks service principal that is an "
                            "account admin, or an account admin can check Account Console > Security > "
                            "Networking > Network policies themselves."))
    if not pid:
        return CheckResult("Serverless Network Policy (storage)", bucket, Status.PASS,
                           "No restricted network policy is attached to this workspace, so serverless "
                           "egress to S3 is not limited by one.", metadata={"policy": ""})
    read = _account_get(account_api_url(host, account_id, "network-policies", pid), token)
    if not read["ok"]:
        return CheckResult("Serverless Network Policy (storage)", bucket, Status.SKIP,
                           f"Not read — network policy `{pid}` is attached but could not be read "
                           f"({read['error'][:160]}).",
                           metadata={SKIP_KIND_META: SKIP_UNVERIFIED, "policy": pid})
    egress = ((read["data"] or {}).get("egress") or {})
    na = egress.get("network_access") or {}
    mode = na.get("restriction_mode", "FULL_ACCESS")
    meta = {"policy": pid, "restriction_mode": mode, "bucket": bucket}
    if mode != "RESTRICTED_ACCESS":
        return CheckResult("Serverless Network Policy (storage)", bucket, Status.PASS,
                           f"Network policy `{pid}` is in {mode} mode.", metadata=meta)
    entries = [e for e in na.get("allowed_storage_destinations") or []
               if str(e.get("storage_destination_type", "")).upper() == "AWS_S3"]
    listed = any(str(e.get("bucket_name", "")).lower() == bucket.lower() for e in entries)
    cross = bool(bucket_region and workspace_region and bucket_region != workspace_region)
    meta.update(listed=listed, cross_region=cross, via_external_location=via_external_location)
    ms = (time.time() - t0) * 1000
    if listed:
        return CheckResult("Serverless Network Policy (storage)", bucket, Status.PASS,
                           f"Network policy `{pid}` lists bucket `{bucket}` as an allowed storage destination.",
                           duration_ms=ms, metadata=meta)
    if via_external_location and not cross:
        return CheckResult("Serverless Network Policy (storage)", bucket, Status.PASS,
                           (f"Network policy `{pid}` restricts egress, and `{bucket}` is reached through a "
                            "Unity Catalog external location in the workspace's region. Databricks documents "
                            "that a restricted policy still allows destinations configured through Unity "
                            "Catalog external locations (docs.databricks.com/aws/en/security/network/"
                            "serverless-network-security/network-policies), so no separate entry is needed."),
                           duration_ms=ms, metadata=meta)
    dry = _product_in_dry_run(egress.get("policy_enforcement") or {}, None)
    why = ("the bucket is in another region, and cross-region buckets must be listed explicitly"
           if cross else "the path is not reached through a Unity Catalog external location")
    return CheckResult(
        "Serverless Network Policy (storage)", bucket, Status.WARN if dry else Status.FAIL,
        (f"Network policy `{pid}` restricts serverless egress and does not list bucket `{bucket}`; {why}."
         + (" The policy is in DRY_RUN: the violation is logged, not blocked." if dry else "")),
        duration_ms=ms, metadata=dict(meta, dry_run=dry),
        recommendation=(f"Account Console > Security > Networking > Network policies > `{pid}` > Egress > "
                        f"add a storage destination: type AWS S3, bucket `{bucket}`"
                        + (f", region {bucket_region}" if bucket_region else "")
                        + ". Changes can take time to propagate; restart the serverless compute after."))


# ---------------------------------------------------------------------------
# The diagnosis
# ---------------------------------------------------------------------------

AWS_STORAGE_ROWS = (
    ("storage_target", "Storage Target"),
    ("aws_uc_validation", "Unity Catalog Credential Validation"),
    ("aws_s3_bucket", "S3 Bucket"),
    ("aws_serverless_storage_policy", "Serverless Network Policy (storage)"),
    ("aws_s3_bucket_policy", "S3 Bucket Policy"),
    ("aws_s3_endpoint_policy", "S3 VPC Endpoint Policy"),
    ("aws_iam_trust", "IAM Role Trust Policy"),
    ("aws_iam_permissions", "IAM Role S3 Permissions"),
    ("aws_kms", "KMS Key Access"),
)


def _target_row(target):
    t = target or {}
    cred = t.get("credential") or {}
    label = t.get("url") or t.get("bucket") or "(storage)"
    if not t.get("bucket"):
        return CheckResult("Storage Target", label, Status.WARN,
                           f"No S3 bucket identified ({t.get('error') or 'nothing named one'}).",
                           metadata={"target": t})
    chain = (f"table `{t['table_info']['full_name']}` → " if t.get("table_info", {}).get("full_name") else "") \
        + f"{t.get('url')}"
    if t.get("external_location"):
        chain += f" → external location `{t['external_location']}` → credential `{cred.get('name')}`"
        if cred.get("role_arn"):
            chain += f" → IAM role `{cred['role_arn']}`"
    else:
        chain += f" ({t.get('chain_error') or 'no external location covers it'})"
    return CheckResult("Storage Target", label, Status.PASS if not t.get("degraded") else Status.WARN,
                       chain + "." + (f" {cred['error']}." if cred.get("error") else ""),
                       metadata={"target": t})


def _unchecked(reason):
    out = {}
    for key, label in AWS_STORAGE_ROWS[2:]:
        out[key] = CheckResult(label, "(not read)", Status.SKIP, f"Not checked — {reason}.",
                               metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    return out


def diagnose_aws_storage(target, compute_type, api=None, checker=None, workspace_url="", token="",
                         account=None, not_checked_reason=""):
    t = target or {}
    cred = t.get("credential") or {}
    bucket = t.get("bucket", "")
    rows = {"storage_target": _target_row(t)}
    if workspace_url and token:
        rows["aws_uc_validation"] = check_uc_storage_validation(workspace_url, token, t)
    if api is None or not bucket:
        rows.update(_unchecked(not_checked_reason or ("no AWS credential was provided" if bucket
                                                      else "no S3 bucket was identified")))
        return _storage_report(t, rows, compute_type, credential_free=True)
    b = check_s3_bucket(api, bucket)
    rows["aws_s3_bucket"] = b
    bmeta = b.metadata or {}
    same_region = not bmeta.get("cross_region")
    if compute_type == "serverless" and account:
        rows["aws_serverless_storage_policy"] = check_serverless_storage_policy(
            account.get("account_host"), account.get("account_id"), account.get("workspace_id"),
            account.get("token"), bucket, bucket_region=bmeta.get("region", ""),
            workspace_region=api.region, via_external_location=bool(t.get("external_location")))
    elif compute_type == "serverless":
        rows["aws_serverless_storage_policy"] = CheckResult(
            "Serverless Network Policy (storage)", bucket, Status.SKIP,
            "Not read — the Databricks account layer was not consulted (no account id / account "
            "credential), so whether the serverless network policy allows this bucket is UNKNOWN.",
            metadata={SKIP_KIND_META: SKIP_UNVERIFIED})
    else:
        rows["aws_serverless_storage_policy"] = _na("Serverless Network Policy (storage)", bucket,
                                                    "Not applicable — classic compute is not governed "
                                                    "by the serverless network policy.")
    vpce_ids, nat_ips, vpc_id = [], [], ""
    if compute_type == "classic" and checker is not None:
        vpc_id = checker.vpc_id
        eps = checker.endpoints()
        rts = checker.route_tables()
        if eps["ok"]:
            from aws_infra_checks import route_table_for_subnet
            subs, _known = checker.workspace_subnets()
            tables = {(route_table_for_subnet(rts["data"], s) or {}).get("RouteTableId") for s in subs} \
                if rts["ok"] else set()
            vpce_ids = [e.get("VpcEndpointId") for e in eps["data"]
                        if str(e.get("ServiceName", "")).endswith(".s3") and e.get("VpcEndpointType") == "Gateway"
                        and (not tables or set(e.get("RouteTableIds") or []) & tables)]
        egress = checker.check_subnet_egress()
        nat_ips = (egress.metadata or {}).get("nat_public_ips") or []
        rows["aws_s3_endpoint_policy"] = check_s3_endpoint_policy(checker, bucket)
    else:
        rows["aws_s3_endpoint_policy"] = _na("S3 VPC Endpoint Policy", bucket,
                                             "Not applicable — " + ("serverless requests do not use your "
                                             "VPC endpoints." if compute_type == "serverless" else
                                             "the workspace VPC was not read."))
    rows["aws_s3_bucket_policy"] = check_s3_bucket_policy(
        api, bucket, role_arn=cred.get("role_arn", ""), compute_type=compute_type,
        workspace_vpc_id=vpc_id, workspace_vpce_ids=vpce_ids, nat_public_ips=nat_ips,
        same_region=same_region, key=(t.get("prefix", "").rstrip("/") + "/x").lstrip("/"))
    rows["aws_iam_trust"] = check_iam_role_trust(api, cred.get("role_arn", ""), cred.get("external_id", ""),
                                                 cred.get("unity_catalog_iam_arn", ""))
    rows["aws_iam_permissions"] = check_iam_role_permissions(
        api, cred.get("role_arn", ""), bucket, t.get("prefix", ""), read_only=bool(cred.get("read_only")),
        kms_key=bmeta.get("kms_key", "") if bmeta.get("sse_algorithm", "").startswith("aws:kms") else "")
    kms = bmeta.get("kms_key", "") if str(bmeta.get("sse_algorithm", "")).startswith("aws:kms") else ""
    rows["aws_kms"] = (check_kms_key_access(api, kms, cred.get("role_arn", ""), bool(cred.get("read_only")))
                       if kms and cred.get("role_arn")
                       else _na("KMS Key Access", bucket, "The bucket does not use a customer KMS key."
                                if not kms else "Not applicable — no storage credential role to check."))
    return _storage_report(t, rows, compute_type)


def _d(pid, title, sev, root, ev, steps, confidence="high", needs_confirmation=False, follow_up=None):
    return Diagnosis(pattern_id=pid, title=title, severity=sev, confidence=confidence, root_cause=root,
                     evidence=ev, prescription=[s for s in steps if s], fix_order=1,
                     needs_confirmation=needs_confirmation, follow_up_questions=list(follow_up or []),
                     layer=AWS_LAYER_STORAGE)


def _rec(c):
    return [x for x in (getattr(c, "recommendation", "") or "").split("\n") if x.strip()]


def _compose(rows, compute_type):
    """Select the diagnoses in code, network before identity."""
    def st(k):
        c = rows.get(k)
        return getattr(c.status, "value", "") if c is not None else ""

    plane = "serverless" if compute_type == "serverless" else "classic"
    other = "classic" if plane == "serverless" else "serverless"
    network, identity = [], []
    b = rows.get("aws_s3_bucket")
    if b is not None and st("aws_s3_bucket") == "fail":
        return [_d("aws_storage_bucket_not_found", "The S3 bucket does not exist", Severity.CRITICAL,
                   b.message, [("aws_s3_bucket", b.message)], _rec(b))]
    sp = rows.get("aws_serverless_storage_policy")
    if st("aws_serverless_storage_policy") in ("fail", "warn") and not (sp.metadata or {}).get(SKIP_KIND_META):
        network.append(_d(
            "aws_storage_serverless_policy_blocks",
            "The serverless network policy does not allow this bucket",
            Severity.CRITICAL if st("aws_serverless_storage_policy") == "fail" else Severity.MEDIUM,
            sp.message, [("aws_serverless_storage_policy", sp.message)], _rec(sp)))
    bp = rows.get("aws_s3_bucket_policy")
    if st("aws_s3_bucket_policy") == "fail":
        network.append(_d(
            "aws_storage_bucket_policy_denies",
            f"The bucket policy denies requests from {plane} compute", Severity.CRITICAL,
            bp.message + (f" This is why it can work on {other} and fail on {plane}."
                          if (bp.metadata or {}).get("network_conditions") else ""),
            [("aws_s3_bucket_policy", bp.message)], _rec(bp)))
    elif st("aws_s3_bucket_policy") == "warn":
        network.append(_d(
            "aws_storage_bucket_policy_undecided",
            "A bucket policy condition may exclude this compute", Severity.MEDIUM, bp.message,
            [("aws_s3_bucket_policy", bp.message)], _rec(bp), confidence="medium",
            needs_confirmation=True,
            follow_up=[f"Does the same query work on {other} compute?"]))
    ep = rows.get("aws_s3_endpoint_policy")
    if st("aws_s3_endpoint_policy") == "fail":
        network.append(_d("aws_storage_endpoint_policy_blocks",
                          "The S3 VPC endpoint policy does not allow this bucket", Severity.CRITICAL,
                          ep.message, [("aws_s3_endpoint_policy", ep.message)], _rec(ep)))
    tr = rows.get("aws_iam_trust")
    if st("aws_iam_trust") == "fail":
        identity.append(_d("aws_storage_trust_policy",
                           "Unity Catalog cannot assume the storage credential's IAM role",
                           Severity.CRITICAL, tr.message, [("aws_iam_trust", tr.message)], _rec(tr)))
    pm = rows.get("aws_iam_permissions")
    if st("aws_iam_permissions") == "fail":
        identity.append(_d("aws_storage_role_permissions",
                           "The storage credential's IAM role is not allowed to read the bucket",
                           Severity.CRITICAL, pm.message, [("aws_iam_permissions", pm.message)], _rec(pm)))
    km = rows.get("aws_kms")
    if st("aws_kms") == "fail":
        identity.append(_d("aws_storage_kms", "The KMS key does not grant the storage credential's role",
                           Severity.CRITICAL, km.message, [("aws_kms", km.message)], _rec(km)))
    if network and identity:
        for d in identity:
            d.severity = Severity.HIGH
            d.root_cause += (" Fix the network-side block first: until it is fixed, this one is not "
                             "what the request fails on.")
    out = network + identity
    uc = rows.get("aws_uc_validation")
    if not out and st("aws_uc_validation") == "fail":
        out.append(_d("aws_storage_uc_validation_failed",
                      "Unity Catalog's own test of the credential fails", Severity.HIGH,
                      uc.message + " Nothing this run read about the bucket or the role explains it.",
                      [("aws_uc_validation", uc.message)],
                      ["Read the validation messages above: they come from S3 itself.",
                       "Check permission boundaries and organization SCPs on the role, which this "
                       "run does not evaluate."], confidence="medium"))
    return out


def _storage_report(target, rows, compute_type, credential_free=False):
    from correlation_engine import generate_summary
    diags = _compose(rows, compute_type)
    if not diags:
        unread = [getattr(c, "check_name", k) for k, c in rows.items()
                  if (getattr(c, "metadata", None) or {}).get(SKIP_KIND_META) == SKIP_UNVERIFIED]
        if credential_free:
            diags = [Diagnosis(
                pattern_id="aws_storage_needs_credential",
                title="Cannot determine the cause without reading AWS",
                severity=Severity.INFO, confidence="low", layer="",
                root_cause=("An S3 access denial can come from the bucket policy, an endpoint policy, the "
                            "serverless network policy, the IAM role or the KMS key, and none of those "
                            "was read, so no cause is named."),
                prescription=["Re-run with a read-only AWS credential in a Databricks secret scope; I "
                              "check the network side first, then the IAM role."], fix_order=1)]
        else:
            read = [getattr(c, "check_name", k) for k, c in rows.items()
                    if k.startswith("aws_") and getattr(c.status, "value", "") in ("pass", "warn")]
            diags = [Diagnosis(
                pattern_id="aws_storage_no_cause_found",
                title="Nothing read explains the access denial",
                severity=Severity.INFO, confidence="low", layer="",
                root_cause=((f"What was read — {', '.join(read)} — does not deny this request"
                             if read else "Nothing on the AWS side could be read")
                            + (f". Not read, and so not ruled out: {', '.join(unread)}" if unread else "")
                            + "."),
                prescription=["Check permission boundaries and organization SCPs on the role, which "
                              "this run does not evaluate.",
                              "Check the Unity Catalog privileges of the user (READ FILES / SELECT on "
                              "the external location or table): a PERMISSION_DENIED that names a "
                              "privilege is a Unity Catalog grant, not S3."], fix_order=99)]
    for i, d in enumerate(diags):
        if d.severity != Severity.INFO:
            d.fix_order = i + 1
    merged = merge_gate_skips(rows, [])
    label = (target or {}).get("url") or (target or {}).get("bucket") or "storage"
    return DiagnosticReport(target=label, host=(target or {}).get("bucket", ""), port=443, checks=merged,
                            diagnoses=diags, skipped=[], overall_status=derive_overall_status(merged, diags),
                            summary=generate_summary(diags, merged))
