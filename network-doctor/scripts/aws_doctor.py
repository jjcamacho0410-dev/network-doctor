"""The AWS half of the driver.

`run_network_doctor` stays the single entry point. When the workspace is on AWS it
hands the session here; everything the customer sees keeps the same contract as on
Azure: ONE question at a time, relayed verbatim; `simple` / `deep`; credentials by
secret-scope NAME only; a read-access check before any finding; the customer's own
cluster for classic probes (never one we create); chunked stages, one cell each; and
the same DONE payload (`chat_prescription`, dashboard, pointer).

What differs is what is read:
  * classic compute: the workspace VPC, through a read-only AWS credential stored in a
    Databricks secret scope (`aws-access-key-id`, `aws-secret-access-key`, optionally
    `aws-role-arn` for a read-only role that key assumes);
  * serverless compute and the workspace network record: the Databricks account API at
    accounts.cloud.databricks.com, through a Databricks service principal that is an
    account admin (`databricks-client-id`, `databricks-client-secret`).
"""

import json
import os
import re as _re

AWS_SAFETY_PREAMBLE = (
    "# Safe: reads Databricks secrets by KEY NAME only (never values), runs read-only DNS/TCP "
    "probes + AWS Describe/Get/List calls via a read-only credential, and mutates nothing.")
AWS_REFERENCE_DOC = "reference/PATH_AWS.md"

_CLUSTER_ID_RE = _re.compile(r"\b([0-9]{4}-[0-9]{6}-[A-Za-z0-9_]{4,})\b")
_UUID_RE = _re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", _re.I)
_NO = ("none", "no", "n/a", "não", "nao", "skip", "nenhum", "nenhuma")
_SCOPE_RE = _re.compile(r"^[A-Za-z0-9_.@-]{1,128}$")
_SECRET_RES = (
    _re.compile(r"\b(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}\b"),            # AWS access key ids
    _re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])"),  # AWS secret access key shape
    _re.compile(r"\bdapi[0-9a-f]{32}\b"),                                  # Databricks PAT
    _re.compile(r"\bdose[0-9a-f]{32}\b"),                                  # Databricks OAuth secret
    _re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),              # a JWT
)


def _looks_secret(value):
    v = str(value or "")
    return any(rx.search(v) for rx in _SECRET_RES)


def _quote(value):
    """A customer reply safe to repeat back: never a secret-shaped one, and short."""
    v = str(value or "")
    return "(not repeated)" if _looks_secret(v) else v[:40]
_MAX_UNANSWERED = 2

# ---------------------------------------------------------------------------
# Which cloud is this?
# ---------------------------------------------------------------------------


def cloud_from_host(host):
    h = str(host or "").lower().split("//")[-1].split("/")[0].split(":")[0]
    if h.endswith(".azuredatabricks.net") or h.endswith(".databricks.azure.cn") \
            or h.endswith(".databricks.azure.us"):
        return "azure"
    if h.endswith(".cloud.databricks.com") or h.endswith(".cloud.databricks.us") \
            or h.endswith(".cloud.databricks.mil"):
        return "aws"
    if h.endswith(".gcp.databricks.com"):
        return "gcp"
    return ""


# Only words that do not occur on Azure. "security group" does ("network security group"),
# and several termination codes (NPIP_TUNNEL_SETUP_FAILURE) exist on both clouds.
_AWS_TEXT_HINTS = ("amazonaws.com", "s3://", "s3a://", ".cloud.databricks.com", "aws_", "vpc-",
                   "sg-0", "subnet-0", "iam role", "instance profile", "amazons3exception",
                   "accounts.cloud.databricks.com", "route 53", "nat gateway")
_AZURE_TEXT_HINTS = ("azuredatabricks.net", "abfss://", ".windows.net", "vnet", " nsg", "x_nhc_",
                     "access connector", "azure", "adls", "/subscriptions/")


def detect_cloud(problem_text=""):
    """'aws' | 'azure' | 'gcp' | ''. The workspace's own hostname wins; text is a fallback."""
    try:
        from serverless_ncc_checks import _get_spark
        host = _get_spark().conf.get("spark.databricks.workspaceUrl", "") or ""
        c = cloud_from_host(host)
        if c:
            return c
    except Exception:
        pass
    low = f" {(problem_text or '').lower()} "
    aws = sum(1 for h in _AWS_TEXT_HINTS if h in low)
    az = sum(1 for h in _AZURE_TEXT_HINTS if h in low)
    if aws > az:
        return "aws"
    if az > aws:
        return "azure"
    return ""


def classify_aws(problem_text):
    from aws_cluster_start_checks import parse_aws_cluster_error
    from aws_storage_access_checks import looks_like_aws_storage_problem
    import doctor
    t = problem_text or ""
    if parse_aws_cluster_error(t)["is_cluster_start"]:
        return "C"
    if looks_like_aws_storage_problem(t):
        return "B"
    low = t.lower()
    if doctor._uc_table_from_text(t) and any(x in low for x in ("403", "forbidden", "denied", "permission")):
        return "B"
    return "A"


# ---------------------------------------------------------------------------
# Runtime facts
# ---------------------------------------------------------------------------

def _workspace():
    try:
        from serverless_ncc_checks import get_workspace_context
        return get_workspace_context() or {}
    except Exception:
        return {}


def _workspace_id():
    try:
        from serverless_ncc_checks import _get_dbutils
        ctx = _get_dbutils().notebook.entry_point.getDbutils().notebook().getContext()
        v = str(ctx.workspaceId().get())
        if v.isdigit():
            return v
    except Exception:
        pass
    try:
        from serverless_ncc_checks import _get_spark
        v = _get_spark().conf.get("spark.databricks.clusterUsageTags.orgId", "") or ""
        if v.isdigit():
            return v
    except Exception:
        pass
    return ""


# Cluster states a probe can run on (clusters/get `state`).
_CLUSTER_PROBE_STATES = ("RUNNING", "RESIZING")


def _cluster_record(cluster_id):
    """clusters/get, raw. {} on any failure."""
    if not cluster_id or cluster_id == "none":
        return {}
    try:
        import requests
        ws = _workspace()
        base, tok = ws.get("workspace_url", ""), ws.get("token", "")
        if not (base and tok):
            return {}
        base = base if base.startswith("http") else f"https://{base}"
        r = requests.get(f"{base}/api/2.1/clusters/get", params={"cluster_id": cluster_id},
                         headers={"Authorization": f"Bearer {tok}"}, timeout=15)
        return r.json() if r.status_code == 200 else {}
    except Exception:
        return {}


def _with_launch_facts(state, rec):
    """The cluster state plus what the launch-side checks need from clusters/get."""
    if not isinstance(state, dict) or not state.get("cluster_id") or not rec:
        return state
    return dict(state, aws_attributes=rec.get("aws_attributes") or {},
                driver_instance_id=(rec.get("driver") or {}).get("instance_id", ""),
                terminated_time=rec.get("terminated_time"),
                last_start_ms=rec.get("last_restarted_time") or rec.get("start_time"))


def _region_from_cluster(rec):
    zone = str(((rec or {}).get("aws_attributes") or {}).get("zone_id") or "")
    from aws_api import is_aws_region
    if zone and zone[:-1] and is_aws_region(zone[:-1]):
        return zone[:-1]
    return ""


def _detected_region(s):
    from aws_api import is_aws_region
    a = s["answers"]
    for v in (a.get("aws_region"), (s.get("_ws_net") or {}).get("region"), a.get("_cluster_region")):
        if v and is_aws_region(v):
            return v
    try:
        from serverless_ncc_checks import _get_spark
        for key in ("spark.databricks.clusterUsageTags.region",
                    "spark.databricks.clusterUsageTags.dataPlaneRegion"):
            v = _get_spark().conf.get(key, "") or ""
            if is_aws_region(v):
                return v
    except Exception:
        pass
    v = _region_from_workspace(s)
    return v if is_aws_region(v) else ""


def _region_from_workspace(s):
    """The workspace's region from its own availability zones (clusters/list-zones).

    Serverless notebooks carry no region in their Spark conf, so without this a classic
    storage run named by VPC id asked the customer for a region the workspace already knows.
    Read once per session.
    """
    a = s["answers"]
    if "_ws_region" in a:
        return a["_ws_region"]
    region = ""
    try:
        import requests
        ws = _workspace()
        base, tok = ws.get("workspace_url", ""), ws.get("token", "")
        if base and tok:
            base = base if base.startswith("http") else f"https://{base}"
            r = requests.get(f"{base}/api/2.0/clusters/list-zones", headers={"Authorization": f"Bearer {tok}"},
                             timeout=15)
            if r.status_code == 200:
                body = r.json() or {}
                zone = body.get("default_zone") or (body.get("zones") or [""])[0]
                region = _region_from_cluster({"aws_attributes": {"zone_id": zone}}) if zone else ""
    except Exception:
        region = ""
    a["_ws_region"] = region
    return region


# ---------------------------------------------------------------------------
# Session helpers
# ---------------------------------------------------------------------------

def _save(s, path):
    import doctor
    doctor._save_session(s, path)


def _rows_out(s):
    from report_builder import check_from_dict
    return {k: check_from_dict(v) for k, v in (s.get("aws_rows") or {}).items()}


def _rows_in(s, rows):
    from report_builder import check_to_dict
    cur = dict(s.get("aws_rows") or {})
    cur.update({k: check_to_dict(v) for k, v in rows.items()})
    s["aws_rows"] = cur


def _result(s, path, status, **extra):
    res = {"status": status, "session_path": path, "path": s["path"], "cloud": "aws",
           "reference_doc": AWS_REFERENCE_DOC}
    res.update(extra)
    return res


def _need(s, path, question, ids, interim=""):
    a = s["answers"]
    if a.pop("_secret_pasted", None):
        question = _SECRET_REFUSAL + question
    elif a.pop("_scope_unparsed", None):
        question = ("That is not a secret scope name (letters, digits, `-`, `_`, `.`, `@` only). " + question)
    a["_aws_last_asked"] = ids[0]
    _save(s, path)
    call = f"run_network_doctor(answers={{...}}, session_path=r'{path}')"
    print(f"[Doctor] NEED_INPUT (AWS, path {s['path']}). RELAY this ONE question to the customer "
          "VERBATIM and WAIT — no diagnosis yet:")
    if interim:
        print(f"[Doctor]   (relay this finding FIRST) {interim}")
    print(f"[Doctor]   - {question}")
    print("[Doctor] Then run this cell — LEAD IT WITH THE SAFETY COMMENT exactly as shown:")
    print(f"[Doctor]   {AWS_SAFETY_PREAMBLE}")
    print(f"[Doctor]   {call}  # fill these keys: {ids}")
    res = _result(s, path, "NEED_INPUT", questions=[{"ids": ids, "question": question}],
                  next_step=f"{AWS_SAFETY_PREAMBLE}\n{call}")
    if "compute_type" in ids:
        res["relay_rule"] = "ask the customer to confirm compute_type; never infer it from the problem text"
    if interim:
        res["interim_finding"] = interim
    return res


def _progress(s, path):
    _save(s, path)
    call = f"run_network_doctor(session_path=r'{path}')"
    print("[Doctor] NEXT — run this in a NEW cell, LEADING with the safety comment exactly as shown:")
    print(f"[Doctor]   {AWS_SAFETY_PREAMBLE}")
    print(f"[Doctor]   {call}")
    return _result(s, path, "IN_PROGRESS", next_step=f"{AWS_SAFETY_PREAMBLE}\n{call}")


def _error(s, path, message, error=""):
    _save(s, path)
    print(f"[Doctor] ERROR: {message}")
    return _result(s, path, "ERROR", error=error or message, message=message,
                   next_step="No cell to run. Relay the message below and stop.")


# ---------------------------------------------------------------------------
# Answers
# ---------------------------------------------------------------------------

def _init(s):
    import doctor
    from aws_storage_access_checks import parse_s3_reference
    a, text = s["answers"], s["problem"]
    if s["path"] == "A":
        host, port = doctor._extract_target(text)
        if host:
            a.setdefault("target_host", host)
            if port:
                a.setdefault("target_port", port)
    if s["path"] == "B":
        tbl = doctor._uc_table_from_text(text)
        if tbl:
            a.setdefault("full_table", tbl)
        b, p = parse_s3_reference(text)
        if b:
            a.setdefault("bucket", b)
            a.setdefault("prefix", p)
    m = _CLUSTER_ID_RE.search(text or "")
    if m and s["path"] in ("A", "C"):
        a.setdefault("_cluster_from_text", m.group(1))
    s["_aws_init"] = True


def _is_no(v):
    return str(v or "").strip().lower().strip("`.!") in _NO


def _normalize(s):
    import doctor
    from aws_api import is_aws_region
    from aws_storage_access_checks import parse_s3_reference
    a = s["answers"]
    # A pasted credential is dropped before anything stores or repeats it.
    for k in list(a):
        if not k.startswith("_") and _looks_secret(a[k]):
            a.pop(k)
            a["_secret_pasted"] = k
    # Azure-trained relays use the Azure key names; accept them.
    for alias, key in (("sp_scope", "aws_scope"), ("sp_declined", "aws_declined"),
                       ("account_declined", "account_declined")):
        if alias in a and key not in a:
            a[key] = a.pop(alias)
    if a.get("aws_gate"):
        g = str(a.pop("aws_gate")).strip().lower()
        if g.startswith("simple"):
            a["_aws_gate_choice"] = "simple"
        elif any(w in g for w in ("retry", "again", "done", "granted", "ready", "ok")):
            a["_aws_gate_retry"] = True
            a.pop("_aws_gate", None)
    if s["path"] == "C":
        a["analysis_depth"] = "simple" if a.get("_aws_gate_choice") == "simple" else "deep"
    d = doctor._read_depth(a.get("analysis_depth"))
    if d:
        a["analysis_depth"] = d
    else:
        a.pop("analysis_depth", None)
    sc = str(a.get("aws_scope") or "").strip()
    if sc:
        if doctor._is_scope_setup_request(sc):
            a.pop("aws_scope")
            a["_aws_setup"] = True
        elif _is_no(sc):
            a.pop("aws_scope")
            a["aws_declined"] = True
        elif not _SCOPE_RE.match(sc):
            a.pop("aws_scope")
            a["_scope_unparsed"] = True
        else:
            a.pop("aws_declined", None)
            if s["path"] in ("A", "B") and a.get("analysis_depth") == "simple" and \
                    a.get("_aws_auto_declined"):
                a["analysis_depth"] = "deep"
    if a.get("analysis_depth") == "simple" and not a.get("aws_scope") and not a.get("aws_declined"):
        a["aws_declined"] = True
        a["_aws_auto_declined"] = True
    acc = str(a.get("account_id") or "").strip()
    if acc:
        if _is_no(acc):
            a.pop("account_id")
            a["account_declined"] = True
        elif not _UUID_RE.match(acc):
            a.pop("account_id")
            a["_account_unparsed"] = _quote(acc)
    acs = str(a.get("account_scope") or "").strip()
    if acs and doctor._is_scope_setup_request(acs):
        a.pop("account_scope")
        a["_account_setup"] = True
    elif acs and _is_no(acs):
        a.pop("account_scope")
        a["account_declined"] = True
    elif acs and not _SCOPE_RE.match(acs):
        a.pop("account_scope")
        a["_scope_unparsed"] = True
    ct = str(a.get("compute_type") or "").strip().lower()
    if ct:
        if ct in ("serverless", "classic"):
            a["compute_type"] = ct
        else:
            a.pop("compute_type")
            if ct in doctor._COMPUTE_BOTH_TOKENS:
                a["_compute_both"] = True
    cid = str(a.get("cluster_id") or "").strip()
    if cid:
        if _is_no(cid):
            a["cluster_id"] = "none"
        else:
            m = _CLUSTER_ID_RE.search(cid)
            if m:
                a["cluster_id"] = m.group(1)
            else:
                a.pop("cluster_id")
                a["_cluster_unparsed"] = _quote(cid)
    vpc = str(a.get("vpc_id") or "").strip()
    if vpc:
        if _is_no(vpc):
            a.pop("vpc_id")
            a["vpc_declined"] = True
        else:
            m = _re.search(r"\bvpc-[0-9a-f]{8,17}\b", vpc)
            if m:
                a["vpc_id"] = m.group(0)
            else:
                a.pop("vpc_id")
                a["_vpc_unparsed"] = _quote(vpc)
    sg = str(a.get("security_group_id") or "")
    if sg:
        a["security_group_id"] = ",".join(_re.findall(r"\bsg-[0-9a-f]{8,17}\b", sg))
    reg = str(a.get("aws_region") or "").strip().lower()
    if reg and not is_aws_region(reg):
        a.pop("aws_region")
        a["_region_unparsed"] = _quote(reg)
    host = str(a.get("target_host") or "").strip()
    if host:
        if host.lower() == "classic":
            a.pop("target_host")
            a["compute_type"] = "classic"
        else:
            canon, port = doctor._split_host_port(host)
            if canon:
                a["target_host"] = canon
            if port and not str(a.get("target_port") or "").isdigit():
                a["target_port"] = port
    p = str(a.get("target_port") or "").strip()
    if p and not p.isdigit():
        a["target_port"] = "443"
    for key in ("bucket", "storage_target"):
        v = str(a.get(key) or "").strip()
        if not v:
            continue
        b, pref = parse_s3_reference(v)
        if not b and _re.fullmatch(r"[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]", v.lower()) and "." not in v[:1]:
            if v.count(".") == 2 and key == "storage_target":
                a["full_table"] = v
                a.pop(key)
                continue
            b, pref = v.lower(), ""
        if b:
            a["bucket"], a["prefix"] = b, a.get("prefix") or pref
        if key == "storage_target":
            a.pop(key, None)
    if a.get("cluster_id") in (None, "") and a.get("_cluster_from_text") and s["path"] == "C":
        a["cluster_id"] = a["_cluster_from_text"]


# ---------------------------------------------------------------------------
# Questions
# ---------------------------------------------------------------------------

_DEPTH_Q = {
    "A": ("Before I start, one choice — how far should I go?\n\n"
          "**`simple`** — no AWS credential needed. I test the network path itself: whether the name "
          "resolves, whether the port answers, whether TLS completes. On classic I still need the id of a "
          "running cluster to probe FROM (that is what makes the test happen inside your VPC).\n\n"
          "**`deep`** — all of that, plus your AWS network configuration on the path: security groups, "
          "network ACLs, route tables, NAT and transit gateways, peering, VPC endpoints, Route 53 and any "
          "Network Firewall. This is what names the exact object at fault and the change to make. It needs "
          "a **read-only** AWS credential stored in a Databricks secret scope.\n\n"
          "Answer `simple` or `deep`. `simple` is a real answer: the report names every layer it could not "
          "check."),
    "B": ("Before I start, one choice — how far should I go?\n\n"
          "**`simple`** — no AWS credential needed. I trace the Unity Catalog side: the table, its external "
          "location, the storage credential and its IAM role, and run Unity Catalog's own read-only test of "
          "that credential. What it cannot see is the AWS side — the bucket policy, endpoint policies, the "
          "role's trust and permissions, the KMS key — which is usually where an S3 denial is decided, so "
          "`simple` often ends without naming a cause.\n\n"
          "**`deep`** — the above plus that AWS side, network first, then IAM. It needs a **read-only** AWS "
          "credential stored in a Databricks secret scope.\n\nAnswer `simple` or `deep`."),
}


def _scope_q(path):
    why = {"A": "the workspace VPC on the path to the destination",
           "B": "the bucket, its policy, the IAM role and the KMS key",
           "C": ("the cross-account IAM role Databricks launches instances with, the cluster's instance "
                 "profile, and the workspace VPC (subnets, security groups, ACLs, routes, endpoints)")}[path]
    tail = ("" if path != "C" else " If you answer `none`, I report what Databricks itself recorded "
            "about the failed start, without naming an AWS cause.")
    return ("To read " + why + " I need a **read-only** AWS credential stored in Databricks Secrets. "
            "What is the NAME of the secret scope? (e.g. `nd-aws-read`; I read the keys "
            "`aws-access-key-id` and `aws-secret-access-key`, and `aws-role-arn` if you want me to assume "
            "a read-only role). Answer `create` and I'll walk you through making it, or `none` to continue "
            "without reading AWS." + tail)


_SETUP_AWS = (
    "No problem — here is how to create it. Run these in YOUR OWN terminal (Databricks CLI signed in to "
    "this workspace). The values are typed at your local prompt and never pasted into this chat:\n"
    "```\n"
    "databricks secrets create-scope <scope-name>\n"
    "databricks secrets put-secret <scope-name> aws-access-key-id\n"
    "databricks secrets put-secret <scope-name> aws-secret-access-key\n"
    "# optional — a read-only role the key may assume, instead of granting the key directly:\n"
    "databricks secrets put-secret <scope-name> aws-role-arn\n"
    "databricks secrets list-secrets <scope-name>\n"
    "```\n"
    "The IAM user (or the role) needs only Describe / Get / List permissions on networking, S3 "
    "configuration, IAM roles and KMS key policies — never write access, and never object data. The exact "
    "policy is in the skill's `reference/PATH_AWS.md` (section 'The read-only IAM policy'); attach it with "
    "`aws iam create-policy --policy-name network-doctor-read --policy-document file://nd-read.json`. "
    "When the scope exists, reply with just its NAME, or `none` to carry on without reading AWS.")

_SETUP_ACCOUNT = (
    "Here is how to create it. In your Databricks Account Console > User management > "
    "Service principals: create one (or pick one), give it the **Account admin** role, and generate an "
    "OAuth secret for it with scope **All APIs** and access **Read-only** — I only ever read the account, "
    "never change it. Then, in YOUR OWN terminal:\n"
    "```\n"
    "databricks secrets create-scope <scope-name>      # or reuse the AWS scope\n"
    "databricks secrets put-secret <scope-name> databricks-client-id\n"
    "databricks secrets put-secret <scope-name> databricks-client-secret\n"
    "```\n"
    "Reply with the scope NAME and your account id, or `none` to stand on the evidence I already have.")


def _account_q(s):
    purpose = {"A": ("the serverless network policy attached to this workspace (its egress allow-list) and "
                     "the NCC's private endpoint rules — that is what decides whether serverless may reach "
                     "this destination"),
               "B": ("the serverless network policy attached to this workspace — a restricted policy decides "
                     "which S3 buckets serverless may reach"),
               "C": ("the workspace's credential and network configurations — which cross-account IAM role "
                     "Databricks launches instances with, which VPC, subnets and security groups the "
                     "workspace uses, and Databricks' own validation of them")}[s["path"]]
    pre = ""
    if s["answers"].get("_account_unparsed"):
        pre = (f"That didn't read as an account id (`{s['answers']['_account_unparsed']}`) — it is a UUID. ")
    fallback = (" Answer `none` and I'll ask you for the VPC id instead." if s["path"] == "C"
                else " Or answer `none`.")
    # Only offer the "same scope" shortcut when an AWS scope was actually given: on a simple or
    # serverless run there is none, and an account id alone would leave the account layer unreadable.
    have_aws = bool(s["answers"].get("aws_scope")) and not s["answers"].get("aws_declined")
    same = (" If it is the same scope as the AWS credential, give just the account id." if have_aws else "")
    return (pre + "To read " + purpose + ", I need two things in one answer: (1) your Databricks **account id** "
            "(a UUID, in the Account Console URL), and (2) `account_scope`, the NAME of a secret scope holding "
            "`databricks-client-id` / `databricks-client-secret` of a Databricks service principal that is an "
            "**account admin** — this is a Databricks grant, not an AWS one." + same +
            " Answer `create` as the scope for the steps." + fallback)


_SECRET_REFUSAL = (
    "That looked like a credential value, so I did not use it, store it or repeat it. Treat it as "
    "compromised and rotate it now (AWS: IAM > Users > Security credentials > deactivate the access key; "
    "Databricks: revoke the token or OAuth secret). Store the replacement in a Databricks secret scope "
    "and send me only the scope NAME. ")


def _questions(s):
    """Every still-open question, in ask order: (ids, text)."""
    a, p, qs = s["answers"], s["path"], []
    deep = a.get("analysis_depth") == "deep"
    if p in ("A", "B") and not a.get("analysis_depth"):
        qs.append((["analysis_depth"], _DEPTH_Q[p]))
    if p == "A" and not a.get("target_host"):
        qs.append((["target_host", "target_port"],
                   "Which destination host (and port) is failing? e.g. `mydb.abc123.us-east-1.rds.amazonaws.com:5432`"
                   " or `sql01.corp.internal:1433`."))
    if p == "B" and not (a.get("full_table") or a.get("bucket")):
        pre = (f"Unity Catalog would not resolve that ({a['_table_unresolved']}). "
               if a.get("_table_unresolved") else "")
        qs.append((["full_table", "bucket"],
                   pre + "Which Unity Catalog table fails (catalog.schema.table), or which S3 path / bucket "
                   "(e.g. `s3://my-bucket/path`)? Either one is enough."))
    if p in ("A", "B") and a.get("compute_type") not in ("serverless", "classic"):
        both = ("One diagnosis covers one plane: classic compute uses your VPC, serverless does not touch "
                "it and is governed by your Databricks account's network policy. ")
        qs.append((["compute_type"],
                   (both if a.get("_compute_both") else "") + "Which compute is this happening on — "
                   "`serverless` or `classic`? If both, answer with the one to look at first and run a "
                   "second diagnosis for the other."))
    classic = a.get("compute_type") == "classic"
    if p == "A" and classic and "cluster_id" not in a:
        pre = (f"I could not read a cluster id in `{a['_cluster_unparsed']}`. " if a.get("_cluster_unparsed") else "")
        if a.get("_cluster_not_running"):
            nid, nstate = a["_cluster_not_running"]
            pre = (f"Cluster `{nid}` is {nstate}, so the probes cannot run on it. Start it (Compute > the "
                   "cluster > Start) and send its id again once it is RUNNING, or send another running "
                   "cluster's id. ")
        qs.append((["cluster_id"],
                   pre + "The probes have to run from INSIDE your workspace VPC, so they run on one of your "
                   "classic clusters. Paste a RUNNING cluster's id (like `1209-123456-abcd1234`). If none is "
                   "running, start a single-node one with a short auto-terminate and send its id — I do not "
                   "create compute in your workspace. Or `none` to skip the in-VPC probes."))
    if p == "C" and "cluster_id" not in a and not a.get("cluster_declined"):
        qs.append((["cluster_id"],
                   "Which cluster fails to start? Paste its id (like `1209-123456-abcd1234`) so I can read its "
                   "termination reason, or `none`."))
    needs_aws = (p == "C" or (deep and (classic or p == "B")))
    if needs_aws and not a.get("aws_scope") and not a.get("aws_declined"):
        qs.append((["aws_scope", "aws_declined"], (a.get("_aws_scope_problem") or "") + _scope_q(p)))
    have_aws = bool(a.get("aws_scope")) and not a.get("aws_declined")
    if p == "C" and have_aws and not a.get("account_id") and not a.get("account_declined"):
        qs.append((["account_id", "account_scope", "account_declined"], _account_q(s)))
    if p == "B" and have_aws and a.get("compute_type") == "serverless" and \
            not a.get("account_id") and not a.get("account_declined"):
        qs.append((["account_id", "account_scope", "account_declined"], _account_q(s)))
    need_vpc = have_aws and (
        (p == "A" and classic and str(a.get("cluster_id")) == "none")
        or (p == "B" and classic and not a.get("cluster_id"))
        or (p == "C" and (a.get("account_declined") or a.get("_account_no_network"))))
    if need_vpc and not a.get("vpc_id") and not a.get("vpc_declined"):
        ask = ("Which VPC is the workspace in? Give the VPC id (`vpc-...`)"
               + (", and the workspace security group id (`sg-...`) if you know it" if p != "B" else "")
               + (", or a running cluster id instead" if p == "B" else "") + "; or `none`.")
        if a.get("_vpc_unparsed"):
            ask = f"That didn't read as a VPC id (`{a['_vpc_unparsed']}`). " + ask
        qs.append((["vpc_id", "security_group_id", "cluster_id", "vpc_declined"], ask))
    # The region is needed to read a VPC. A serverless storage run reads only global /
    # bucket-scoped APIs, so it does not ask (and then makes no cross-region claim).
    reads_vpc = p == "C" or classic
    if have_aws and reads_vpc and not _detected_region(s) and not (p == "C" and a.get("account_id")):
        pre = (f"`{a['_region_unparsed']}` is not an AWS region. " if a.get("_region_unparsed") else "")
        qs.append((["aws_region"], pre + "Which AWS region is the workspace in? (e.g. `us-east-1`)"))
    return qs


def _bound(s, path, replied):
    """A question that two replies did not answer gets a default, or stops the run."""
    a = s["answers"]
    qs = _questions(s)
    now = qs[0][0][0] if qs else ""
    counts = dict(a.get("_aws_ask_counts") or {})
    if replied and now and now == a.get("_aws_last_asked"):
        counts[now] = int(counts.get(now) or 0) + 1
    a["_aws_ask_counts"] = counts
    if not now or counts.get(now, 0) < _MAX_UNANSWERED:
        return None
    if now == "analysis_depth":
        a["analysis_depth"] = "deep"
        print("[Doctor] The depth answer did not come back twice; assuming `deep`. TELL THE CUSTOMER, and "
              "that `none` to any credential question is still open.")
    elif now == "aws_scope":
        a["aws_declined"] = True
        if s["path"] in ("A", "B"):
            a["analysis_depth"] = "simple"
        print("[Doctor] The AWS credential was asked for twice without a scope name; continuing WITHOUT "
              "reading AWS. TELL THE CUSTOMER that the AWS layer is not inspected and the report names it.")
    elif now == "cluster_id":
        a["cluster_id"] = "none"
    elif now == "account_id":
        a["account_declined"] = True
    elif now == "vpc_id":
        a["vpc_declined"] = True
    else:
        return _error(s, path, {
            "compute_type": ("I need to know whether this fails on SERVERLESS or CLASSIC compute, and I cannot "
                             "pick for you: they are different networks. Start again and answer `serverless` "
                             "or `classic`."),
            "target_host": "I need the failing destination host to diagnose a connectivity problem.",
            "full_table": "I need the failing table or the S3 bucket to diagnose a storage error.",
            "aws_region": "I need the workspace's AWS region to read its VPC.",
        }.get(now, "A required answer did not come back."), error=f"{now} not established")
    _normalize(s)
    return None


# ---------------------------------------------------------------------------
# Credentials, reachability and the read-access gate
# ---------------------------------------------------------------------------

def _dbutils():
    from serverless_ncc_checks import _get_dbutils
    return _get_dbutils()


def _aws_api(s):
    """(AwsApi, error)."""
    from aws_api import AwsApi, load_aws_credentials_from_secrets
    a = s["answers"]
    ref = {"scope": a["aws_scope"]}
    for k in ("access_key_id_key", "secret_access_key_key", "session_token_key", "role_arn_key"):
        if a.get(k):
            ref[k] = a[k]
    try:
        creds = load_aws_credentials_from_secrets(_dbutils(), ref)
    except Exception as e:
        return None, str(e)
    region = _detected_region(s) or "us-east-1"
    api = AwsApi(creds, region=region)
    api.region_known = bool(_detected_region(s))
    return api, ""


def account_host_for(workspace_host):
    """The account console host that serves this workspace's cloud."""
    h = str(workspace_host or "").lower().split("//")[-1].split("/")[0]
    if h.endswith(".cloud.databricks.us"):
        return "https://accounts.cloud.databricks.us"
    if h.endswith(".cloud.databricks.mil"):
        return "https://accounts.cloud.databricks.mil"
    return "https://accounts.cloud.databricks.com"


def _account_token(s):
    """(account dict for the checks, error)."""
    from aws_api import get_aws_account_token, load_account_sp_from_secrets
    AWS_ACCOUNT_HOST = account_host_for(_workspace().get("workspace_url", ""))
    a = s["answers"]
    scope = a.get("account_scope") or a.get("aws_scope")
    if not (a.get("account_id") and scope):
        return None, "no account id / account credential"
    try:
        sp = load_account_sp_from_secrets(_dbutils(), {"scope": scope})
    except Exception as e:
        return None, str(e)
    tok = get_aws_account_token(a["account_id"], sp["client_id"], sp["client_secret"],
                                account_host=AWS_ACCOUNT_HOST)
    if tok.error:
        return None, f"the account-API token could not be minted ({tok.error})"
    return {"account_host": AWS_ACCOUNT_HOST, "account_id": a["account_id"],
            "workspace_id": a.get("workspace_id") or _workspace_id(), "token": str(tok)}, ""


def _egress_blocked(s, path, api, reason):
    from aws_api import aws_api_hosts
    a = s["answers"]
    a["_aws_egress_asks"] = int(a.get("_aws_egress_asks") or 0) + 1
    if a["_aws_egress_asks"] > _MAX_UNANSWERED:
        a["_aws_unreachable"] = reason
        return None
    hosts = ", ".join(f"`{h}`" for h in aws_api_hosts(api.region))
    return _need(s, path, (
        f"I can't reach the AWS API from the compute I'm running on ({reason}), so I have NOT read your AWS "
        "configuration. This is an EGRESS block, not a permissions problem.\n\nAllow outbound HTTPS to "
        f"{hosts} from this compute, then reply `ready` and I'll read it live:\n- **Serverless notebook**: "
        "Account Console > Security > Network policies — add those names to the policy's allowed "
        "destinations.\n- **Classic**: the route / security group / firewall of the cluster's subnet must "
        "allow them (or add VPC endpoints for EC2, STS and S3). If this notebook runs on a cluster INSIDE the "
        "workspace VPC, the block may be the very problem you are diagnosing — for example an interface VPC "
        "endpoint for STS or EC2 whose security group does not admit the cluster's subnet. Run me from a "
        "serverless notebook to read the VPC from outside it.\n\nIf your policy "
        "forbids that egress, answer `none` and I'll report the AWS layer as not inspected."),
        ["egress_enabled"])


def _gate_question(s, path, gate):
    from aws_api import AWS_READ_ACTIONS, aws_read_policy_document
    a = s["answers"]
    a["_aws_gate"] = gate
    arn = gate.get("identity", "")
    who = arn.split(":")[-1] if arn else "the credential's IAM principal"
    if ":assumed-role/" in arn:
        name = arn.split(":assumed-role/")[1].split("/")[0]
        cmd = f"aws iam put-role-policy --role-name {name}"
    elif ":user/" in arn:
        name = arn.split(":user/")[1]
        cmd = f"aws iam put-user-policy --user-name {name}"
    else:
        cmd = "aws iam put-user-policy --user-name <the IAM user>"
    missing = "\n".join(f"- `{m['action']}` — {m['holds']}" for m in gate["missing"])
    q = (f"Before I diagnose anything: the AWS credential in secret scope `{a.get('aws_scope')}` "
         f"(`{who}`) cannot read everything this diagnosis needs, and an unreadable object would look like "
         f"an absent one. Missing:\n{missing}\n\nThese are read-only (Describe / Get / List). To grant the "
         "complete read-only set in one step, save this as `nd-read.json` and attach it:\n```json\n"
         + aws_read_policy_document(AWS_READ_ACTIONS) + "\n```\n```\n" + cmd
         + " --policy-name network-doctor-read --policy-document file://nd-read.json\n```\n"
         "Reply `retry` once it is attached, or `simple` to continue without reading AWS.")
    print("[Doctor] The AWS credential cannot read what the diagnosis needs — relay the question VERBATIM, "
          "policy and command included; present NO diagnosis.")
    return _need(s, path, q, ["aws_gate"])


def _reask_scope(s, path, why):
    """A scope that could not be used is a question to ask again, not the end of the run.

    Twice is enough: after a second unusable scope the run stops with the same reason.
    """
    a = s["answers"]
    a["_aws_scope_fails"] = int(a.get("_aws_scope_fails") or 0) + 1
    if a["_aws_scope_fails"] > _MAX_UNANSWERED:
        return _error(s, path, why)
    a.pop("aws_scope", None)
    a.pop("_aws_scope_ok", None)
    a["_aws_scope_problem"] = why + " "
    s["stage"] = "intake"
    q = _questions(s)
    return _need(s, path, q[0][1], q[0][0]) if q else _error(s, path, why)


def _validate_scope(s, path):
    """Read the AWS credential by key name as soon as the scope is named.

    Reading secrets needs no network, so a wrong scope or key name is caught at the question
    that introduced it, instead of after every later question was asked.
    """
    a = s["answers"]
    scope = a.get("aws_scope")
    if not scope or a.get("aws_declined") or a.get("_aws_scope_ok") == scope:
        return None
    if s.get("stage") not in (None, "intake", "ready"):
        return None
    _api, err = _aws_api(s)
    if err:
        return _reask_scope(s, path, f"I could not use secret scope `{scope}`: {err}")
    a["_aws_scope_ok"] = scope
    a.pop("_aws_scope_problem", None)
    return None


def _check_access(s, path, api, vpc_id="", dns=False, firewall=False, bucket="", role_name=""):
    """None when the run may proceed; otherwise a result to return."""
    from aws_api import aws_read_gate, probe_aws_reachability
    a = s["answers"]
    if a.get("_aws_unreachable"):
        return None
    reach = probe_aws_reachability(api.region)
    if not reach["reachable"]:
        if a.get("egress_enabled") and _is_no(a.get("egress_enabled")):
            a["_aws_unreachable"] = reach["reason"]
            return None
        a.pop("egress_enabled", None)
        stop = _egress_blocked(s, path, api, reach["reason"])
        if stop is not None:
            return stop
    gate = aws_read_gate(api, vpc_id=vpc_id, dns=dns, firewall=firewall, bucket=bucket, role_name=role_name)
    if gate["status"] == "ok":
        a.pop("_aws_gate", None)
        a["_aws_identity"] = gate["identity"]
        return None
    if gate["status"] == "fail":
        return _gate_question(s, path, gate)
    if gate["status"] == "credentials":
        why = (f"AWS rejected the credential in secret scope `{a.get('aws_scope')}` "
               f"({gate['detail'][:160]}). Check the access key id and secret (and the role ARN, if set). "
               "This is not a permissions finding; granting more access would not help.")
        return _reask_scope(s, path, why)
    if gate["status"] == "unreachable":
        return _egress_blocked(s, path, api, gate["detail"])  # None once bounded: run without AWS
    return _error(s, path, (f"AWS answered with an error while I checked the credential's access "
                            f"({gate['detail'][:160]}), so I have not diagnosed anything. Run me again in a "
                            "minute."))


def _denials_stop(s, path):
    """A permission refusal during the checks voids them: ask, as the gate does."""
    from aws_api import drain_aws_denials
    denied = drain_aws_denials()
    if not denied:
        return None
    s["aws_rows"] = {}
    s["stage"] = "ready"
    holds = {d["action"]: f"needed to read {d['resource'] or 'this layer'}" for d in denied}
    return _gate_question(s, path, {"status": "fail", "identity": s["answers"].get("_aws_identity", ""),
                                    "missing": [{"action": k, "holds": v} for k, v in holds.items()]})


def _network(s, api):
    """The workspace network {vpc_id, subnet_ids, security_group_ids, source} or {"error"}."""
    from aws_infra_checks import aws_network_from_instance, aws_network_from_vpc
    a = s["answers"]
    cid = a.get("cluster_id")
    if cid and cid != "none":
        rec = _cluster_record(cid)
        iid = ((rec.get("driver") or {}).get("instance_id")) if rec else ""
        if iid:
            got = aws_network_from_instance(api, iid)
            if not got.get("error"):
                return got
    if a.get("vpc_id"):
        got = aws_network_from_vpc(api, a["vpc_id"])
        if got.get("error"):
            return got
        sgs = [g for g in str(a.get("security_group_id") or "").split(",") if g]
        if sgs:
            got["security_group_ids"] = sgs
        return got
    return {"error": "the workspace VPC is not known (no running cluster and no VPC id)"}


# ---------------------------------------------------------------------------
# Presenting
# ---------------------------------------------------------------------------

def _present(s, path, report):
    import doctor
    res = doctor._present(s, path, report)
    res["reference_doc"] = AWS_REFERENCE_DOC
    res["cloud"] = "aws"
    s["last_result"] = res
    _save(s, path)
    return res


def _unread_rows(rows_spec, reason):
    from models import CheckResult, SKIP_KIND_META, SKIP_UNVERIFIED, Status
    return {k: CheckResult(label, "(not read)", Status.SKIP, f"Not checked — {reason}.",
                           metadata={SKIP_KIND_META: SKIP_UNVERIFIED}) for k, label in rows_spec}


def _assemble(s, rows, rules=None, context=None):
    from aws_correlation import aws_correlate
    from correlation_engine import generate_summary
    from models import DiagnosticReport, derive_overall_status, merge_gate_skips
    skipped = [tuple(x) for x in (s.get("aws_skipped") or [])]
    ctx = dict(context or {}, gate_skipped=skipped)
    diags = aws_correlate(rows, ctx, rules=rules)
    merged = merge_gate_skips(rows, skipped)
    host = s["answers"].get("target_host", "")
    port = int(s["answers"].get("target_port") or 443)
    return DiagnosticReport(target=f"{host}:{port}" if host else s["path"], host=host, port=port,
                            checks=merged, diagnoses=diags, skipped=skipped,
                            overall_status=derive_overall_status(merged, diags),
                            summary=generate_summary(diags, merged))


# ---------------------------------------------------------------------------
# Path A
# ---------------------------------------------------------------------------

def _probe_context(s):
    a = s["answers"]
    ctx = {"compute_type": a.get("compute_type", "serverless")}
    cid = a.get("cluster_id")
    if a.get("compute_type") == "classic" and cid and cid != "none":
        ws = _workspace()
        if ws.get("workspace_url") and ws.get("token"):
            ctx["probe_on_cluster"] = {"workspace_url": ws["workspace_url"], "token": ws["token"],
                                       "cluster_id": cid}
    return ctx


def _run_probes(s):
    from models import unverified
    from orchestrator import _PROBE_CHECKS, _run_check_list
    from aws_connectivity import aws_reword_probe
    a = s["answers"]
    host, port = a["target_host"], int(a.get("target_port") or 443)
    ctx = _probe_context(s)
    completed, skipped = {}, []
    classic = a.get("compute_type") == "classic"
    if classic and "probe_on_cluster" not in ctx and not a.get("_imds_classic"):
        why = ("no running classic cluster was given to probe from, and running them in this session would "
               "measure a different network (not your VPC)")
        skipped = [(n, unverified(f"Not measured — {why}"), "unverified") for n in _PROBE_CHECKS]
    else:
        ctx.update(host=host, port=port)
        _run_check_list(list(_PROBE_CHECKS), host, port, completed, skipped, ctx)
    from aws_connectivity import aws_settle_tls
    aws_settle_tls(completed)
    for c in completed.values():
        aws_reword_probe(c)
        for attr in ("message", "recommendation"):
            setattr(c, attr, _aws_words(getattr(c, attr, "") or ""))
    _rows_in(s, completed)
    s["aws_skipped"] = [[x[0], _aws_words(str(x[1])), x[2] if len(x) > 2 else "unverified"] for x in skipped]


def _aws_words(text):
    """The shared probe engine words its reasons for Azure; say the AWS object instead."""
    return (text.replace("inside your VNet", "inside your VPC").replace("your VNet", "your VPC")
                .replace("the VNet", "the VPC"))


def _stage_A(s, path):
    from aws_connectivity import AWS_CLASSIC_ROWS, run_aws_classic_checks, run_aws_serverless_checks
    from aws_correlation import AWS_CONNECTIVITY_RULES
    from aws_infra_checks import AwsInfraChecker
    a = s["answers"]
    classic = a.get("compute_type") == "classic"
    deep_aws = classic and a.get("aws_scope") and not a.get("aws_declined") \
        and a.get("_aws_gate_choice") != "simple"
    if s["stage"] == "ready":
        if deep_aws:
            api, err = _aws_api(s)
            if err:
                return _error(s, path, f"Could not read the AWS credential: {err}")
            net = _network(s, api)
            if net.get("error"):
                a["_aws_network_error"] = net["error"]
            else:
                s["_aws_network"] = net
            stop = _check_access(s, path, api, vpc_id=(s.get("_aws_network") or {}).get("vpc_id", ""),
                                 dns=True, firewall=True)
            if stop is not None:
                return stop
        _run_probes(s)
        s["stage"] = "infra"
        return _progress(s, path)
    if s["stage"] == "infra":
        rows = _rows_out(s)
        host, port = a["target_host"], int(a.get("target_port") or 443)
        if classic:
            net = s.get("_aws_network") or {}
            if deep_aws and net.get("vpc_id") and not a.get("_aws_unreachable"):
                api, err = _aws_api(s)
                if err:
                    return _error(s, path, f"Could not read the AWS credential: {err}")
                from aws_api import drain_aws_denials
                drain_aws_denials()
                checker = AwsInfraChecker(api, net["vpc_id"], net.get("subnet_ids"),
                                          net.get("security_group_ids"), source=net.get("source", ""))
                new = run_aws_classic_checks(checker, host, port, rows)
                stop = _denials_stop(s, path)
                if stop is not None:
                    return stop
                _rows_in(s, new)
            else:
                reason = (_why_aws_unread(s) or a.get("_aws_network_error") or "the workspace VPC is not known")
                _rows_in(s, _unread_rows(AWS_CLASSIC_ROWS, reason))
        else:
            failing = [k for k in ("dns", "tcp", "tls") if k in rows and rows[k].is_failure()]
            if failing and not (a.get("account_id") or a.get("account_declined") or a.get("_account_offered")):
                a["_account_offered"] = True
                if a.get("_account_setup"):
                    a.pop("_account_setup")
                    return _need(s, path, _SETUP_ACCOUNT, ["account_scope", "account_id", "account_declined"])
                ev = "; ".join(f"{rows[k].check_name}: {rows[k].message}" for k in failing)
                return _need(s, path, _account_q(s), ["account_id", "account_scope", "account_declined"],
                             interim=(f"Measured from this serverless session: {ev}. Serverless compute does "
                                      "not use your VPC, so this is decided by your Databricks account's "
                                      "network policy (and the NCC, for a private destination) or by the "
                                      "destination's own firewall."))
            if a.get("_account_setup"):
                a.pop("_account_setup")
                return _need(s, path, _SETUP_ACCOUNT, ["account_scope", "account_id", "account_declined"])
            if a.get("account_id"):
                account, err = _account_token(s)
                if account:
                    from aws_storage_access_checks import parse_s3_reference
                    bucket, _p = parse_s3_reference(host)
                    _rows_in(s, run_aws_serverless_checks(account, host, port, rows, bucket=bucket))
                else:
                    _rows_in(s, _unread_rows((("egress_policy", "Egress Network Policy"),
                                              ("aws_ncc_pe", "NCC Private Endpoint Rules")), err))
        s["stage"] = "finalize"
        return _progress(s, path)
    report = _assemble(s, _rows_out(s), rules=AWS_CONNECTIVITY_RULES,
                       context={"compute_type": a.get("compute_type")})
    return _present(s, path, report)


def _why_aws_unread(s):
    a = s["answers"]
    if a.get("_aws_gate_choice") == "simple":
        return ("the AWS credential could not read everything needed and you chose the simple analysis — "
                "these layers were not read, rather than read and found wanting")
    if a.get("_aws_auto_declined"):
        return "you chose the simple analysis, which uses no AWS credential"
    if a.get("aws_declined"):
        return "no AWS credential was provided"
    if a.get("_aws_unreachable"):
        return f"the AWS API was not reachable from this runtime ({a['_aws_unreachable']})"
    return ""


# ---------------------------------------------------------------------------
# Path B
# ---------------------------------------------------------------------------

def _stage_B(s, path):
    from aws_storage_access_checks import aws_resolve_storage_target, diagnose_aws_storage
    from aws_infra_checks import AwsInfraChecker
    a = s["answers"]
    ws = _workspace()
    target = aws_resolve_storage_target(ws.get("workspace_url", ""), ws.get("token", ""),
                                        full_table=a.get("full_table", ""), bucket=a.get("bucket", ""),
                                        prefix=a.get("prefix", ""))
    if not target["bucket"]:
        a["_table_asks"] = int(a.get("_table_asks") or 0) + 1
        if a["_table_asks"] > _MAX_UNANSWERED:
            return _error(s, path, f"I could not resolve a storage target ({target['error']}). Start again "
                                   "with the failing table name or the s3:// path.")
        a["_table_unresolved"] = target["error"]
        a.pop("full_table", None)
        a.pop("bucket", None)
        q = _questions(s)
        return _need(s, path, q[0][1], q[0][0]) if q else _error(s, path, target["error"])
    compute = a.get("compute_type")
    deep = a.get("aws_scope") and not a.get("aws_declined") and a.get("_aws_gate_choice") != "simple"
    if not deep:
        report = diagnose_aws_storage(target, compute, api=None, workspace_url=ws.get("workspace_url", ""),
                                      token=ws.get("token", ""), not_checked_reason=_why_aws_unread(s))
        return _present(s, path, report)
    api, err = _aws_api(s)
    if err:
        return _error(s, path, f"Could not read the AWS credential: {err}")
    checker = None
    if compute == "classic":
        net = _network(s, api)
        if not net.get("error"):
            checker = AwsInfraChecker(api, net["vpc_id"], net.get("subnet_ids"), net.get("security_group_ids"))
    role = (target.get("credential") or {}).get("role_arn", "")
    stop = _check_access(s, path, api, vpc_id=checker.vpc_id if checker else "", bucket=target["bucket"],
                         role_name=role.split("/")[-1] if role else "")
    if stop is not None:
        return stop
    account = None
    if compute == "serverless" and a.get("account_id"):
        account, _err = _account_token(s)
    from aws_api import drain_aws_denials
    drain_aws_denials()
    report = diagnose_aws_storage(target, compute, api=api, checker=checker,
                                  workspace_url=ws.get("workspace_url", ""), token=ws.get("token", ""),
                                  account=account)
    stop = _denials_stop(s, path)
    if stop is not None:
        return stop
    return _present(s, path, report)


# ---------------------------------------------------------------------------
# Path C
# ---------------------------------------------------------------------------

def _stage_C(s, path):
    import doctor
    from aws_cluster_start_checks import (diagnose_aws_cluster_start,
                                          diagnose_aws_cluster_start_databricks_only,
                                          get_aws_workspace_network)
    a = s["answers"]
    cid = a.get("cluster_id") if a.get("cluster_id") not in (None, "", "none") else ""
    state = doctor._cluster_state(cid) if cid else None
    rec = _cluster_record(cid) if cid else {}
    state = _with_launch_facts(state, rec)
    if rec and not a.get("_cluster_region"):
        a["_cluster_region"] = _region_from_cluster(rec)
    ws = _workspace()
    host = ws.get("workspace_url", "")
    if not a.get("aws_scope") or a.get("aws_declined") or a.get("_aws_gate_choice") == "simple":
        reason = _why_aws_unread(s) or "no AWS credential was provided"
        report = diagnose_aws_cluster_start_databricks_only(
            s["problem"], cluster_state=state, not_checked_reason=reason, target=host)
        return _present(s, path, report)
    ws_net, ws_err = None, ""
    if a.get("account_id"):
        account, err = _account_token(s)
        if account:
            ws_net = get_aws_workspace_network(account["account_host"], account["account_id"],
                                               account["workspace_id"], account["token"])
            if not ws_net.get("ok"):
                ws_err = (f"the Databricks account API did not return the workspace's network configuration "
                          f"({ws_net.get('error', '')[:160]})")
            else:
                s["_ws_net"] = {"region": ws_net.get("region", "")}
        else:
            ws_err = err
    else:
        ws_err = "no Databricks account id was given"
    api, err = _aws_api(s)
    if err:
        return _error(s, path, f"Could not read the AWS credential: {err}")
    if ws_net and ws_net.get("ok") and ws_net.get("vpc_id"):
        net = {"vpc_id": ws_net["vpc_id"], "subnet_ids": ws_net["subnet_ids"],
               "security_group_ids": ws_net["security_group_ids"], "source": "the workspace network configuration"}
    elif ws_net and ws_net.get("managed_vpc"):
        net = {}
    else:
        net = _network(s, api)
        if net.get("error"):
            if not a.get("vpc_id") and not a.get("vpc_declined") and not a.get("_account_no_network"):
                a["_account_no_network"] = True
                q = _questions(s)
                if q:
                    return _need(s, path, q[0][1], q[0][0])
            net = {}
    role_arn = (((ws_net or {}).get("credentials") or {}).get("role_arn", "")) if (ws_net or {}).get("ok") else ""
    if net.get("vpc_id") or role_arn:
        stop = _check_access(s, path, api, vpc_id=net.get("vpc_id", ""), firewall=bool(net.get("vpc_id")),
                             role_name=role_arn.split("/")[-1] if role_arn else "")
        if stop is not None:
            return stop
    from aws_api import drain_aws_denials
    drain_aws_denials()
    report = diagnose_aws_cluster_start(s["problem"], api, net, ws_net=ws_net, ws_net_unread_reason=ws_err,
                                        cluster_state=state, workspace_host=host,
                                        databricks_account_id=a.get("account_id") or "")
    stop = _denials_stop(s, path)
    if stop is not None:
        return stop
    return _present(s, path, report)


# ---------------------------------------------------------------------------
# The entry point
# ---------------------------------------------------------------------------

def drive_aws(s, path, answers=None):
    """One driver turn for an AWS session. Same statuses as run_network_doctor."""
    if not s.get("_aws_init"):
        _init(s)
    a = s["answers"]
    if answers:
        a.update({k: v for k, v in answers.items() if v not in (None, "")})
    _normalize(s)
    # A cluster the customer named already says which region it is in (its zone), so
    # read that once rather than asking.
    cid = a.get("cluster_id")
    rec = _cluster_record(cid) if cid and cid != "none" else {}
    if cid and cid != "none" and "_cluster_region" not in a:
        a["_cluster_region"] = _region_from_cluster(rec)
    if (s.get("path") == "A" and a.get("compute_type") == "classic" and rec
            and s.get("stage") in (None, "intake", "ready") and rec.get("state")
            and str(rec.get("state", "")).upper() not in _CLUSTER_PROBE_STATES):
        # The probes run ON this cluster. A stopped one cannot answer, and probing it only
        # produced a raw HTTP 500 and a report with nothing measured. Ask again, saying why.
        a.pop("cluster_id")
        a["_cluster_not_running"] = [cid, str(rec["state"]).upper()]
    elif a.get("cluster_id"):
        a.pop("_cluster_not_running", None)
    stop = _validate_scope(s, path)
    if stop is not None:
        return stop
    if s.get("stage") == "done":
        import doctor
        if doctor._build_changed(s):
            print("[Doctor] STALE_SESSION — this stored result was produced by a DIFFERENT build of the "
                  "diagnostic. I will not present superseded findings as current. Re-run: "
                  "run_network_doctor(problem_text, fresh=True)")
            return _result(s, path, "STALE_SESSION", previous_updated=s.get("updated", ""),
                           previous_age=doctor._session_age(s), build_changed=True,
                           fresh_call="run_network_doctor(problem_text, fresh=True)")
        print("[Doctor] This session is already DONE — presenting the SAME result again. For a re-verification "
              "after a fix, start fresh: run_network_doctor(problem_text, fresh=True).")
        return s.get("last_result") or _result(s, path, "DONE")
    if a.pop("_aws_setup", None):
        return _need(s, path, _SETUP_AWS, ["aws_scope", "aws_declined"])
    if a.get("_account_setup") and s["path"] in ("B", "C"):
        a.pop("_account_setup")
        return _need(s, path, _SETUP_ACCOUNT, ["account_scope", "account_id", "account_declined"])
    if a.get("_aws_gate") and not a.get("_aws_gate_retry") and a.get("_aws_gate_choice") != "simple":
        if answers:
            counts = dict(a.get("_aws_ask_counts") or {})
            counts["aws_gate"] = int(counts.get("aws_gate") or 0) + 1
            a["_aws_ask_counts"] = counts
            if counts["aws_gate"] >= _MAX_UNANSWERED:
                return _error(s, path, "The AWS read access is still missing. Attach the read-only policy and "
                                       "start again, or start again and answer `simple`.")
        return _gate_question(s, path, a["_aws_gate"])
    a.pop("_aws_gate_retry", None)
    if s["stage"] in ("intake", "ready"):
        stop = _bound(s, path, bool(answers))
        if stop is not None:
            return stop
        q = _questions(s)
        if q:
            s["stage"] = "intake"
            return _need(s, path, q[0][1], q[0][0])
        s["stage"] = "ready" if s["stage"] == "intake" else s["stage"]
    if s["path"] == "C":
        return _stage_C(s, path)
    if s["path"] == "B":
        return _stage_B(s, path)
    return _stage_A(s, path)
