"""Deterministic snapshot of the AZURE behaviour of the engine.

The AWS support is additive: with the cloud resolved to Azure, every path must behave
exactly as it did before. This module produces one JSON-serialisable dict covering the
classifier, the cluster-start error parser, the intake question sequences, the check
gates, the correlation engine and the composed chat text. `tests/snapshots/
azure_baseline.json` was generated from the code BEFORE any AWS change
(`python tests/azure_baseline.py --write`), and tests/test_azure_regression.py compares
the current code against it.
"""
import hashlib
import json
import os
import random
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SNAPSHOT = os.path.join(HERE, "snapshots", "azure_baseline.json")

CLASSIFY_CORPUS = [
    "my cluster cannot reach sql01.corp.internal on port 1433",
    "UnknownHostException: mydb.database.windows.net from a Lakehouse Federation query",
    "connection timed out to pypi.org:443 from serverless",
    "PERMISSION_DENIED: request not authorized to perform this operation on abfss://c@acct.dfs.core.windows.net/x",
    "SELECT * FROM `main`.`sales`.`orders` fails with 403 Forbidden on serverless, works on classic",
    "AbfsRestOperationException AuthorizationFailure on our data lake",
    "This request is not authorized to perform this operation using this permission.",
    "cluster won't start: X_NHC_CONTROL_PLANE_HTTP_ERROR failed component(s): control_plane",
    "Network configuration failure, Add nodes failed",
    "NPIP_TUNNEL_SETUP_FAILURE",
    "SERVICE_FAULT X_UnexpectedLaunchFailure No such workerEnvironment",
    "meu cluster não sobe — falha no NHC",
    "the compute is stuck at Finding instances",
    "quick connectivity check to api.example.com 443",
    "storage timed out on 443 for acct.blob.core.windows.net",
    "Configured privacy settings disallow access for this workspace over your current network",
]

NHC_CORPUS = [
    "X_NHC_CONTROL_PLANE_HTTP_ERROR failed component(s): control_plane internet Retryable: false",
    "X_NHC_STORAGE_SSL_ERROR entity: dbartifactsprodeastus.blob.core.windows.net outcome: ssl_error",
    "NETWORK_CONFIGURATION_FAILURE",
    "SUBNET_EXHAUSTED_FAILURE while launching cluster",
    "cluster does not start, Unexpected failure during launch",
    "our dashboard never comes up",
    "nothing to see here",
]

# (first message, [answers per turn]) — driven until the intake stops asking.
INTAKE_FLOWS = [
    ("my classic cluster cannot reach sql01.corp.internal on port 1433",
     [{"analysis_depth": "deep"}, {"compute_type": "classic"}, {"cluster_id": "none"},
      {"workspace_arm_id": "none"}, {"sp_scope": "create"}, {"sp_scope": "none"}]),
    ("my classic cluster cannot reach sql01.corp.internal on port 1433 again",
     [{"analysis_depth": "deep"}, {"compute_type": "both"}, {"compute_type": "classic"},
      {"cluster_id": "still starting it"}, {"cluster_id": "0903-123456-abc12345"},
      {"workspace_arm_id": "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Databricks/workspaces/ws"},
      {"sp_scope": "my-reader-sp"}]),
    ("pip install fails on serverless reaching pypi.org",
     [{"analysis_depth": "simple"}, {"compute_type": "serverless"}]),
    ("we cannot connect to anything",
     [{"analysis_depth": "1"}, {"target_host": "acct.dfs.core.windows.net"},
      {"compute_type": "serverless"}]),
    ("PERMISSION_DENIED reading `main`.`sales`.`orders` request not authorized",
     [{"analysis_depth": "deep"}, {"compute_type": "serverless"}, {"sp_scope": "none"}]),
    ("AuthorizationFailure 403 on our storage account",
     [{"analysis_depth": "deep"}, {"storage_account": "mystorageacct"},
      {"compute_type": "classic"}, {"workspace_arm_id": "none"}, {"sp_scope": "scope1"}]),
    ("cluster won't start X_NHC_CONTROL_PLANE_HTTP_ERROR failed component(s): control_plane",
     [{"workspace_arm_id": "/subscriptions/0000/resourceGroups/rg/providers/Microsoft.Databricks/workspaces/ws"},
      {"sp_scope": "none", "cluster_id": "0903-123456-abc12345"}]),
    ("NETWORK_CONFIGURATION_FAILURE", [{"workspace_arm_id": "none"}]),
    ("hmm", [{"analysis_depth": "maybe"}, {"analysis_depth": "dunno"}, {"target_host": "setup"}]),
]

_STATUSES = ("pass", "fail", "warn", "error")
_MESSAGES = {
    "dns": ["Resolved to 10.1.2.3", "DNS resolution failed: NXDOMAIN", "Resolved to 52.1.2.3 (public)"],
    "tcp": ["Connected in 12ms", "Connection timed out after 5s", "Connection refused"],
    "tls": ["TLS 1.3 handshake ok", "certificate verify failed: self signed certificate in chain"],
    "nsg": ["NSG allows outbound", "NSG rule DenyAll DENIES outbound to 10.1.2.3:1433"],
    "routes": ["Route next hop VnetLocal", "Route udr-x next hop None (blackhole)",
               "Route to Internet for a private target", "Next hop VirtualAppliance 10.0.0.4"],
    "peering": ["All peerings Connected", "Peering hub-peer is Disconnected",
                "allowForwardedTraffic is false on peering hub-peer"],
    "pe": ["Private endpoint pe-sql Approved", "No private endpoint for this target"],
    "dns_zones": ["Zone linked to VNet", "privatelink zone is NOT linked to the Databricks VNet"],
    "ncc_attach": ["NCC found: abc", "No NCC attached to this workspace!"],
    "ncc_pe": ["PE rule found (status: ESTABLISHED)", "PE rule exists but status is PENDING",
               "No 'sqlServer' PE rule found"],
    "egress_policy": ["No restricted network policy attached",
                      "FQDN 'pypi.org' is NOT in the egress allow-list of policy 'p1'"],
    "subnet_egress": ["0.0.0.0/0 -> Internet", "0.0.0.0/0 -> VirtualAppliance 10.0.0.4",
                      "0.0.0.0/0 -> None (blackhole)"],
}
_META = {
    "dns": [{"ips": ["10.1.2.3"]}, {"ips": []}, {"ips": ["52.1.2.3"]}],
    "routes": [{"next_hop": "VnetLocal"}, {"next_hop": "None", "table": "rt1", "route": "udr-x",
                                            "prefix": "10.1.0.0/16"},
               {"next_hop": "Internet"}, {"next_hop": "VirtualAppliance", "next_hop_ip": "10.0.0.4"}],
    "subnet_egress": [{"default_route": {"next_hop_type": "Internet"}},
                      {"default_route": {"next_hop_type": "VirtualAppliance", "next_hop_ip": "10.0.0.4"}},
                      {"default_route": {"next_hop_type": "None"}}],
    "ncc_attach": [{"readable": True, "attached": True, "ncc_id": "abc"},
                   {"readable": True, "attached": False}],
    "egress_policy": [{"restriction_mode": "FULL_ACCESS"},
                      {"restriction_mode": "RESTRICTED_ACCESS", "network_policy_id": "p1",
                       "target_host": "pypi.org", "target_kind": "dns_name",
                       "enforcement_mode": "ENFORCED"}],
}


def _digest(obj):
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _dashboard_digest(build_dashboard_v2, report):
    try:
        return _digest(build_dashboard_v2([report], "problem", "2026-01-01 00:00 UTC"))
    except Exception as e:  # recorded, so a crash that exists upstream stays visible
        return f"CRASH {e.__class__.__name__}: {e}"


def _diag_dict(d):
    return {"pattern_id": d.pattern_id, "title": d.title,
            "severity": getattr(d.severity, "value", d.severity), "confidence": d.confidence,
            "root_cause": d.root_cause, "prescription": list(d.prescription or []),
            "fix_order": d.fix_order, "needs_confirmation": d.needs_confirmation,
            "layer": d.layer}


def _synthetic_checksets():
    from models import CheckResult, Status
    rng = random.Random(20261209)
    sets = []
    for _ in range(160):
        compute = rng.choice(["classic", "serverless"])
        checks = {}
        for name, msgs in _MESSAGES.items():
            if rng.random() < 0.35:
                continue
            i = rng.randrange(len(msgs))
            metas = _META.get(name) or [{}]
            status = "pass" if i == 0 else rng.choice(_STATUSES[1:3])
            checks[name] = CheckResult(name, "target.example:1433", Status(status), msgs[i],
                                       recommendation=("Fix " + name if status != "pass" else ""),
                                       metadata=dict(metas[min(i, len(metas) - 1)]))
        sets.append((compute, checks))
    return sets


def _patch_cloud(doctor):
    """After the AWS change the driver detects the cloud; pin it to Azure for this baseline."""
    if hasattr(doctor, "_detect_cloud"):
        doctor._detect_cloud = lambda *a, **k: "azure"


def build():
    import doctor
    import orchestrator
    from cluster_start_checks import parse_nhc_error
    from models import CheckResult, Status
    from report_builder import build_dashboard_v2

    _patch_cloud(doctor)
    out = {}
    out["classify"] = {t: doctor._classify(t) for t in CLASSIFY_CORPUS}
    out["extract_target"] = {t: list(doctor._extract_target(t)) for t in CLASSIFY_CORPUS}
    out["nhc"] = {t: parse_nhc_error(t) for t in NHC_CORPUS}

    # Intake sequences. The stages are stubbed: what is pinned here is every question the
    # driver asks, in order, and the point at which it stops asking.
    saved = (doctor._stage_A, doctor._stage_B, doctor._stage_C)
    doctor._stage_A = lambda s, p: {"status": "STAGE_A", "answers": _public(s["answers"])}
    doctor._stage_B = lambda s, p: {"status": "STAGE_B", "answers": _public(s["answers"])}
    doctor._stage_C = lambda s, p: {"status": "STAGE_C", "answers": _public(s["answers"])}
    flows = []
    try:
        for text, turns in INTAKE_FLOWS:
            base = tempfile.mkdtemp()
            steps = []
            res = doctor.run_network_doctor(text, base_dir=base)
            steps.append(_step(res, base))
            for ans in turns:
                if res.get("status") != "NEED_INPUT":
                    break
                res = doctor.run_network_doctor(answers=ans, session_path=res["session_path"])
                steps.append(_step(res, base))
            flows.append({"text": text, "steps": steps})
    finally:
        doctor._stage_A, doctor._stage_B, doctor._stage_C = saved
    out["intake"] = flows

    # Gates.
    gates = {}
    dns_ok = CheckResult("dns", "t", Status.PASS, "ok", metadata={"ips": ["10.1.2.3"]})
    dns_bad = CheckResult("dns", "t", Status.FAIL, "nx", metadata={"ips": []})
    tcp_ok = CheckResult("tcp", "t", Status.PASS, "ok")
    tcp_bad = CheckResult("tcp", "t", Status.FAIL, "Connection timed out")
    for compute in ("classic", "serverless"):
        for has_az in (False, True):
            for has_ncc in (False, True):
                for cname, completed in (("none", {}), ("dns_ok_tcp_ok", {"dns": dns_ok, "tcp": tcp_ok}),
                                         ("dns_ok_tcp_bad", {"dns": dns_ok, "tcp": tcp_bad}),
                                         ("dns_bad", {"dns": dns_bad})):
                    ctx = {"compute_type": compute, "host": "pypi.org", "port": 443,
                           "azure_checker": object() if has_az else None,
                           "ncc_config": {"account_id": "x"} if has_ncc else None}
                    for check in orchestrator._EXEC_ORDER:
                        ok, why = orchestrator._should_run(check, completed, ctx)
                        gates[f"{compute}|az={has_az}|ncc={has_ncc}|{cname}|{check}"] = [
                            bool(ok), _digest(str(why)) if str(why) else "",
                            str(getattr(why, "kind", ""))]
    out["gates"] = gates

    # Correlation + composed customer text.
    corr = []
    for compute, checks in _synthetic_checksets():
        ctx = {"compute_type": compute, "host": "target.example", "port": 1433}
        report = orchestrator._assemble_report("target.example", 1433, dict(checks), [], ctx)
        # Full text is digested: the snapshot pins it byte-for-byte without carrying it.
        corr.append({
            "compute": compute, "checks": sorted(checks),
            "overall": getattr(report.overall_status, "value", report.overall_status),
            "patterns": [d.pattern_id for d in report.diagnoses],
            "diagnoses": _digest([_diag_dict(d) for d in report.diagnoses]),
            "summary": _digest(report.summary),
            "chat_summary": _digest(doctor._chat_summary(report)),
            "chat_prescription": _digest(doctor._chat_prescription(report)),
            "dashboard": _dashboard_digest(build_dashboard_v2, report),
        })
    out["correlation"] = corr

    # Path C without Azure reads.
    c_only = []
    for text in NHC_CORPUS[:5]:
        rep = orchestrator.diagnose_cluster_start_databricks_only(
            text, "/subscriptions/0/resourceGroups/rg/providers/Microsoft.Databricks/workspaces/ws",
            cluster_state={"cluster_id": "0903-123456-abc12345", "state": "TERMINATED",
                           "termination_reason": {"code": "NETWORK_CONFIGURATION_FAILURE",
                                                  "type": "CLIENT_ERROR"}})
        c_only.append({"text": text, "diagnoses": [_diag_dict(d) for d in rep.diagnoses],
                       "rows": {k: [getattr(c.status, "value", c.status), c.message]
                                for k, c in rep.checks.items()},
                       "chat_summary": doctor._chat_summary(rep)})
    out["cluster_start_databricks_only"] = c_only
    return json.loads(json.dumps(out, sort_keys=True, default=str))


def _public(answers):
    return {k: v for k, v in sorted(answers.items()) if k not in ("_imds_classic",)}


def _step(res, base):
    """One driver result, with the temp dir scrubbed so the snapshot is stable."""
    def scrub(v):
        return v.replace(base, "<DIR>") if isinstance(v, str) else v
    keep = {}
    for k in ("status", "path", "reference_doc", "error", "message", "next_step", "answers",
              "relay_rule"):
        if k in res:
            keep[k] = scrub(res[k])
    keep["questions"] = [{"ids": q["ids"], "question": q["question"]}
                         for q in (res.get("questions") or [])]
    return keep


if __name__ == "__main__":
    sys.path.insert(0, os.path.abspath(os.path.join(HERE, "..", "network-doctor", "scripts")))
    import contextlib
    import io
    import requests

    def _refuse(*_a, **_k):
        raise requests.exceptions.ConnectionError("network disabled")
    requests.sessions.Session.request = _refuse
    with contextlib.redirect_stdout(io.StringIO()):
        data = build()
    if "--write" in sys.argv:
        os.makedirs(os.path.dirname(SNAPSHOT), exist_ok=True)
        with open(SNAPSHOT, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1, sort_keys=True, ensure_ascii=False)
        print(f"wrote {SNAPSHOT}")
    print({k: len(v) for k, v in data.items()}, _digest(data))
