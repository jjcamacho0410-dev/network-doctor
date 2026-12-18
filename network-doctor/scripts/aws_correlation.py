"""Correlation rules for Databricks on AWS.

The AWS counterpart of the rule set in correlation_engine.py. The engine's contract is
unchanged - each rule looks at check results and returns one Diagnosis or None, the
same evidence always yields the same primary cause, and a rule cites only checks that
ran - but the objects are AWS's: security groups, network ACLs, route tables, NAT
gateways, transit gateways, VPC endpoints, Route 53.

`aws_correlate` is the entry point. correlation_engine.correlate hands over to it when
the run's cloud is AWS, so no Azure rule ever evaluates an AWS run (an Azure rule would
prescribe NSGs and Private DNS zones to a customer who has neither).
"""

from models import (SKIP_UNVERIFIED, Diagnosis, Severity, Status, is_unverified_skip,
                    skip_kind, status_value)
from correlation_engine import (_SEVERITY_RANK, _find, _has_status, _meta,
                                _strip_unsourced_evidence, _supersede_correct_posture_diagnoses)

# Network layer labels for AWS diagnoses (doctor._LAYER_LABEL renders them).
AWS_LAYER_CLASSIC = "aws-classic-vpc"
AWS_LAYER_SERVERLESS = "aws-serverless"
AWS_LAYER_STORAGE = "aws-storage"

# Fixed causal order for co-occurring diagnoses of equal severity: what a packet meets
# first ranks first, so a multi-fault run always leads with the same cause.
AWS_PATTERN_PRECEDENCE = {}

# Rule registries. Path-specific modules extend these at import time.
AWS_CONNECTIVITY_RULES = []


def aws_rule_precedence(mapping):
    """Register pattern precedence (lower = more primary)."""
    AWS_PATTERN_PRECEDENCE.update(mapping)


def aws_correlate(checks_dict, context=None, rules=None, default_layer=AWS_LAYER_CLASSIC):
    """Run AWS rules against check results. Returns Diagnosis list, primary first.

    `rules` defaults to the connectivity (Path A) rule set; the cluster-start path
    passes its own. A rule declares one positional argument (checks) or two (checks,
    context), exactly as in correlation_engine.
    """
    context = context or {}
    diagnoses = []
    for rule_fn in (AWS_CONNECTIVITY_RULES if rules is None else rules):
        try:
            if rule_fn.__code__.co_argcount >= 2:
                diag = rule_fn(checks_dict, context)
            else:
                diag = rule_fn(checks_dict)
        except Exception as e:
            print(f"[Doctor] correlation rule {getattr(rule_fn, '__name__', '?')} raised "
                  f"{e.__class__.__name__}: {e} — skipping that rule, not the pipeline.")
            continue
        for d in (diag if isinstance(diag, list) else [diag]):
            if d is None:
                continue
            if not getattr(d, "layer", "") and d.severity != Severity.INFO:
                d.layer = default_layer
            _strip_unsourced_evidence(d, checks_dict)
            diagnoses.append(d)

    def _key(d):
        return (_SEVERITY_RANK.get(d.severity, 9), d.fix_order,
                AWS_PATTERN_PRECEDENCE.get(d.pattern_id, 500), d.pattern_id)

    diagnoses.sort(key=_key)
    _supersede_correct_posture_diagnoses(diagnoses)
    diagnoses.sort(key=_key)
    for i, d in enumerate(diagnoses):
        if d.severity != Severity.INFO:
            d.fix_order = i + 1
    return diagnoses


# ---------------------------------------------------------------------------
# Small helpers shared by the AWS rule modules
# ---------------------------------------------------------------------------

def aws_failed(check):
    return _has_status(check, Status.FAIL, Status.ERROR)


def aws_unread(check):
    """True when the check exists only as "could not be read"."""
    return check is not None and is_unverified_skip(check)


def aws_steps(check, fallback):
    """A check's own recommendation as prescription steps, else `fallback` (a list)."""
    rec = (getattr(check, "recommendation", "") or "").strip()
    return [ln for ln in rec.split("\n") if ln.strip()] if rec else list(fallback)


def aws_unverified_labels(checks_dict, context=None):
    """Human names of every layer this run could not settle (rows + gate skips)."""
    out = []
    for key, c in (checks_dict or {}).items():
        if is_unverified_skip(c):
            out.append(getattr(c, "check_name", "") or key)
    for entry in ((context or {}).get("gate_skipped") or []):
        if len(entry) >= 3 and entry[2] == SKIP_UNVERIFIED:
            from models import gate_skip_title
            out.append(gate_skip_title(entry[0]))
        elif len(entry) == 2 and skip_kind(entry[1]) == SKIP_UNVERIFIED:
            from models import gate_skip_title
            out.append(gate_skip_title(entry[0]))
    return list(dict.fromkeys(out))


__all__ = [
    "AWS_LAYER_CLASSIC", "AWS_LAYER_SERVERLESS", "AWS_LAYER_STORAGE", "AWS_PATTERN_PRECEDENCE",
    "AWS_CONNECTIVITY_RULES", "aws_rule_precedence", "aws_correlate", "aws_failed", "aws_unread",
    "aws_steps", "aws_unverified_labels",
    # re-exported for the AWS rule modules
    "_find", "_has_status", "_meta", "status_value", "Diagnosis", "Severity", "Status",
]
