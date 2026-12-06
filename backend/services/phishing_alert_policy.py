"""Conservative alert policy for phishing-analysis events.

The Random Forest output and the hybrid risk score are investigation signals,
not calibrated probabilities. Alerts therefore require corroborating evidence
that does not come from the model alone.
"""

from __future__ import annotations

import math
from collections.abc import Mapping


POLICY_ID = "PHISH-ANALYSIS-001"

_EVIDENCE_FAMILIES = {
    "url analysis": "url_structure",
    "dns / osint": "dns_ip_osint",
    "ip analysis": "dns_ip_osint",
    "domain osint": "domain_registration",
    "ssl/tls": "tls_certificate",
}


def _positive_number(value):
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    if not math.isfinite(number) or number <= 0:
        return None
    return number


def _model_category(model_output):
    if not isinstance(model_output, Mapping):
        return "uncertain"
    label = str(model_output.get("model_label") or "").strip().lower()
    if label == "likely phishing":
        return "likely_phishing"
    if label == "suspicious":
        return "suspicious"
    if label == "likely benign":
        return "likely_benign"
    return "uncertain"


def decide_phishing_alert(*, event_source, raw_payload):
    """Return a deterministic alert decision without treating ML as proof."""
    payload = raw_payload if isinstance(raw_payload, Mapping) else {}
    model_output = payload.get("model_output")
    risk_assessment = payload.get("risk_assessment")
    threat_intelligence = payload.get("threat_intelligence")
    risk_assessment = (
        risk_assessment if isinstance(risk_assessment, Mapping) else {}
    )
    threat_intelligence = (
        threat_intelligence
        if isinstance(threat_intelligence, Mapping)
        else {}
    )

    model_category = _model_category(model_output)
    structural_families = set()
    structural_points = 0.0
    contributions = risk_assessment.get("contributions")
    if isinstance(contributions, list):
        for contribution in contributions:
            if not isinstance(contribution, Mapping):
                continue
            source = str(contribution.get("source") or "").strip().lower()
            family = _EVIDENCE_FAMILIES.get(source)
            points = _positive_number(contribution.get("points"))
            if family and points is not None:
                structural_families.add(family)
                structural_points += points

    lookup_available = (
        threat_intelligence.get("lookup_performed") is True
        and str(threat_intelligence.get("status") or "").strip().lower()
        == "available"
    )
    malicious_count = (
        _positive_number(threat_intelligence.get("malicious_detections"))
        if lookup_available
        else None
    )
    suspicious_count = (
        _positive_number(threat_intelligence.get("suspicious_detections"))
        if lookup_available
        else None
    )

    decision = {
        "policy_id": POLICY_ID,
        "decision": "no_alert",
        "should_alert": False,
        "severity": None,
        "reason": (
            "The model label and hybrid risk score alone are not sufficient "
            "to create an alert."
        ),
        "model_category": model_category,
        "model_probability_used_for_alert": False,
        "model_probability_used_for_severity": False,
        "supporting_evidence": [],
        "evidence_families": sorted(structural_families),
        "structural_evidence_points": round(structural_points, 2),
        "threat_intelligence": {
            "lookup_available": lookup_available,
            "source": threat_intelligence.get("source"),
            "malicious_detections": malicious_count,
            "suspicious_detections": suspicious_count,
        },
        "limitations": [
            "The Random Forest probabilities are not calibrated for real-world maliciousness.",
            "The hybrid risk score includes model output and is not an alert threshold.",
            "This rule policy is not externally validated; analyst verification is required.",
        ],
    }

    if (
        event_source != "phishing_analysis"
        or payload.get("evidence_origin") != "derived_phishing_analysis"
    ):
        decision["reason"] = (
            "No alert was created because the event lacks verified "
            "phishing-analysis provenance."
        )
        return decision

    if malicious_count is not None:
        decision.update({
            "decision": "alert",
            "should_alert": True,
            "severity": "medium" if malicious_count >= 5 else "low",
            "reason": (
                f"The available {threat_intelligence.get('source') or 'threat-intelligence'} "
                f"result reports {int(malicious_count)} malicious detection(s). "
                "Severity is capped at medium pending analyst verification."
            ),
        })
        decision["supporting_evidence"].append({
            "source": threat_intelligence.get("source"),
            "type": "malicious_reputation",
            "count": int(malicious_count),
        })
    elif suspicious_count is not None and structural_families:
        decision.update({
            "decision": "alert",
            "should_alert": True,
            "severity": "low",
            "reason": (
                "A suspicious external reputation result is accompanied by "
                "non-model URL/domain/network evidence."
            ),
        })
        decision["supporting_evidence"].append({
            "source": threat_intelligence.get("source"),
            "type": "suspicious_reputation",
            "count": int(suspicious_count),
        })
    elif len(structural_families) >= 2 and structural_points >= 30:
        decision.update({
            "decision": "alert",
            "should_alert": True,
            "severity": "low",
            "reason": (
                "At least two non-model evidence families contribute "
                "30 or more deterministic evidence points."
            ),
        })
        decision["supporting_evidence"].append({
            "source": "risk_assessment.contributions",
            "type": "corroborated_structural_indicators",
            "families": sorted(structural_families),
            "points": round(structural_points, 2),
        })

    if decision["should_alert"] and model_category == "likely_benign":
        decision["model_conflict"] = True
        decision["reason"] += (
            " The model label is Likely Benign; retain this conflict for analyst review."
        )
    else:
        decision["model_conflict"] = False

    return decision
