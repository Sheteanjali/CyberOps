"""CyberLab AI: evidence-aware defensive multi-source correlation (v4.0).

No network access. Inputs are observations, not independently verified facts.
Existing public entry points and primary output keys are preserved.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from hmac import compare_digest
from itertools import combinations
import ipaddress
import json
import math
from urllib.parse import urlsplit

ENGINE_VERSION = "4.0.0"
SOURCE_RELIABILITY = {
    "Threat Intelligence": .90, "Domain OSINT": .85, "SSL/TLS": .85,
    "DNS / OSINT": .80, "IP Analysis": .80, "Email Security": .70,
    "URL Analysis": .70, "Machine Learning": .65, "XAI": .60,
    "Risk Engine": .55, "Relationship Engine": .75,
}
SEVERITY_WEIGHT = {"critical": 1., "high": .85, "medium": .6, "low": .35, "info": .15}
MAX_ITEMS = 250


def _now():
    return datetime.now(timezone.utc).isoformat()


def _num(value, default=None):
    try:
        if isinstance(value, bool):
            return default
        n = float(value)
        return n if math.isfinite(n) else default
    except (ValueError, TypeError, OverflowError):
        return default


def _dict(value):
    return value if isinstance(value, dict) else {}


def _list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _json(value):
    return json.dumps(value, sort_keys=True, ensure_ascii=False, default=str,
                      separators=(",", ":"), allow_nan=False)


def _fingerprint(value):
    return sha256(_json(value).encode("utf-8")).hexdigest()


def _item(source, finding, direction="supporting", severity="info",
          value=None, reliability=None, evidence_id=None, *, origin=None):
    source = str(source or "Unknown")
    severity = str(severity or "info").lower()
    if severity not in SEVERITY_WEIGHT:
        severity = "info"
    reliability = _num(reliability, SOURCE_RELIABILITY.get(source, .60))
    reliability = round(max(0., min(1., reliability)), 3)
    payload = {"source": source, "finding": str(finding), "direction": direction,
               "severity": severity, "value": value, "reliability": reliability}
    if origin:
        payload["origin"] = origin
    payload["evidence_id"] = evidence_id or "EC-" + _fingerprint(payload)[:16].upper()
    return payload


def _dedupe(items):
    seen, output = set(), []
    for item in items:
        key = (item["source"], item["finding"], item["direction"],
               _json(item.get("value")))
        if key not in seen:
            seen.add(key)
            output.append(item)
    return output[:MAX_ITEMS]


def _normalize_evidence(items, direction):
    return [{**item, "direction": direction, "category": item["source"],
             "confidence": round(item["reliability"] * 100, 1),
             "relationship_ready": True} for item in items]


def _host(value):
    if not isinstance(value, str) or not value.strip():
        return None
    value = value.strip()
    try:
        host = urlsplit(value if "://" in value else "//" + value).hostname
        return host.encode("idna").decode("ascii").lower().rstrip(".") if host else None
    except (ValueError, UnicodeError):
        return None


def _ioc(value, family):
    if isinstance(value, dict):
        value = next((value.get(k) for k in ("value", "target", "host", "exchange", "ip", "address")
                      if value.get(k)), None)
    if not isinstance(value, (str, int)):
        return None
    text = str(value).strip().rstrip(".")
    if not text or len(text) > 500:
        return None
    if family == "ip":
        try:
            return str(ipaddress.ip_address(text))
        except ValueError:
            return None
    return text.lower()


def _relationship_hints(features, osint, domain_info, ssl_info, threat_intel):
    host = _host(osint.get("host") or domain_info.get("input_host") or
                 domain_info.get("domain") or features.get("normalized_url") or "")
    if not host:
        return []
    hints, seen = [], set()

    def add(target, relation, source, family):
        normalized = _ioc(target, family)
        if not normalized:
            return
        key = (host, normalized, relation)
        if key not in seen:
            seen.add(key)
            hints.append({"source": host, "target": normalized,
                          "relation": relation, "evidence_source": source})

    dns = _dict(domain_info.get("dns"))
    for val in _list(osint.get("resolved_ips") or dns.get("a_records")):
        add(val, "resolves_to", "DNS / OSINT", "ip")
    for val in _list(osint.get("ns_records") or dns.get("ns_records") or domain_info.get("nameservers")):
        add(val, "uses_nameserver", "DNS / OSINT", "domain")
    for val in _list(osint.get("mx_records") or dns.get("mx_records")):
        add(val, "uses_mail_server", "DNS / OSINT", "domain")
    registrar = domain_info.get("registrar") or domain_info.get("registrar_name")
    if registrar:
        add(registrar, "registered_to", "Domain OSINT", "text")
    cert = _dict(ssl_info.get("certificate"))
    serial = cert.get("serial_number") or ssl_info.get("serial_number")
    if serial:
        add(serial, "secured_by", "SSL/TLS", "text")
    if threat_intel.get("lookup_performed") is True:
        add(threat_intel.get("provider") or threat_intel.get("source") or "Threat Intelligence",
            "observed_by", "Threat Intelligence", "text")
    return hints[:MAX_ITEMS]


def _source_status(features, osint, domain_info, ssl_info, threat_intel, ml, xai):
    ti_status = str(threat_intel.get("status") or "").lower()
    ti_has_result = any(k in threat_intel for k in ("malicious_detections", "malicious", "last_analysis_stats"))
    return {
        "url_features": bool(features),
        "dns_ip_osint": (osint.get("lookup_performed") is True or osint.get("dns_lookup_performed") is True),
        "domain_rdap": domain_info.get("rdap_found") is True or
                       (domain_info.get("lookup_performed") is True and "rdap_found" not in domain_info),
        "ssl_tls": ssl_info.get("checked") is True or ssl_info.get("lookup_performed") is True,
        "threat_intelligence": threat_intel.get("lookup_performed") is True and
                               (ti_status in {"available", "checked", "completed", "success"} or
                                (not ti_status and ti_has_result)),
        "machine_learning": bool(ml) and ml.get("model_loaded") is not False and
                            _ml_probability(ml) is not None,
        "xai": bool(xai) and xai.get("available") is not False and
               bool(xai.get("top_features") or xai.get("features")),
    }


def _ml_probability(ml):
    if not isinstance(ml, dict):
        return None
    value = _num(ml.get("phishing_probability"))
    if value is None or value < 0 or value > 100:
        return None
    return value * 100 if value <= 1 else value


def _strength(items):
    # Cap contribution per evidence source to avoid counting dozens of correlated
    # indicators as dozens of independent confirmations.
    buckets = defaultdict(list)
    for item in items:
        buckets[item["source"]].append(item["reliability"] *
                                       SEVERITY_WEIGHT[item["severity"]])
    return sum(min(1.5, max(values) + .15 * sum(sorted(values, reverse=True)[1:]))
               for values in buckets.values())


def correlate(url_features=None, osint=None, domain_info=None, ssl_info=None,
              threat_intel=None, ml=None, risk=None, xai=None):
    """Correlate observed evidence without network access or fabricated detections."""
    raw_url = _dict(url_features)
    osint, domain_info, ssl_info = map(_dict, (osint, domain_info, ssl_info))
    threat_intel, ml, risk, xai = map(_dict, (threat_intel, ml, risk, xai))
    features = _dict(raw_url.get("features")) if isinstance(raw_url.get("features"), dict) else raw_url
    supporting, conflicting, neutral, gaps, warnings = [], [], [], [], []

    def add(bucket, source, finding, severity="info", value=None, reliability=None, origin=None):
        direction = "supporting" if bucket is supporting else "conflicting" if bucket is conflicting else "neutral"
        bucket.append(_item(source, finding, direction, severity, value, reliability, origin=origin))

    # Risk contributions are derived assessments, not independent observations.
    for contribution in _list(risk.get("contributions"))[:MAX_ITEMS]:
        if not isinstance(contribution, dict):
            continue
        direction = str(contribution.get("direction", "supporting")).lower()
        bucket = conflicting if direction in {"conflicting", "benign", "negative"} else supporting
        add(bucket, contribution.get("source") or "Risk Engine",
            contribution.get("indicator") or "Risk indicator",
            contribution.get("severity") or "info", contribution.get("evidence"),
            reliability=min(.55, SOURCE_RELIABILITY.get(contribution.get("source"), .55)),
            origin="derived_risk_contribution")

    if features.get("uses_https", features.get("has_https")) is True:
        add(neutral, "URL Analysis", "HTTPS is present; encryption does not establish legitimacy.", value=True)
    for key, threshold, message, severity in (
        ("has_userinfo", 1, "URL contains userinfo that can obscure destination.", "high"),
        ("brand_mismatch_count", 1, "Lexical brand impersonation indicator.", "medium"),
        ("has_punycode", 1, "Punycode hostname requires visual verification.", "low"),
        ("suspicious_extension_count", 1, "Potentially risky URL file extension.", "medium"),
    ):
        val = features.get(key)
        if val is True or (_num(val, 0) or 0) >= threshold:
            add(supporting, "URL Analysis", message, severity, val)

    if features.get("uses_https") is False:
        add(supporting, "URL Analysis", "HTTP URL lacks TLS transport protection.", "low", False)

    age = _num(domain_info.get("domain_age_days"))
    if age is not None and (domain_info.get("rdap_found") is True or domain_info.get("lookup_performed") is True):
        if 0 <= age < 30:
            add(supporting, "Domain OSINT", "Recently registered domain (under 30 days).", "medium", age)
        elif age >= 365:
            add(conflicting, "Domain OSINT", "Older registration weakens the newly registered domain hypothesis, not phishing generally.", "low", age)

    email_sec = _dict(domain_info.get("email_security"))
    for name, entry in (("SPF", _dict(osint.get("spf"))), ("DMARC", _dict(osint.get("dmarc")))):
        if entry.get("present") is True:
            add(neutral, "Email Security", name + " record is present; this does not establish legitimacy.", value=entry.get("policy") or entry.get("records"))
    if email_sec.get("spf_configured") is True:
        add(neutral, "Email Security", "SPF DNS policy discovered.", value=True)
    if email_sec.get("dmarc_configured") is True:
        add(neutral, "Email Security", "DMARC DNS policy discovered.", value=email_sec.get("dmarc_policy"))

    checked = ssl_info.get("checked") is True or ssl_info.get("lookup_performed") is True
    if checked:
        valid = ssl_info.get("valid", ssl_info.get("certificate_valid"))
        host_valid = ssl_info.get("hostname_valid", ssl_info.get("hostname_match"))
        if valid is True:
            add(neutral, "SSL/TLS", "TLS certificate checks passed; not proof of site legitimacy.", value=True)
        elif valid is False:
            add(supporting, "SSL/TLS", "TLS certificate check failed.", "medium", False)
        if host_valid is True:
            add(neutral, "SSL/TLS", "TLS certificate hostname matched.", value=True)
        elif host_valid is False:
            add(supporting, "SSL/TLS", "TLS certificate hostname mismatch.", "medium", False)

    status = _source_status(features, osint, domain_info, ssl_info, threat_intel, ml, xai)
    if status["threat_intelligence"]:
        stats = _dict(threat_intel.get("last_analysis_stats"))
        malicious = _num(threat_intel.get("malicious_detections", threat_intel.get("malicious", stats.get("malicious"))))
        suspicious = _num(threat_intel.get("suspicious_detections", threat_intel.get("suspicious", stats.get("suspicious"))))
        if malicious is not None and malicious > 0:
            add(supporting, "Threat Intelligence", "Provider reported malicious detections.", "high", malicious)
        if suspicious is not None and suspicious > 0:
            add(supporting, "Threat Intelligence", "Provider reported suspicious detections.", "medium", suspicious)
        if malicious == 0 and suspicious == 0:
            add(neutral, "Threat Intelligence", "Provider reported no malicious/suspicious detections; not proof of safety.", value={"malicious": 0, "suspicious": 0})
        if malicious is None and suspicious is None:
            warnings.append("Threat-intelligence lookup was reported complete without usable detection counts.")

    probability = _ml_probability(ml)
    if status["machine_learning"] and probability is not None:
        if probability >= 70:
            add(supporting, "Machine Learning", f"Model phishing score is {probability:.2f}%.", "high", probability)
        elif probability <= 30:
            add(conflicting, "Machine Learning", f"Model output leans legitimate ({probability:.2f}%).", "medium", probability)
        else:
            add(neutral, "Machine Learning", f"Model output is inconclusive ({probability:.2f}%).", "medium", probability)
        if not ml.get("calibrated", False):
            warnings.append("ML probability calibration was not established by supplied evidence.")

    if status["xai"]:
        top = _list(xai.get("top_features") or xai.get("features"))[:5]
        add(neutral, "XAI", "Model explanation was supplied; it is not independent corroboration.", value=top)

    labels = {
        "url_features": "URL feature evidence unavailable",
        "dns_ip_osint": "DNS/IP OSINT unavailable or lookup unconfirmed",
        "domain_rdap": "Domain/RDAP record unavailable",
        "ssl_tls": "SSL/TLS evidence unavailable",
        "threat_intelligence": "Threat intelligence unavailable or unconfirmed",
        "machine_learning": "Valid ML inference unavailable",
        "xai": "Model explanation unavailable",
    }
    for key, available in status.items():
        if not available:
            gaps.append({"source": key, "reason": labels[key], "treated_as_benign": False})

    supporting, conflicting, neutral = map(_dedupe, (supporting, conflicting, neutral))
    support_strength, conflict_strength = _strength(supporting), _strength(conflicting)
    total = support_strength + conflict_strength
    agreement = round(100 * support_strength / total) if total else 50
    directional_certainty = round(abs(agreement - 50) * 2)
    coverage = round(100 * sum(status.values()) / len(status))
    # Confidence is deliberately limited when only one evidence source is present.
    directional_sources = {e["source"] for e in supporting + conflicting}
    independent_sources = directional_sources - {"Risk Engine", "XAI"}
    confidence = round(.6 * coverage + .4 * directional_certainty) if total else round(.6 * coverage)
    if len(independent_sources) < 2:
        confidence = min(confidence, 60)
    if not total:
        confidence = min(confidence, 35)

    rs = _num(risk.get("risk_score"))
    if rs is not None and not 0 <= rs <= 100:
        warnings.append("Risk-engine score outside 0-100 was ignored.")
        rs = None
    if rs is None:
        assessment = "Insufficient risk-engine data"
    elif rs >= 70:
        assessment = "High-risk phishing indicators detected"
    elif rs >= 40:
        assessment = "Suspicious indicators require analyst verification"
    else:
        assessment = "No strong phishing indicators detected from currently available evidence"

    state = ("mixed" if supporting and conflicting else "supporting_only" if supporting else
             "conflicting_only" if conflicting else "insufficient_directional_evidence")
    hints = _relationship_hints(raw_url, osint, domain_info, ssl_info, threat_intel)
    source_breakdown = {}
    for source in sorted({e["source"] for e in supporting + conflicting + neutral}):
        source_breakdown[source] = {
            "supporting": sum(e["source"] == source for e in supporting),
            "conflicting": sum(e["source"] == source for e in conflicting),
            "neutral": sum(e["source"] == source for e in neutral),
            "default_reliability": SOURCE_RELIABILITY.get(source, .60),
        }
    priorities = []
    if rs is not None and rs >= 70:
        priorities.append("Escalate for analyst review according to SOC policy.")
    if conflicting and supporting:
        priorities.append("Resolve conflicting observations using primary-source evidence.")
    if not status["threat_intelligence"]:
        priorities.append("Obtain a trusted reputation lookup if permitted.")
    if not status["domain_rdap"]:
        priorities.append("Review RDAP availability and registration history.")
    if not status["machine_learning"]:
        priorities.append("Check model availability and inference quality.")
    priorities.append("Preserve original evidence, timestamps, and source provenance.")

    result = {
        "engine": "evidence_correlation", "engine_version": ENGINE_VERSION,
        "generated_at": _now(), "final_assessment": assessment,
        "risk_score": rs, "risk_level": risk.get("risk_level"),
        "ml_phishing_probability": probability,
        "confidence": {
            "score": confidence,
            "level": "High" if confidence >= 75 else "Medium" if confidence >= 50 else "Low",
            "evidence_agreement": agreement, "coverage": coverage,
            "directional_certainty": directional_certainty,
            "interpretation": "Evidence coverage and directional consistency, not phishing probability or independently validated accuracy.",
        },
        "correlation": {"state": state, "support_strength": round(support_strength, 3),
                        "conflict_strength": round(conflict_strength, 3)},
        "supporting_evidence": supporting, "conflicting_evidence": conflicting,
        "neutral_context": neutral, "evidence_gaps": gaps, "source_status": status,
        "counts": {"supporting": len(supporting), "conflicting": len(conflicting),
                   "neutral": len(neutral), "gaps": len(gaps)},
        "normalized_evidence": {
            "supporting": _normalize_evidence(supporting, "supporting"),
            "conflicting": _normalize_evidence(conflicting, "conflicting"),
            "neutral": _normalize_evidence(neutral, "neutral"),
        },
        "relationship_hints": hints,
        "relationship_engine": {"compatible": True, "schema": "nodes_edges_v1", "hint_count": len(hints)},
        "source_breakdown": source_breakdown, "warnings": sorted(set(warnings)),
        "investigation_priorities": priorities,
        "scoring_method": "source_capped_heuristic_v1",
        "limitations": [
            "Correlation does not prove maliciousness or attacker identity.",
            "Missing evidence is not treated as benign.",
            "Risk-engine contributions, ML and XAI may reflect the same underlying URL observations.",
            "TLS, SPF, DMARC and zero threat-intelligence detections do not prove safety.",
            "Confidence is a heuristic consistency/coverage indicator, not a calibrated probability.",
            "SHA-256 fingerprints detect changes only against a separately trusted reference; they are not signatures.",
        ],
    }
    result["evidence_fingerprint"] = _fingerprint(result)
    return result


def verify_fingerprint(result):
    if not isinstance(result, dict) or not isinstance(result.get("evidence_fingerprint"), str):
        return False
    value = dict(result)
    expected = value.pop("evidence_fingerprint")
    try:
        return compare_digest(expected, _fingerprint(value))
    except (ValueError, TypeError):
        return False


def build_relationship_graph(url=None, url_features=None, osint=None, domain_info=None,
                             ssl_info=None, threat_intel=None, ml=None, risk=None,
                             xai=None, case=None):
    correlation = correlate(url_features, osint, domain_info, ssl_info, threat_intel, ml, risk, xai)
    try:
        from .relationship_engine import build_graph
    except ImportError:
        from relationship_engine import build_graph
    return build_graph(url, url_features=url_features, osint=osint, domain_info=domain_info,
                       ssl_info=ssl_info, threat_intel=threat_intel, ml=ml, xai=xai,
                       correlation=correlation, case=case)


def capabilities():
    return {
        "engine_version": ENGINE_VERSION, "multi_source_correlation": True,
        "evidence_gaps": True, "conflict_detection": True, "neutral_context": True,
        "source_reliability": True, "severity_weighting": True, "confidence": True,
        "fingerprinting": True, "fingerprint_verification": True,
        "normalized_evidence_schema": True, "relationship_hints": True,
        "relationship_engine_compatible": True, "direct_graph_generation": True,
        "source_capped_scoring": True, "source_breakdown": True,
        "investigation_priorities": True, "fabricates_missing_evidence": False,
        "network_requests": False,
    }
