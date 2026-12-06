
"""
CyberLab AI - Evidence-Grounded AI Explanation Engine
=====================================================
File: backend/ai_explanation.py
Version: 6.1.0

Features:
- URL, DNS, RDAP, TLS and threat-intelligence evidence
- ML prediction explanation
- Risk contribution correlation
- Evidence coverage and consistency checks
- Defensive SOC recommendations
- Optional XAI and case enrichment
- Cyber-range defensive finding analysis
- Evidence fingerprints and ATT&CK hypotheses

This is a deterministic explanation engine.
It does not claim to use an LLM or perform live lookups.
"""

from __future__ import annotations

import hashlib
import json
import math
from datetime import datetime, timezone
from collections.abc import Mapping


ENGINE_VERSION = "6.1.0"

SEVERITIES = ("critical", "high", "medium", "low", "info")

ROOM_TECHNIQUES = {
    "phishing": [("T1566", "Phishing")],
    "credentials": [("T1110", "Brute Force")],
    "ransomware": [("T1486", "Data Encrypted for Impact")],
    "propagation": [("T1021", "Remote Services")],
    "malware": [("T1059", "Command and Scripting Interpreter")],
    "data-exposure": [("T1530", "Data from Cloud Storage Object")],
}


# ============================================================
# COMMON HELPERS
# ============================================================

def _dict(value):
    return value if isinstance(value, Mapping) else {}


def _list(value):
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, (tuple, set)):
        return list(value)
    return [value]


def _safe_number(value, default=None):
    if value is None or isinstance(value, bool):
        return default

    try:
        number = float(value)
    except (TypeError, ValueError, OverflowError):
        return default

    return number if math.isfinite(number) else default


def _has_value(value):
    if value is None:
        return False
    if isinstance(value, (str, list, tuple, dict, set)):
        return bool(value)
    return True


def _normalize_probability(value):
    """Normalize 0..1 or 0..100 to a percentage."""

    number = _safe_number(value)

    if number is None or number < 0 or number > 100:
        return None

    if number <= 1:
        number *= 100

    return round(number, 2)


def _first(data, *keys):
    for key in keys:
        value = data.get(key)
        if value is not None:
            return value
    return None


def _fingerprint(data):
    encoded = json.dumps(
        data,
        sort_keys=True,
        default=str,
        ensure_ascii=False,
    ).encode("utf-8")

    return hashlib.sha256(encoded).hexdigest()


def _unique(items):
    output = []
    seen = set()

    for item in items:
        key = json.dumps(item, sort_keys=True, default=str)

        if key not in seen:
            seen.add(key)
            output.append(item)

    return output


def _append_unique(
    evidence,
    seen,
    source,
    finding,
    value=None,
    severity="info",
):
    severity = str(severity).lower()

    if severity not in SEVERITIES:
        severity = "info"

    key = json.dumps(
        [source, finding, value],
        sort_keys=True,
        default=str,
    )

    if key in seen:
        return

    seen.add(key)

    evidence.append({
        "source": source,
        "finding": finding,
        "value": value,
        "severity": severity,
    })


def _severity_counts(evidence):
    counts = {severity: 0 for severity in SEVERITIES}

    for item in evidence:
        severity = item.get("severity", "info")
        if severity in counts:
            counts[severity] += 1

    return counts


def _format_evidence_value(value):
    if not _has_value(value):
        return None

    if isinstance(value, (list, tuple, set)):
        values = list(value)
        output = ", ".join(str(x) for x in values[:4])
        return output + ("..." if len(values) > 4 else "")

    if isinstance(value, Mapping):
        return ", ".join(
            f"{key}={item}"
            for key, item in list(value.items())[:4]
        )

    return str(value)


def _threat_available(threat_intel):
    return (
        threat_intel.get("lookup_performed") is True
        and str(threat_intel.get("status", "")).lower()
        == "available"
    )


def _ssl_checked(ssl_info):
    return (
        ssl_info.get("checked") is True
        or ssl_info.get("lookup_performed") is True
    )


# ============================================================
# URL EVIDENCE
# ============================================================

def _collect_url_evidence(evidence, seen, url_features):
    outer = _dict(url_features)
    nested = outer.get("features")
    features = _dict(nested) if isinstance(nested, Mapping) else outer

    host = outer.get("host") or features.get("host")

    signals = [
        (
            ("is_ip_host", "ip_in_url", "has_ip"),
            "IP address used instead of a domain",
            "high",
            host,
        ),
        (
            ("has_punycode",),
            "Punycode hostname detected",
            "high",
            True,
        ),
        (
            ("has_shortener",),
            "URL shortener detected",
            "medium",
            True,
        ),
        (
            ("has_userinfo",),
            "User-info section detected in URL",
            "high",
            True,
        ),
        (
            ("many_subdomains",),
            "Multiple subdomains detected",
            "medium",
            True,
        ),
        (
            ("double_slash_path",),
            "Double slash detected inside URL path",
            "low",
            True,
        ),
    ]

    for keys, finding, severity, value in signals:
        if any(features.get(key) is True for key in keys):
            _append_unique(
                evidence, seen,
                "URL Analysis", finding, value, severity,
            )

    keywords = _list(features.get("suspicious_keywords"))

    count = _safe_number(
        features.get("suspicious_keyword_count"), 0
    )

    if keywords or count > 0 or (
        features.get("has_suspicious_keyword") is True
    ):
        _append_unique(
            evidence, seen,
            "URL Analysis",
            "Suspicious keywords detected",
            keywords if keywords else int(max(1, count)),
            "medium",
        )

    length = _safe_number(features.get("url_length"))

    if length is not None and length >= 100:
        _append_unique(
            evidence, seen,
            "URL Analysis",
            "Very long URL detected",
            int(length),
            "medium",
        )
    elif length is not None and length > 75:
        _append_unique(
            evidence, seen,
            "URL Analysis",
            "Long URL detected",
            int(length),
            "low",
        )

    subdomains = _safe_number(features.get("subdomain_count"))

    if subdomains is not None and subdomains >= 3:
        _append_unique(
            evidence, seen,
            "URL Analysis",
            "Multiple subdomains detected",
            int(subdomains),
            "medium",
        )

    at_count = _safe_number(features.get("at_count"), 0)

    if at_count > 0 or features.get("has_at_symbol") is True:
        _append_unique(
            evidence, seen,
            "URL Analysis",
            "@ symbol detected in URL",
            True,
            "high",
        )

    mismatch = _safe_number(
        features.get("brand_mismatch_count"), 0
    )

    if mismatch > 0 or features.get("has_brand_mismatch") is True:
        _append_unique(
            evidence, seen,
            "URL Analysis",
            "Possible brand/domain mismatch detected",
            max(1, int(mismatch)),
            "high",
        )

    https = _first(features, "uses_https", "has_https")

    if https is False:
        _append_unique(
            evidence, seen,
            "URL Analysis",
            "HTTPS is not used",
            False,
            "medium",
        )

    entropy = _safe_number(features.get("url_entropy"))

    if entropy is not None and entropy >= 4.5:
        _append_unique(
            evidence, seen,
            "URL Analysis",
            "High URL character entropy",
            round(entropy, 2),
            "low",
        )


# ============================================================
# DOMAIN / RDAP EVIDENCE
# ============================================================

def _collect_domain_evidence(evidence, seen, domain_info):
    domain_info = _dict(domain_info)

    age = _safe_number(domain_info.get("domain_age_days"))

    if age is not None and age >= 0:
        if age < 7:
            finding, severity = (
                "Very recently registered domain", "high"
            )
        elif age < 30:
            finding, severity = (
                "Recently registered domain", "high"
            )
        elif age < 90:
            finding, severity = (
                "Relatively new domain", "medium"
            )
        else:
            finding, severity = (
                "Domain age observed", "info"
            )

        _append_unique(
            evidence, seen,
            "Domain OSINT",
            finding,
            f"{int(age)} days",
            severity,
        )

    fields = [
        ("registrar", "Registrar identified"),
        ("registrar_iana_id", "Registrar IANA ID"),
        ("expiration_date", "Expiration date"),
        ("dnssec", "DNSSEC status observed"),
    ]

    for key, finding in fields:
        value = domain_info.get(key)

        if _has_value(value):
            _append_unique(
                evidence, seen,
                "Domain OSINT",
                finding,
                value,
                "info",
            )

    registration = _first(
        domain_info,
        "registration_date",
        "creation_date",
    )

    if _has_value(registration):
        _append_unique(
            evidence, seen,
            "Domain OSINT",
            "Registration date",
            registration,
            "info",
        )

    if domain_info.get("expired") is True:
        _append_unique(
            evidence, seen,
            "Domain OSINT",
            "Domain appears expired",
            domain_info.get("expiration_date"),
            "high",
        )


# ============================================================
# DNS / NETWORK EVIDENCE
# ============================================================

def _collect_dns_network_evidence(evidence, seen, osint):
    osint = _dict(osint)
    dns = _dict(osint.get("dns"))

    ips = _list(osint.get("resolved_ips"))

    dns_performed = (
        osint.get("dns_lookup_performed") is True
    )

    if ips:
        _append_unique(
            evidence, seen,
            "DNS",
            "Resolved IP addresses",
            ips,
            "info",
        )
    elif dns_performed:
        _append_unique(
            evidence, seen,
            "DNS",
            "DNS resolution returned no IP address",
            None,
            "medium",
        )

    for key, finding in [
        ("mx_records", "MX records detected"),
        ("ns_records", "Name servers observed"),
    ]:
        records = osint.get(key) or dns.get(key)

        if _has_value(records):
            _append_unique(
                evidence, seen,
                "DNS",
                finding,
                records,
                "info",
            )

    for keys, finding in [
        (("asn",), "ASN identified"),
        (
            ("organization", "hosting_organization"),
            "Hosting organization",
        ),
        (("country",), "Hosting country"),
    ]:
        value = _first(osint, *keys)

        if _has_value(value):
            _append_unique(
                evidence, seen,
                "Network OSINT",
                finding,
                value,
                "info",
            )

    scopes = {
        "private",
        "loopback",
        "reserved",
        "link-local",
        "unspecified",
    }

    for item in _list(osint.get("ip_details")):
        item = _dict(item)
        scope = str(item.get("scope", "")).lower()

        if scope in scopes:
            _append_unique(
                evidence, seen,
                "Network OSINT",
                "Non-public IP scope detected",
                {
                    "ip": item.get("ip"),
                    "scope": scope,
                },
                "medium",
            )


# ============================================================
# SSL / TLS EVIDENCE
# ============================================================

def _collect_ssl_evidence(evidence, seen, ssl_info):
    ssl_info = _dict(ssl_info)

    if not _ssl_checked(ssl_info):
        return

    certificate_valid = _first(
        ssl_info, "certificate_valid", "valid"
    )

    if certificate_valid is False:
        _append_unique(
            evidence, seen,
            "SSL/TLS",
            "Certificate validation failed",
            ssl_info.get("error"),
            "high",
        )

    if ssl_info.get("expired") is True:
        _append_unique(
            evidence, seen,
            "SSL/TLS",
            "Certificate expired",
            _first(
                ssl_info,
                "valid_until",
                "expiry_date",
                "not_after",
            ),
            "high",
        )

    if ssl_info.get("not_yet_valid") is True:
        _append_unique(
            evidence, seen,
            "SSL/TLS",
            "Certificate not yet valid",
            None,
            "high",
        )

    remaining = _safe_number(
        ssl_info.get("days_remaining")
    )

    if remaining is not None and 0 <= remaining < 7:
        _append_unique(
            evidence, seen,
            "SSL/TLS",
            "Certificate expires soon",
            f"{int(remaining)} days remaining",
            "low",
        )

    hostname_valid = _first(
        ssl_info,
        "hostname_valid",
        "hostname_match",
    )

    if hostname_valid is False:
        _append_unique(
            evidence, seen,
            "SSL/TLS",
            "Certificate hostname mismatch",
            ssl_info.get("subject"),
            "high",
        )

    issuer = ssl_info.get("issuer")

    if _has_value(issuer):
        _append_unique(
            evidence, seen,
            "SSL/TLS",
            "Certificate issuer",
            issuer,
            "info",
        )

    version = _first(
        ssl_info, "tls_version", "version"
    )

    if _has_value(version):
        _append_unique(
            evidence, seen,
            "SSL/TLS",
            "TLS version",
            version,
            "info",
        )

        if str(version) in {"TLSv1", "TLSv1.1"}:
            _append_unique(
                evidence, seen,
                "SSL/TLS",
                "Legacy TLS protocol negotiated",
                version,
                "medium",
            )


# ============================================================
# THREAT INTELLIGENCE EVIDENCE
# ============================================================

def _collect_threat_evidence(evidence, seen, threat_intel):
    threat_intel = _dict(threat_intel)

    if not _threat_available(threat_intel):
        return

    malicious = _safe_number(
        _first(
            threat_intel,
            "malicious_detections",
            "malicious",
        )
    )

    suspicious = _safe_number(
        _first(
            threat_intel,
            "suspicious_detections",
            "suspicious",
        )
    )

    harmless = _safe_number(
        threat_intel.get("harmless")
    )

    if malicious is not None and malicious > 0:
        _append_unique(
            evidence, seen,
            "Threat Intelligence",
            "Malicious detections",
            int(malicious),
            "critical" if malicious >= 5 else "high",
        )

    if suspicious is not None and suspicious > 0:
        _append_unique(
            evidence, seen,
            "Threat Intelligence",
            "Suspicious detections",
            int(suspicious),
            "medium",
        )

    if (
        malicious == 0
        and suspicious == 0
        and harmless is not None
    ):
        _append_unique(
            evidence, seen,
            "Threat Intelligence",
            "No malicious/suspicious engine detection reported",
            {
                "malicious": 0,
                "suspicious": 0,
                "harmless": int(harmless),
            },
            "info",
        )

    reputation = _safe_number(
        threat_intel.get("reputation")
    )

    if reputation is not None:
        _append_unique(
            evidence, seen,
            "Threat Intelligence",
            "Reputation score",
            reputation,
            "info",
        )


# ============================================================
# RISK ENGINE INDICATORS
# ============================================================

def _collect_engine_indicators(evidence, seen, indicators):
    for indicator in _list(indicators):
        if isinstance(indicator, Mapping):
            finding = (
                indicator.get("indicator")
                or indicator.get("finding")
                or indicator.get("description")
            )

            if not finding:
                continue

            severity = str(
                indicator.get("severity", "medium")
            ).lower()

            value = indicator.get("evidence")

        else:
            finding = str(indicator)
            severity = "medium"
            value = None

        _append_unique(
            evidence, seen,
            "Detection Engine",
            str(finding),
            value,
            severity,
        )


# ============================================================
# EVIDENCE COVERAGE AND RELIABILITY
# ============================================================

def _source_reliability(
    url_features,
    osint,
    domain_info,
    ssl_info,
    threat_intel,
    ml_probability,
):
    features = _dict(url_features)
    nested = features.get("features")

    if isinstance(nested, Mapping):
        features = nested

    checks = [
        (
            "URL Analysis",
            bool(features),
            "high",
            "Deterministic URL feature extraction",
        ),
        (
            "DNS/IP OSINT",
            bool(
                osint.get("lookup_performed") is True
                or osint.get("dns_lookup_performed") is True
                or osint.get("resolved_ips")
            ),
            "high",
            "Observed DNS/network information",
        ),
        (
            "RDAP/Domain",
            bool(
                domain_info.get("rdap_found") is True
                or domain_info.get("registrar")
                or domain_info.get("domain_age_days") is not None
            ),
            "high",
            "Available registration metadata",
        ),
        (
            "SSL/TLS",
            _ssl_checked(ssl_info),
            "high",
            "TLS check attempted; inspect errors separately",
        ),
        (
            "Threat Intelligence",
            _threat_available(threat_intel),
            "high",
            "Available reputation provider report",
        ),
        (
            "Machine Learning",
            ml_probability is not None,
            "supporting",
            "Trained model output is supporting evidence",
        ),
    ]

    return [
        {
            "source": name,
            "available": available,
            "reliability": (
                reliability if available else "unavailable"
            ),
            "basis": basis,
        }
        for name, available, reliability, basis in checks
    ]


def _evidence_consistency(evidence, ml_probability, risk_level):
    weights = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
        "info": 0,
    }

    # Exclude detection-engine duplicates from independent
    # corroboration counts.
    independent = [
        item
        for item in evidence
        if item.get("source") != "Detection Engine"
    ]

    signal = sum(
        weights.get(item.get("severity"), 0)
        for item in independent
    )

    conflicts = []

    if ml_probability is not None:
        if ml_probability >= 70 and signal == 0:
            conflicts.append(
                "ML probability is high but independent "
                "corroborating indicators are absent."
            )

        if ml_probability <= 30 and signal >= 6:
            conflicts.append(
                "ML probability is low but independent "
                "evidence contains concerning indicators."
            )

    if (
        str(risk_level).lower() in {"high", "critical"}
        and signal == 0
    ):
        conflicts.append(
            "Overall risk is high without exposed "
            "independent corroborating indicators."
        )

    if conflicts:
        status = "conflicting"
    elif signal >= 6 and (
        ml_probability is None or ml_probability >= 50
    ):
        status = "strong_agreement"
    elif signal > 0:
        status = "partial_agreement"
    else:
        status = "limited_signal"

    return {
        "status": status,
        "weighted_indicator_signal": signal,
        "conflicts": conflicts,
    }


def _analyst_confidence(
    coverage,
    consistency,
    source_reliability,
):
    available = sum(
        bool(item["available"])
        for item in source_reliability
    )

    total = max(1, len(source_reliability))

    source_percent = round(
        available / total * 100
    )

    coverage = _safe_number(coverage, 0)

    penalty = (
        20
        if consistency.get("status") == "conflicting"
        else 0
    )

    score = max(
        0,
        min(
            100,
            round(
                coverage * 0.65
                + source_percent * 0.35
                - penalty
            ),
        ),
    )

    if score >= 80:
        label = "High"
    elif score >= 55:
        label = "Moderate"
    else:
        label = "Limited"

    return {
        "score": score,
        "label": label,
        "evidence_coverage": int(coverage),
        "available_source_ratio": f"{available}/{total}",
        "note": (
            "This is a heuristic evidence-completeness "
            "indicator, not a calibrated probability "
            "that the URL is phishing."
        ),
    }


# ============================================================
# TECHNIQUE HYPOTHESES
# ============================================================

def _phishing_techniques(evidence):
    findings = {
        str(item.get("finding", ""))
        for item in evidence
    }

    output = []

    def add(technique, reason):
        if not any(
            item["technique"] == technique
            for item in output
        ):
            output.append({
                "technique": technique,
                "reason": reason,
                "status": "investigation_hypothesis",
            })

    if findings.intersection({
        "Possible brand/domain mismatch detected",
        "Punycode hostname detected",
    }):
        add(
            "Domain impersonation / lookalike infrastructure",
            "URL characteristics may imitate a trusted identity.",
        )

    if "URL shortener detected" in findings:
        add(
            "Link obfuscation",
            "The visible link may conceal its final destination.",
        )

    if findings.intersection({
        "Recently registered domain",
        "Very recently registered domain",
    }):
        add(
            "Newly registered infrastructure",
            "Recent registration can support further investigation.",
        )

    if findings.intersection({
        "@ symbol detected in URL",
        "High URL character entropy",
    }):
        add(
            "URL obfuscation",
            "URL characteristics may reduce human readability.",
        )

    if "Malicious detections" in findings:
        add(
            "Known malicious reputation",
            "Reputation engines reported malicious detections.",
        )

    if findings.intersection({
        "Certificate hostname mismatch",
        "Certificate validation failed",
    }):
        add(
            "TLS identity anomaly",
            "Certificate validation or identity evidence is abnormal.",
        )

    return output


# ============================================================
# EXPLANATION AND RECOMMENDATIONS
# ============================================================

def _build_explanation(
    risk_level,
    risk_score,
    probability,
    evidence,
    severity_counts,
    successful_sources,
):
    parts = []

    if risk_score is not None:
        parts.append(
            f"The calculated risk score is "
            f"{risk_score}/100, classified as "
            f"{risk_level} risk."
        )
    else:
        parts.append(
            "A numerical risk score was not available."
        )

    if probability is not None:
        parts.append(
            "The trained machine-learning model reported "
            f"a {probability:.1f}% phishing probability."
        )
    else:
        parts.append(
            "A usable ML phishing probability was not supplied."
        )

    important = [
        item
        for item in evidence
        if item.get("severity")
        in {"critical", "high", "medium"}
    ]

    if important:
        descriptions = []

        for item in important[:6]:
            value = _format_evidence_value(
                item.get("value")
            )

            description = item["finding"]

            if value:
                description += f" ({value})"

            descriptions.append(description)

        parts.append(
            "Important observed findings include: "
            + "; ".join(descriptions)
            + "."
        )
    else:
        parts.append(
            "No high- or medium-severity indicator was "
            "identified in the supplied evidence. "
            "This does not establish that the URL is safe."
        )

    if successful_sources:
        parts.append(
            "Available evidence sources: "
            + ", ".join(successful_sources)
            + "."
        )

    return " ".join(parts)


def _build_recommendations(
    risk_level,
    evidence,
    threat_intel,
    ssl_info,
    domain_info,
):
    level = str(risk_level).lower()

    recommendations = []

    if level in {"high", "critical"}:
        recommendations.extend([
            "Do not enter credentials, OTPs, payment information, or other sensitive data on this destination.",
            "Avoid downloading files until the destination has been independently verified.",
            "Escalate the URL for defensive security review.",
        ])

    elif level == "medium":
        recommendations.extend([
            "Verify the destination through an independent trusted channel.",
            "Avoid submitting credentials until legitimacy is confirmed.",
            "Review the suspicious URL and OSINT indicators manually.",
        ])

    elif level == "low":
        recommendations.extend([
            "Continue normal security precautions; a low risk score does not guarantee safety.",
            "Independently verify unexpected login or payment requests.",
        ])

    else:
        recommendations.append(
            "Review the evidence manually because the risk classification is unavailable."
        )

    findings = {
        item.get("finding")
        for item in evidence
    }

    if findings.intersection({
        "Certificate validation failed",
        "Certificate expired",
        "Certificate hostname mismatch",
        "Certificate not yet valid",
    }):
        recommendations.append(
            "Do not trust the TLS connection until the certificate issue has been independently explained."
        )

    if findings.intersection({
        "Very recently registered domain",
        "Recently registered domain",
    }):
        recommendations.append(
            "Verify the organization through an established official channel; recent domain registration is supporting context, not proof of phishing."
        )

    if "Malicious detections" in findings:
        recommendations.append(
            "Review reported malicious reputation detections and consider blocking or escalation under the organization's security policy."
        )

    if threat_intel.get("configured") is False:
        recommendations.append(
            "Threat intelligence is not configured; do not interpret missing reputation evidence as a clean result."
        )
    elif not _threat_available(threat_intel):
        recommendations.append(
            "Threat-intelligence evidence is unavailable; verify reputation independently when needed."
        )

    if not _ssl_checked(ssl_info):
        recommendations.append(
            "TLS evidence is unavailable and should not be interpreted as a successful certificate check."
        )

    if (
        domain_info.get("lookup_performed") is not True
        and not domain_info.get("rdap_found")
    ):
        recommendations.append(
            "Domain registration intelligence is unavailable; review the remaining evidence."
        )

    return _unique(recommendations)


def _priority_actions(risk_level, evidence, unavailable):
    level = str(risk_level).lower()
    actions = []

    def add(priority, action, reason):
        actions.append({
            "priority": priority,
            "action": action,
            "reason": reason,
        })

    if level in {"high", "critical"}:
        add(
            "P1",
            "Prevent user interaction",
            "Do not submit credentials or download content until independently verified.",
        )
    elif level == "medium":
        add(
            "P2",
            "Require independent verification",
            "Validate the destination using a trusted channel.",
        )
    else:
        add(
            "P3",
            "Maintain normal caution",
            "A low score does not establish that a URL is safe.",
        )

    if any(
        item.get("severity") in {"critical", "high"}
        for item in evidence
    ):
        add(
            "P1",
            "Escalate collected indicators",
            "Review high-severity evidence through the defensive workflow.",
        )

    if unavailable:
        add(
            "P2",
            "Close evidence gaps",
            "Unavailable sources are missing evidence, not clean results.",
        )

    add(
        "P3",
        "Preserve investigation evidence",
        "Retain the URL, OSINT, model and reputation findings for review.",
    )

    return _unique(actions)


# ============================================================
# MAIN PUBLIC GENERATE API
# ============================================================

def generate(
    indicators,
    risk,
    ml,
    osint,
    url_features=None,
    threat_intel=None,
    ssl_info=None,
    domain_info=None,
):
    """
    Generate evidence-grounded phishing explanations.

    Maintains the existing argument order and output schema.
    """

    risk = _dict(risk)
    ml = _dict(ml)
    osint = _dict(osint)
    url_features = _dict(url_features)
    threat_intel = _dict(threat_intel)
    ssl_info = _dict(ssl_info)
    domain_info = _dict(domain_info)

    evidence = []
    seen = set()

    _collect_url_evidence(
        evidence, seen, url_features
    )

    _collect_domain_evidence(
        evidence, seen, domain_info
    )

    _collect_dns_network_evidence(
        evidence, seen, osint
    )

    _collect_ssl_evidence(
        evidence, seen, ssl_info
    )

    _collect_threat_evidence(
        evidence, seen, threat_intel
    )

    _collect_engine_indicators(
        evidence, seen, indicators
    )

    # Do not interpret a missing prediction as zero.
    probability = _normalize_probability(
        ml.get("phishing_probability")
    )

    legitimate_probability = _normalize_probability(
        ml.get("legitimate_probability")
    )

    risk_level = (
        risk.get("risk_level")
        or risk.get("level")
        or "Unknown"
    )

    risk_score = _safe_number(
        _first(risk, "risk_score", "score")
    )

    if risk_score is not None:
        risk_score = (
            int(risk_score)
            if risk_score.is_integer()
            else round(risk_score, 2)
        )

    severity_counts = _severity_counts(evidence)

    reliability = _source_reliability(
        url_features,
        osint,
        domain_info,
        ssl_info,
        threat_intel,
        probability,
    )

    source_labels = {
        "URL Analysis": "URL analysis",
        "DNS/IP OSINT": "DNS/IP OSINT",
        "RDAP/Domain": "RDAP/domain intelligence",
        "SSL/TLS": "SSL/TLS",
        "Threat Intelligence": "threat intelligence",
        "Machine Learning": "machine learning",
    }

    sources = [
        source_labels[item["source"]]
        for item in reliability
        if item["available"]
    ]

    risk_coverage = _dict(
        risk.get("evidence_coverage")
    )

    evidence_coverage = _safe_number(
        risk_coverage.get("score")
    )

    if evidence_coverage is None:
        evidence_coverage = round(
            sum(item["available"] for item in reliability)
            / max(1, len(reliability))
            * 100
        )

    evidence_coverage = int(
        max(0, min(100, round(evidence_coverage)))
    )

    consistency = _evidence_consistency(
        evidence,
        probability,
        risk_level,
    )

    analyst_confidence = _analyst_confidence(
        evidence_coverage,
        consistency,
        reliability,
    )

    unavailable = _list(
        risk_coverage.get("unavailable_sources")
    )

    if not unavailable:
        unavailable = [
            item["source"]
            for item in reliability
            if not item["available"]
        ]

    important = [
        item for item in evidence
        if item["severity"] in {
            "critical", "high", "medium"
        }
    ]

    informational = [
        item for item in evidence
        if item["severity"] in {"low", "info"}
    ]

    explanation = _build_explanation(
        risk_level,
        risk_score,
        probability,
        evidence,
        severity_counts,
        sources,
    )

    recommendations = _build_recommendations(
        risk_level,
        evidence,
        threat_intel,
        ssl_info,
        domain_info,
    )

    primary_recommendation = (
        recommendations[0]
        if recommendations
        else "Review the available evidence manually."
    )

    techniques = _phishing_techniques(evidence)

    actions = _priority_actions(
        risk_level,
        evidence,
        unavailable,
    )

    confidence = {
        "evidence_coverage": evidence_coverage,
        "meaning": (
            "Coverage measures available evidence families. "
            "It is not a phishing probability."
        ),
        "analyst_score": analyst_confidence["score"],
        "analyst_label": analyst_confidence["label"],
        "consistency": consistency["status"],
    }

    return {
        "risk_level": risk_level,
        "risk_score": risk_score,
        "ml_probability": probability,
        "legitimate_probability": legitimate_probability,

        "evidence": evidence,
        "important_findings": important,
        "informational_findings": informational,
        "severity_summary": severity_counts,

        "evidence_sources": sources,
        "evidence_coverage": evidence_coverage,

        "risk_contributions": _list(
            risk.get("contributions")
        ),
        "top_risk_contributors": _list(
            risk.get("top_contributors")
        ),
        "risk_scoring_method": risk.get(
            "scoring_method"
        ),
        "unavailable_sources": unavailable,

        "explanation": explanation,
        "recommendation": primary_recommendation,
        "recommendations": recommendations,
        "confidence": confidence,

        "engine": (
            "Evidence-grounded SOC/XAI phishing "
            "investigation engine v6.1"
        ),
        "engine_version": ENGINE_VERSION,
        "schema_version": "6.1",

        "analysis_profile": (
            "AI + OSINT + ML + threat-intelligence "
            "evidence correlation"
        ),

        "source_reliability": reliability,
        "evidence_consistency": consistency,
        "phishing_techniques": techniques,
        "analyst_confidence": analyst_confidence,
        "prioritized_soc_actions": actions,

        "investigation_summary": {
            "risk_level": risk_level,
            "risk_score": risk_score,
            "ml_phishing_probability": probability,
            "important_findings": len(important),
            "informational_findings": len(informational),
            "evidence_sources": sources,
            "unavailable_sources": unavailable,
            "consistency": consistency["status"],
            "confidence": analyst_confidence["label"],
        },

        "false_positive_guardrails": [
            "No single URL, domain-age, hosting, TLS or ML feature proves phishing.",
            "Missing external intelligence is unavailable rather than clean.",
            "Informational metadata is separated from threat indicators.",
            "Conflicting ML and OSINT evidence requires analyst review.",
        ],

        "notes": [
            "ML probability is supporting evidence, not proof.",
            "Infrastructure metadata is not automatically malicious.",
            "Unavailable external services are treated as missing evidence.",
            "The separate risk scoring engine determines the final score.",
        ],
    }


# ============================================================
# OPTIONAL CORRELATION / XAI ENRICHMENT
# ============================================================

def _correlation_view(correlation):
    if not isinstance(correlation, Mapping):
        return {
            "available": False,
            "supporting_evidence": [],
            "conflicting_evidence": [],
            "evidence_gaps": [],
            "source_coverage": None,
            "confidence": None,
            "fingerprint": None,
        }

    return {
        "available": True,
        "supporting_evidence": _list(
            correlation.get("supporting_evidence")
            or correlation.get("supporting")
        ),
        "conflicting_evidence": _list(
            correlation.get("conflicting_evidence")
            or correlation.get("conflicts")
        ),
        "evidence_gaps": _list(
            correlation.get("evidence_gaps")
            or correlation.get("gaps")
        ),
        "source_coverage": (
            correlation.get("source_coverage")
            or correlation.get("coverage")
        ),
        "confidence": correlation.get("confidence"),
        "fingerprint": (
            correlation.get("fingerprint")
            or correlation.get("evidence_fingerprint")
        ),
        "assessment": (
            correlation.get("final_assessment")
            or correlation.get("assessment")
        ),
    }


def _xai_view(xai):
    if not isinstance(xai, Mapping):
        return {
            "available": False,
            "top_features": [],
            "method": None,
            "quality": None,
        }

    return {
        "available": True,
        "top_features": _list(
            xai.get("top_features")
            or xai.get("contributions")
            or xai.get("feature_contributions")
        )[:10],
        "method": (
            xai.get("method")
            or xai.get("explanation_method")
        ),
        "quality": (
            xai.get("quality")
            or xai.get("explanation_quality")
        ),
        "model_fingerprint": (
            xai.get("model_fingerprint")
            or xai.get("fingerprint")
        ),
    }


def enrich_with_context(
    result,
    correlation=None,
    xai=None,
    case=None,
):
    """
    Attach correlation, XAI and case metadata without
    changing the original generate() result.
    """

    if not isinstance(result, dict):
        raise TypeError(
            "result must be a dictionary returned by generate()"
        )

    output = dict(result)

    corr = _correlation_view(correlation)
    xv = _xai_view(xai)

    output["correlation"] = corr
    output["xai"] = xv

    if isinstance(case, Mapping):
        output["case_context"] = {
            "case_id": (
                case.get("case_id")
                or case.get("id")
            ),
            "status": case.get("status"),
            "created_at": case.get("created_at"),
            "updated_at": case.get("updated_at"),
        }

    gaps = _list(
        output.get("unavailable_sources")
    ).copy()

    for item in corr.get("evidence_gaps", []):
        label = (
            item.get("source")
            if isinstance(item, Mapping)
            else str(item)
        )

        if label and label not in gaps:
            gaps.append(label)

    output["evidence_gaps"] = gaps

    output["engine"] = (
        "Evidence-grounded SOC/XAI phishing "
        "investigation engine v6.1"
    )

    output["schema_version"] = "6.1"

    output["integration"] = {
        "correlation_available": corr["available"],
        "xai_available": xv["available"],
        "case_context_available": isinstance(
            case, Mapping
        ),
    }

    return output


# ============================================================
# CYBER-RANGE DEFENSIVE FINDING ANALYSIS
# ============================================================

def analyze_defensive_finding(
    finding,
    analyst_context=None,
):
    """
    Enrich an advanced cyber-range room finding.

    This function:
    - Does not perform live network lookups
    - Does not invoke a trained ML model
    - Preserves the supplied room risk score
    - Labels ATT&CK mappings as hypotheses
    """

    if not isinstance(finding, Mapping):
        raise TypeError(
            "finding must be a dictionary"
        )

    context = _dict(analyst_context)

    room = str(
        finding.get("room") or "unknown"
    )

    raw = _list(
        finding.get("evidence")
        or finding.get("signals")
    )

    evidence = []

    for index, item in enumerate(raw[:100], start=1):
        if isinstance(item, Mapping):
            label = str(
                item.get("name")
                or item.get("signal")
                or item.get("finding")
                or item.get("description")
                or "indicator"
            )[:300]

            weight = item.get("weight")
            source = str(
                item.get("source") or "room_engine"
            )

        else:
            label = str(item)[:300]
            weight = None
            source = "room_engine"

        evidence.append({
            "id": f"E{index:03d}",
            "finding": label,
            "source": source,
            "weight": weight,
        })

    gaps = _list(
        finding.get("evidence_gaps")
    ).copy()

    if not evidence:
        gaps.append(
            "No actionable indicators were supplied or detected"
        )

    ml = _dict(
        finding.get("ml_inference")
    )

    ml_available = (
        ml.get("status") == "available"
    )

    if not ml_available:
        gaps.append(
            "Trained room-specific ML prediction unavailable"
        )

    if not context.get("independent_validation"):
        gaps.append(
            "No independent corroboration supplied"
        )

    gaps = _unique([
        str(item)
        for item in gaps
    ])

    risk = _safe_number(
        finding.get("risk_score")
    )

    confidence = _safe_number(
        finding.get("evidence_confidence")
    )

    predictions = (
        ml.get("class_probabilities")
        if ml_available
        else None
    )

    conflicts = []

    if (
        risk is not None
        and risk >= 70
        and not evidence
    ):
        conflicts.append(
            "High risk score without exposed supporting indicators"
        )

    if ml_available and predictions:
        conflicts.append(
            "ML output requires independent corroboration before incident confirmation"
        )

    actions = _unique([
        str(action)
        for action in _list(
            finding.get("defensive_actions")
            or finding.get("recommendations")
        )
    ])[:12]

    if not actions:
        actions = [
            "Collect additional defensive telemetry and review manually"
        ]

    techniques = [
        {
            "id": technique_id,
            "name": name,
            "status": "investigation_hypothesis",
            "caution": (
                "Room context alone does not confirm "
                "this ATT&CK technique"
            ),
        }
        for technique_id, name
        in ROOM_TECHNIQUES.get(room, [])
    ]

    narrative = (
        f"{room} analysis returned "
        f"{len(evidence)} recorded indicator(s). "
    )

    if risk is not None:
        narrative += (
            f"The rule-based risk score is {risk}/100. "
        )
    else:
        narrative += "Risk was not quantified. "

    if ml_available:
        narrative += (
            "A compatible trained model returned a prediction. "
        )
    else:
        narrative += (
            "No trained model prediction is available. "
        )

    narrative += (
        "Findings are triage evidence, not proof of compromise."
    )

    fingerprint_payload = {
        "room": room,
        "evidence": evidence,
        "risk_score": risk,
        "ml_status": ml.get("status"),
    }

    return {
        "schema_version": "6.1",
        "engine": "CyberLab evidence-grounded SOC reasoning",
        "engine_version": ENGINE_VERSION,
        "reasoning_mode": (
            "deterministic_evidence_correlation"
        ),
        "generative_ai_used": False,

        "room": room,
        "assessment": narrative,
        "risk_score": risk,
        "evidence_confidence": confidence,

        "confidence_note": (
            "Evidence completeness is not a calibrated "
            "probability of maliciousness."
        ),

        "evidence": evidence,
        "evidence_gaps": gaps,
        "conflicts": conflicts,

        "ml": {
            "status": ml.get(
                "status", "unavailable"
            ),
            "class_probabilities": predictions,
        },

        "attack_technique_hypotheses": techniques,

        "prioritized_actions": [
            {
                "priority": index,
                "action": action,
            }
            for index, action
            in enumerate(actions, start=1)
        ],

        "review_required": True,
        "evidence_sha256": _fingerprint(
            fingerprint_payload
        ),
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat(),

        "limitations": [
            "No live telemetry or external reputation lookup is performed by this function.",
            "Model predictions require independently validated trained artifacts.",
            "ATT&CK mappings are hypotheses, not confirmed attacker behavior.",
        ],
    }


# ============================================================
# ENGINE CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine": "ai_explanation",
        "version": ENGINE_VERSION,
        "engine_version": ENGINE_VERSION,

        "public_api": [
            "generate",
            "enrich_with_context",
            "analyze_defensive_finding",
            "capabilities",
        ],

        "generate_signature": (
            "generate(indicators,risk,ml,osint,"
            "url_features=None,threat_intel=None,"
            "ssl_info=None,domain_info=None)"
        ),

        "features": [
            "Evidence-grounded phishing explanations",
            "URL, DNS, RDAP and TLS evidence",
            "Threat-intelligence evidence",
            "Machine-learning prediction explanation",
            "Source reliability",
            "Evidence coverage",
            "Evidence consistency and conflict detection",
            "Analyst confidence separated from phishing probability",
            "Phishing technique hypotheses",
            "Prioritized defensive SOC actions",
            "False-positive guardrails",
            "Optional correlation integration",
            "Optional XAI integration",
            "Optional case context",
            "Cross-room SOC triage",
            "SHA-256 evidence fingerprint",
            "ATT&CK hypothesis guardrails",
            "Explicit ML availability and evidence gaps",
        ],

        "generative_ai_used": False,

        "safety": (
            "Passive defensive explanation only; "
            "unavailable evidence is never fabricated as clean."
        ),
    }


# ============================================================
# END OF FILE
# ============================================================
