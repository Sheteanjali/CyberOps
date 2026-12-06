
"""
CyberLab AI - Hybrid Phishing Risk Scoring Engine
================================================

File: backend/risk_score.py
Version: 3.1.0

Combines:
- URL lexical features
- DNS/IP OSINT
- Domain/RDAP evidence
- SSL/TLS certificate evidence
- Threat intelligence
- Trained machine-learning predictions

Important:
- Missing evidence is never treated as clean evidence.
- Missing ML probability is not silently replaced with zero.
- Risk score is an investigation aid, not a calibrated
  probability of phishing.
- Existing public interfaces and output fields are preserved.
"""

from __future__ import annotations

import math
from collections.abc import Mapping


ENGINE_VERSION = "3.1.0"

EVIDENCE_WEIGHT = 0.60
ML_WEIGHT = 0.40

HIGH_RISK_THRESHOLD = 70
MEDIUM_RISK_THRESHOLD = 40


# ============================================================
# VALIDATION AND NORMALIZATION
# ============================================================

def _number(value, default=None):
    """Return a finite numeric value or the supplied default."""

    if value is None or isinstance(value, bool):
        return default

    try:
        result = float(value)
    except (TypeError, ValueError, OverflowError):
        return default

    if not math.isfinite(result):
        return default

    return result


def _integer(value, default=0):
    number = _number(value)

    if number is None:
        return default

    return int(number)


def _mapping(value):
    return value if isinstance(value, Mapping) else {}


def _truthy_feature(features, *names):
    for name in names:
        if features.get(name) is True:
            return True

    return False


def _normalize_ml_probability(value):
    """
    Accept a probability expressed as 0..1 or 0..100.

    Missing, malformed and non-finite probabilities return
    None rather than being interpreted as zero risk.
    """

    number = _number(value)

    if number is None or number < 0:
        return None

    if number > 1:
        if number > 100:
            return None

        number /= 100.0

    return max(0.0, min(1.0, number))


def _severity(points):
    if points >= 20:
        return "High"

    if points >= 8:
        return "Medium"

    if points > 0:
        return "Low"

    return "Info"


def _status_available(value):
    return (
        isinstance(value, str)
        and value.strip().lower() == "available"
    )


def _first_available(mapping, *names):
    for name in names:
        value = mapping.get(name)

        if value is not None:
            return value

    return None


# ============================================================
# MAIN RISK CALCULATION
# ============================================================

def calculate(
    url_features,
    ml_probability,
    osint,
    domain_info=None,
    ssl_info=None,
    threat_intel=None,
):
    """
    Calculate a hybrid, evidence-grounded risk score.

    Args:
        url_features:
            Either the URL analyzer's feature dictionary
            or its complete extract_features() result.

        ml_probability:
            Trained ML phishing probability as 0..1
            or 0..100. None means unavailable.

        osint:
            DNS/IP OSINT analyzer result.

        domain_info:
            Domain/RDAP analyzer result.

        ssl_info:
            SSL/TLS analyzer result.

        threat_intel:
            Threat-intelligence analyzer result.

    Returns:
        Backward-compatible JSON-serializable dictionary.
    """

    url_features = _mapping(url_features)
    osint = _mapping(osint)
    domain_info = _mapping(domain_info)
    ssl_info = _mapping(ssl_info)
    threat_intel = _mapping(threat_intel)

    nested_features = url_features.get("features")

    features = (
        nested_features
        if isinstance(nested_features, Mapping)
        else url_features
    )

    raw_score = 0.0
    indicators = []
    contributions = []

    def add_score(
        source,
        indicator,
        points,
        evidence=None,
    ):
        nonlocal raw_score

        points = _number(points)

        if points is None or points <= 0:
            return

        raw_score += points

        indicators.append(indicator)

        contributions.append({
            "source": source,
            "indicator": indicator,
            "points": round(points, 2),
            "severity": _severity(points),
            "evidence": evidence,
        })

    # ========================================================
    # 1. URL STRUCTURE
    # ========================================================

    url_boolean_signals = [
        (
            ("is_ip_host", "has_ip"),
            16,
            "IP address used instead of a normal domain",
        ),
        (
            ("has_punycode",),
            18,
            "Punycode / IDN representation detected",
        ),
        (
            ("has_shortener",),
            10,
            "URL shortening service detected",
        ),
        (
            ("has_userinfo",),
            15,
            "User-info section detected in URL",
        ),
        (
            ("many_subdomains",),
            8,
            "Multiple subdomains detected",
        ),
        (
            ("double_slash_path",),
            5,
            "Double slash detected inside URL path",
        ),
    ]

    for names, points, message in url_boolean_signals:
        if _truthy_feature(features, *names):
            add_score(
                "URL Analysis",
                message,
                points,
            )

    uses_https = _first_available(
        features,
        "uses_https",
        "has_https",
    )

    if uses_https is False:
        add_score(
            "URL Analysis",
            "HTTPS is not used",
            8,
        )

    suspicious_count = max(
        0,
        _integer(
            features.get("suspicious_keyword_count")
        ),
    )

    if (
        suspicious_count == 0
        and features.get("has_suspicious_keyword") is True
    ):
        suspicious_count = 1

    if suspicious_count > 0:
        add_score(
            "URL Analysis",
            (
                f"{suspicious_count} suspicious "
                "keyword(s) detected"
            ),
            min(18, suspicious_count * 4),
            suspicious_count,
        )

    mismatch_count = max(
        0,
        _integer(
            features.get("brand_mismatch_count")
        ),
    )

    if (
        mismatch_count == 0
        and features.get("has_brand_mismatch") is True
    ):
        mismatch_count = 1

    if mismatch_count > 0:
        add_score(
            "URL Analysis",
            "Possible brand/domain mismatch detected",
            min(12, mismatch_count * 8),
            mismatch_count,
        )

    url_length = max(
        0,
        _integer(features.get("url_length")),
    )

    if url_length >= 100:
        add_score(
            "URL Analysis",
            "Unusually long URL",
            7,
            url_length,
        )

    hyphen_count = max(
        0,
        _integer(features.get("hyphen_count")),
    )

    if hyphen_count >= 4:
        add_score(
            "URL Analysis",
            "Large number of hyphens detected",
            5,
            hyphen_count,
        )

    at_count = max(
        0,
        _integer(features.get("at_count")),
    )

    if at_count > 0:
        add_score(
            "URL Analysis",
            "@ symbol detected in URL",
            8,
            at_count,
        )

    # ========================================================
    # 2. DNS / IP OSINT
    # ========================================================

    osint_performed = (
        osint.get("lookup_performed") is True
        or osint.get("dns_lookup_performed") is True
    )

    dns_performed = (
        osint.get("dns_lookup_performed") is True
    )

    resolved_ips = osint.get("resolved_ips")

    if not isinstance(resolved_ips, list):
        resolved_ips = []

    # A failed DNS resolution is meaningful only when
    # DNS was actually queried. A skipped IP-literal
    # lookup is not a DNS failure.
    if dns_performed and not resolved_ips:
        add_score(
            "DNS / OSINT",
            "Host did not resolve to an IP address",
            5,
        )

    ip_details = osint.get("ip_details")

    if not isinstance(ip_details, list):
        ip_details = []

    non_public_scopes = {
        "private",
        "loopback",
        "reserved",
        "link-local",
        "unspecified",
    }

    for item in ip_details:
        if not isinstance(item, Mapping):
            continue

        scope = item.get("scope")

        if scope in non_public_scopes:
            add_score(
                "IP Analysis",
                f"Host resolved to a {scope} IP address",
                10,
                item.get("ip"),
            )
            break

    # ========================================================
    # 3. DOMAIN / RDAP
    # ========================================================

    domain_lookup = (
        domain_info.get("lookup_performed") is True
    )

    age = _number(
        domain_info.get("domain_age_days")
    )

    if domain_lookup and age is not None and age >= 0:
        if age < 7:
            add_score(
                "Domain OSINT",
                (
                    "Domain is extremely new "
                    f"({int(age)} days old)"
                ),
                20,
                age,
            )

        elif age < 30:
            add_score(
                "Domain OSINT",
                (
                    "Recently registered domain "
                    f"({int(age)} days old)"
                ),
                14,
                age,
            )

        elif age < 90:
            add_score(
                "Domain OSINT",
                (
                    "Relatively new domain "
                    f"({int(age)} days old)"
                ),
                7,
                age,
            )

    if (
        domain_lookup
        and domain_info.get("expired") is True
    ):
        add_score(
            "Domain OSINT",
            "Domain registration appears expired",
            18,
        )

    days_until_expiration = _number(
        domain_info.get("days_until_expiration")
    )

    if (
        domain_lookup
        and days_until_expiration is not None
        and 0 <= days_until_expiration <= 7
    ):
        add_score(
            "Domain OSINT",
            "Domain registration expires within 7 days",
            4,
            days_until_expiration,
        )

    # DNSSEC absence is deliberately not treated
    # as malicious evidence.

    # ========================================================
    # 4. SSL / TLS
    # ========================================================

    ssl_checked = (
        ssl_info.get("checked") is True
        or ssl_info.get("lookup_performed") is True
    )

    if ssl_checked:
        certificate_valid = _first_available(
            ssl_info,
            "certificate_valid",
            "valid",
        )

        if certificate_valid is False:
            add_score(
                "SSL/TLS",
                "SSL/TLS certificate validation failed",
                12,
            )

        hostname_valid = _first_available(
            ssl_info,
            "hostname_valid",
            "hostname_match",
        )

        if hostname_valid is False:
            add_score(
                "SSL/TLS",
                "Certificate hostname does not match target host",
                16,
            )

        if ssl_info.get("not_yet_valid") is True:
            add_score(
                "SSL/TLS",
                "Certificate validity period has not started",
                12,
            )

        if ssl_info.get("expired") is True:
            add_score(
                "SSL/TLS",
                "SSL/TLS certificate is expired",
                12,
            )

        days_remaining = _number(
            ssl_info.get("days_remaining")
        )

        if (
            days_remaining is not None
            and 0 <= days_remaining < 7
        ):
            add_score(
                "SSL/TLS",
                "SSL/TLS certificate is close to expiry",
                3,
                days_remaining,
            )

        tls_version = str(
            ssl_info.get("tls_version") or ""
        )

        if tls_version in {"TLSv1", "TLSv1.1"}:
            add_score(
                "SSL/TLS",
                (
                    "Legacy TLS protocol negotiated: "
                    + tls_version
                ),
                6,
                tls_version,
            )

    # ========================================================
    # 5. THREAT INTELLIGENCE
    # ========================================================

    ti_performed = (
        threat_intel.get("lookup_performed") is True
        and _status_available(
            threat_intel.get("status")
        )
    )

    malicious = _first_available(
        threat_intel,
        "malicious_detections",
        "malicious",
    )

    suspicious = _first_available(
        threat_intel,
        "suspicious_detections",
        "suspicious",
    )

    malicious = (
        _number(malicious)
        if ti_performed
        else None
    )

    suspicious = (
        _number(suspicious)
        if ti_performed
        else None
    )

    if malicious is not None and malicious > 0:
        if malicious >= 5:
            add_score(
                "Threat Intelligence",
                (
                    f"{int(malicious)} security engines "
                    "reported the URL as malicious"
                ),
                35,
                malicious,
            )
        else:
            add_score(
                "Threat Intelligence",
                (
                    f"{int(malicious)} security engine(s) "
                    "reported the URL as malicious"
                ),
                25,
                malicious,
            )

    if suspicious is not None and suspicious > 0:
        add_score(
            "Threat Intelligence",
            (
                f"{int(suspicious)} security engine(s) "
                "reported the URL as suspicious"
            ),
            10,
            suspicious,
        )

    reputation = (
        _number(
            threat_intel.get("reputation")
        )
        if ti_performed
        else None
    )

    if reputation is not None and reputation < 0:
        add_score(
            "Threat Intelligence",
            "Negative community reputation observed",
            min(
                8,
                max(2, abs(reputation)),
            ),
            reputation,
        )

    # ========================================================
    # 6. MACHINE LEARNING AND HYBRID SCORING
    # ========================================================

    ml_normalized = _normalize_ml_probability(
        ml_probability
    )

    ml_available = ml_normalized is not None

    evidence_score = min(
        100.0,
        raw_score,
    )

    # Preserve the original 60/40 hybrid weighting
    # when an ML prediction is available.
    #
    # When ML is unavailable, report the evidence-only
    # score instead of inventing a zero ML probability.

    if ml_available:
        final_score = (
            EVIDENCE_WEIGHT * evidence_score
            + ML_WEIGHT * (ml_normalized * 100)
        )

        scoring_method = (
            "Dynamic hybrid risk correlation: "
            "60% explainable evidence + "
            "40% trained ML phishing probability"
        )

        scoring_mode = "hybrid"

    else:
        final_score = evidence_score

        scoring_method = (
            "Evidence-only risk correlation; "
            "trained ML prediction unavailable"
        )

        scoring_mode = "evidence_only"

    score = int(
        round(
            max(
                0.0,
                min(100.0, final_score),
            )
        )
    )

    # ========================================================
    # 7. FINAL CLASSIFICATION
    # ========================================================

    if score >= HIGH_RISK_THRESHOLD:
        level = "High"
        verdict = (
            "High-risk phishing indicators detected"
        )

    elif score >= MEDIUM_RISK_THRESHOLD:
        level = "Medium"
        verdict = (
            "Suspicious indicators require verification"
        )

    else:
        level = "Low"

        if not features and not contributions and not ml_available:
            verdict = (
                "Insufficient evidence to assess phishing risk"
            )
        else:
            verdict = (
                "No strong phishing indicators detected "
                "from the currently available evidence"
            )

    # ========================================================
    # 8. EVIDENCE COVERAGE
    # ========================================================

    coverage_checks = {
        "url_features": bool(features),
        "dns_ip_osint": osint_performed,
        "domain_rdap": domain_lookup,
        "ssl_tls": ssl_checked,
        "threat_intelligence": ti_performed,
        "machine_learning": ml_available,
    }

    available_count = sum(
        1
        for available in coverage_checks.values()
        if available
    )

    coverage_score = round(
        available_count
        / len(coverage_checks)
        * 100
    )

    unavailable_sources = [
        source
        for source, available
        in coverage_checks.items()
        if not available
    ]

    ranked_contributions = sorted(
        contributions,
        key=lambda item: item["points"],
        reverse=True,
    )

    # ========================================================
    # 9. FINAL BACKWARD-COMPATIBLE RESULT
    # ========================================================

    return {
        "risk_score": score,
        "risk_level": level,
        "verdict": verdict,

        "ml_probability": (
            round(ml_normalized * 100, 2)
            if ml_available
            else None
        ),

        "ml_available": ml_available,
        "scoring_mode": scoring_mode,

        "evidence_score": round(
            evidence_score, 2
        ),

        "raw_evidence_points": round(
            raw_score, 2
        ),

        "indicators": indicators,
        "contributions": contributions,

        "top_contributors": (
            ranked_contributions[:8]
        ),

        "total_indicators": len(indicators),

        "evidence_coverage": {
            "score": coverage_score,
            "checks": coverage_checks,
            "unavailable_sources": unavailable_sources,
            "meaning": (
                "Coverage describes which evidence sources "
                "were available. It is not phishing probability."
            ),
        },

        "threat_intelligence_used": ti_performed,

        "scoring_method": scoring_method,

        "notes": [
            (
                "Unavailable threat-intelligence data does not "
                "count as zero detections or clean evidence."
            ),
            (
                "Missing ML predictions are not replaced "
                "with zero phishing probability."
            ),
            (
                "DNSSEC absence alone is not treated as malicious."
            ),
            (
                "HTTPS or a valid certificate alone does not "
                "prove that a URL is legitimate."
            ),
            (
                "The final score is a defensive investigation "
                "aid, not proof that a site is malicious."
            ),
        ],
    }


# ============================================================
# CORRELATION VIEW
# ============================================================

def correlation_view(result):
    """
    Normalize calculate() output for evidence correlation,
    reporting and SOC dashboard integrations.
    """

    result = _mapping(result)

    contributions = []

    for index, item in enumerate(
        result.get("contributions") or [],
        start=1,
    ):
        if not isinstance(item, Mapping):
            continue

        row = dict(item)

        row.setdefault(
            "evidence_id",
            f"RISK-{index:03d}",
        )

        contributions.append(row)

    coverage = _mapping(
        result.get("evidence_coverage")
    )

    return {
        "engine": "risk_score",
        "engine_version": ENGINE_VERSION,
        "risk_score": result.get("risk_score"),
        "risk_level": result.get("risk_level"),
        "verdict": result.get("verdict"),
        "ml_probability": result.get("ml_probability"),
        "evidence_score": result.get("evidence_score"),
        "contributions": contributions,
        "top_contributors": (
            result.get("top_contributors") or []
        ),
        "coverage": dict(coverage),
        "scoring_method": result.get("scoring_method"),
        "notes": result.get("notes") or [],
        "ml_available": result.get("ml_available"),
        "scoring_mode": result.get("scoring_mode"),
    }


# ============================================================
# ENGINE CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine": "CyberLab AI Risk Scoring",
        "engine_version": ENGINE_VERSION,
        "hybrid_scoring": True,
        "evidence_weight": EVIDENCE_WEIGHT,
        "ml_weight": ML_WEIGHT,
        "missing_evidence_is_clean": False,
        "missing_ml_is_zero": False,
        "evidence_only_fallback": True,
        "correlation_ready": True,
    }


# ============================================================
# END - CyberLab AI Risk Scoring Engine v3.1.0
# ============================================================
