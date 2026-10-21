# ============================================================
# File Name: ai_explanation.py
# Project: AI-Powered Cybersecurity Simulator with
#          OSINT-Based Phishing Detection
# Description:
# Evidence-grounded dynamic explanation engine for phishing
# investigations. It correlates URL, DNS/IP, RDAP, SSL/TLS,
# threat-intelligence, ML and risk-score evidence and returns
# a clear explanation, confidence, severity reasoning, risk
# contributions and defensive recommendations without fabricating
# unavailable data. Compatible with the upgraded risk/TLS/TI modules.
# ============================================================


def _safe_number(value, default=None):
    """
    Convert values to float safely.
    """
    try:
        if value is None:
            return default

        return float(value)

    except (TypeError, ValueError):
        return default


def _has_value(value):
    """
    True only when a field contains meaningful data.
    """
    return value not in (
        None,
        "",
        [],
        {},
        ()
    )


def _append_unique(
    evidence,
    seen,
    source,
    finding,
    value=None,
    severity="info"
):
    """
    Add one evidence item without duplicating the same
    source + finding + value combination.
    """
    key = (
        str(source),
        str(finding),
        str(value)
    )

    if key in seen:
        return

    seen.add(key)

    evidence.append({
        "source": source,
        "finding": finding,
        "value": value,
        "severity": severity
    })


def _normalize_probability(value):
    """
    Return phishing probability as a percentage.

    Supports both:
        0.84
        84
    """
    value = _safe_number(
        value,
        None
    )

    if value is None:
        return None

    if 0 <= value <= 1:
        value *= 100

    return max(
        0.0,
        min(
            100.0,
            value
        )
    )


def _collect_url_evidence(
    evidence,
    seen,
    url_features
):
    """
    Collect actual URL evidence.
    """
    features = (
        url_features.get("features", {})
        if isinstance(
            url_features.get("features"),
            dict
        )
        else url_features
    )

    host = (
        url_features.get("host")
        or features.get("host")
    )

    if (
        features.get("ip_in_url") is True
        or features.get("has_ip") is True
    ):
        _append_unique(
            evidence,
            seen,
            "URL Analysis",
            "IP address used instead of a domain",
            host,
            "high"
        )

    keywords = (
        features.get("suspicious_keywords")
        or []
    )

    if keywords:
        _append_unique(
            evidence,
            seen,
            "URL Analysis",
            "Suspicious keywords detected",
            keywords,
            "medium"
        )

    url_length = _safe_number(
        features.get("url_length"),
        None
    )

    if (
        url_length is not None
        and url_length >= 100
    ):
        _append_unique(
            evidence,
            seen,
            "URL Analysis",
            "Very long URL detected",
            int(url_length),
            "medium"
        )

    elif (
        url_length is not None
        and url_length > 75
    ):
        _append_unique(
            evidence,
            seen,
            "URL Analysis",
            "Long URL detected",
            int(url_length),
            "low"
        )

    subdomains = _safe_number(
        features.get("subdomain_count"),
        None
    )

    if (
        subdomains is not None
        and subdomains >= 3
    ):
        _append_unique(
            evidence,
            seen,
            "URL Analysis",
            "Multiple subdomains detected",
            int(subdomains),
            "medium"
        )

    if (
        features.get("has_at_symbol") is True
        or _safe_number(
            features.get("at_count"),
            0
        ) > 0
    ):
        _append_unique(
            evidence,
            seen,
            "URL Analysis",
            "@ symbol detected in URL",
            True,
            "high"
        )

    if (
        features.get("has_punycode") is True
    ):
        _append_unique(
            evidence,
            seen,
            "URL Analysis",
            "Punycode hostname detected",
            True,
            "high"
        )

    if (
        features.get("has_shortener") is True
    ):
        _append_unique(
            evidence,
            seen,
            "URL Analysis",
            "URL shortener detected",
            True,
            "medium"
        )

    brand_mismatch = _safe_number(
        features.get(
            "brand_mismatch_count"
        ),
        0
    )

    # New/alternate URL analyzer schema may expose a boolean.
    if (
        brand_mismatch <= 0
        and features.get("has_brand_mismatch") is True
    ):
        brand_mismatch = 1

    if brand_mismatch > 0:
        _append_unique(
            evidence,
            seen,
            "URL Analysis",
            "Possible brand/domain mismatch detected",
            int(brand_mismatch),
            "high"
        )

    uses_https = features.get(
        "uses_https"
    )

    if (
        uses_https is False
        or features.get("has_https") is False
    ):
        _append_unique(
            evidence,
            seen,
            "URL Analysis",
            "HTTPS is not used",
            False,
            "medium"
        )

    entropy = _safe_number(
        features.get("url_entropy"),
        None
    )

    if (
        entropy is not None
        and entropy >= 4.5
    ):
        _append_unique(
            evidence,
            seen,
            "URL Analysis",
            "High URL character entropy",
            round(
                entropy,
                2
            ),
            "low"
        )


def _collect_domain_evidence(
    evidence,
    seen,
    domain_info
):
    """
    Collect actual RDAP/domain evidence.
    """
    domain_age = _safe_number(
        domain_info.get(
            "domain_age_days"
        ),
        None
    )

    if domain_age is not None:

        if domain_age < 7:
            _append_unique(
                evidence,
                seen,
                "Domain OSINT",
                "Very recently registered domain",
                f"{int(domain_age)} days",
                "high"
            )

        elif domain_age < 30:
            _append_unique(
                evidence,
                seen,
                "Domain OSINT",
                "Recently registered domain",
                f"{int(domain_age)} days",
                "high"
            )

        elif domain_age < 90:
            _append_unique(
                evidence,
                seen,
                "Domain OSINT",
                "Relatively new domain",
                f"{int(domain_age)} days",
                "medium"
            )

        else:
            _append_unique(
                evidence,
                seen,
                "Domain OSINT",
                "Domain age observed",
                f"{int(domain_age)} days",
                "info"
            )

    registrar = domain_info.get(
        "registrar"
    )

    if registrar:
        _append_unique(
            evidence,
            seen,
            "Domain OSINT",
            "Registrar identified",
            registrar,
            "info"
        )

    registrar_iana = (
        domain_info.get(
            "registrar_iana_id"
        )
    )

    if _has_value(
        registrar_iana
    ):
        _append_unique(
            evidence,
            seen,
            "Domain OSINT",
            "Registrar IANA ID",
            registrar_iana,
            "info"
        )

    registration = (
        domain_info.get(
            "registration_date"
        )
        or domain_info.get(
            "creation_date"
        )
    )

    if registration:
        _append_unique(
            evidence,
            seen,
            "Domain OSINT",
            "Registration date",
            registration,
            "info"
        )

    expiration = domain_info.get(
        "expiration_date"
    )

    if expiration:
        _append_unique(
            evidence,
            seen,
            "Domain OSINT",
            "Expiration date",
            expiration,
            "info"
        )

    if (
        domain_info.get(
            "expired"
        ) is True
    ):
        _append_unique(
            evidence,
            seen,
            "Domain OSINT",
            "Domain appears expired",
            expiration,
            "high"
        )

    dnssec = domain_info.get(
        "dnssec"
    )

    if _has_value(
        dnssec
    ):
        _append_unique(
            evidence,
            seen,
            "Domain OSINT",
            "DNSSEC status observed",
            dnssec,
            "info"
        )


def _collect_dns_network_evidence(
    evidence,
    seen,
    osint
):
    """
    Collect actual DNS/IP/network evidence.
    """
    ips = (
        osint.get(
            "resolved_ips"
        )
        or []
    )

    lookup_performed = (
        osint.get(
            "dns_lookup_performed"
        ) is True
        or osint.get(
            "lookup_performed"
        ) is True
    )

    if lookup_performed:

        if ips:
            _append_unique(
                evidence,
                seen,
                "DNS",
                "Resolved IP addresses",
                ips,
                "info"
            )

        else:
            _append_unique(
                evidence,
                seen,
                "DNS",
                "DNS resolution returned no IP address",
                None,
                "medium"
            )

    dns = (
        osint.get("dns")
        if isinstance(
            osint.get("dns"),
            dict
        )
        else {}
    )

    mx_records = (
        osint.get("mx_records")
        or dns.get("mx_records")
        or []
    )

    if mx_records:
        _append_unique(
            evidence,
            seen,
            "DNS",
            "MX records detected",
            mx_records,
            "info"
        )

    ns_records = (
        osint.get("ns_records")
        or dns.get("ns_records")
        or []
    )

    if ns_records:
        _append_unique(
            evidence,
            seen,
            "DNS",
            "Name servers observed",
            ns_records,
            "info"
        )

    asn = osint.get(
        "asn"
    )

    if asn:
        _append_unique(
            evidence,
            seen,
            "Network OSINT",
            "ASN identified",
            asn,
            "info"
        )

    organization = (
        osint.get("organization")
        or osint.get(
            "hosting_organization"
        )
    )

    if organization:
        _append_unique(
            evidence,
            seen,
            "Network OSINT",
            "Hosting organization",
            organization,
            "info"
        )

    country = osint.get(
        "country"
    )

    if country:
        _append_unique(
            evidence,
            seen,
            "Network OSINT",
            "Hosting country",
            country,
            "info"
        )

    for item in (
        osint.get(
            "ip_details"
        )
        or []
    ):

        if not isinstance(
            item,
            dict
        ):
            continue

        scope = item.get(
            "scope"
        )

        if (
            scope
            and str(
                scope
            ).lower() in {
                "private",
                "loopback",
                "reserved"
            }
        ):
            _append_unique(
                evidence,
                seen,
                "Network OSINT",
                "Non-public IP scope detected",
                {
                    "ip": item.get("ip"),
                    "scope": scope
                },
                "medium"
            )


def _collect_ssl_evidence(
    evidence,
    seen,
    ssl_info
):
    """
    Collect actual TLS certificate evidence.
    """
    checked = (
        ssl_info.get(
            "checked"
        ) is True
        or ssl_info.get(
            "lookup_performed"
        ) is True
    )

    if not checked:
        return

    certificate_valid = ssl_info.get("certificate_valid")
    if certificate_valid is None:
        certificate_valid = ssl_info.get("valid")

    if certificate_valid is False:
        _append_unique(
            evidence,
            seen,
            "SSL/TLS",
            "Certificate validation failed",
            ssl_info.get("error"),
            "high"
        )

    if ssl_info.get(
        "expired"
    ) is True:
        _append_unique(
            evidence,
            seen,
            "SSL/TLS",
            "Certificate expired",
            (
                ssl_info.get(
                    "valid_until"
                )
                or ssl_info.get(
                    "expiry_date"
                )
                or ssl_info.get(
                    "not_after"
                )
            ),
            "high"
        )

    days_remaining = _safe_number(
        ssl_info.get(
            "days_remaining"
        ),
        None
    )

    if (
        days_remaining is not None
        and 0 <= days_remaining < 7
    ):
        _append_unique(
            evidence,
            seen,
            "SSL/TLS",
            "Certificate expires soon",
            f"{int(days_remaining)} days remaining",
            "low"
        )

    hostname_valid = ssl_info.get("hostname_valid")
    if hostname_valid is None:
        hostname_valid = ssl_info.get("hostname_match")

    if hostname_valid is False:
        _append_unique(
            evidence,
            seen,
            "SSL/TLS",
            "Certificate hostname mismatch",
            ssl_info.get("subject"),
            "high"
        )

    issuer = ssl_info.get(
        "issuer"
    )

    if issuer:
        _append_unique(
            evidence,
            seen,
            "SSL/TLS",
            "Certificate issuer",
            issuer,
            "info"
        )

    version = (
        ssl_info.get("version")
        or ssl_info.get(
            "tls_version"
        )
    )

    if version:
        _append_unique(
            evidence,
            seen,
            "SSL/TLS",
            "TLS version",
            version,
            "info"
        )


def _collect_threat_evidence(
    evidence,
    seen,
    threat_intel
):
    """
    Collect actual threat-intelligence evidence.

    No zero/clean result is invented when lookup was not performed.
    """
    if (
        threat_intel.get("lookup_performed") is not True
        or threat_intel.get("status") != "Available"
    ):
        return

    malicious = _safe_number(
        threat_intel.get(
            "malicious_detections",
            threat_intel.get(
                "malicious"
            )
        ),
        None
    )

    suspicious = _safe_number(
        threat_intel.get(
            "suspicious_detections",
            threat_intel.get(
                "suspicious"
            )
        ),
        None
    )

    harmless = _safe_number(
        threat_intel.get(
            "harmless"
        ),
        None
    )

    if (
        malicious is not None
        and malicious > 0
    ):
        _append_unique(
            evidence,
            seen,
            "Threat Intelligence",
            "Malicious detections",
            int(malicious),
            "critical" if malicious >= 5 else "high"
        )

    if (
        suspicious is not None
        and suspicious > 0
    ):
        _append_unique(
            evidence,
            seen,
            "Threat Intelligence",
            "Suspicious detections",
            int(suspicious),
            "medium"
        )

    if (
        malicious == 0
        and suspicious == 0
        and harmless is not None
    ):
        _append_unique(
            evidence,
            seen,
            "Threat Intelligence",
            "No malicious/suspicious engine detection reported",
            {
                "malicious": 0,
                "suspicious": 0,
                "harmless": int(harmless)
            },
            "info"
        )

    reputation = threat_intel.get(
        "reputation"
    )

    if reputation is not None:
        _append_unique(
            evidence,
            seen,
            "Threat Intelligence",
            "Reputation score",
            reputation,
            "info"
        )


def _collect_engine_indicators(
    evidence,
    seen,
    indicators
):
    """
    Include risk/detection-engine indicators.
    """
    for indicator in (
        indicators
        or []
    ):
        _append_unique(
            evidence,
            seen,
            "Detection Engine",
            str(indicator),
            None,
            "medium"
        )


def _severity_counts(
    evidence
):
    """
    Count evidence by severity.
    """
    counts = {
        "critical": 0,
        "high": 0,
        "medium": 0,
        "low": 0,
        "info": 0
    }

    for item in evidence:
        severity = item.get(
            "severity",
            "info"
        )

        if severity in counts:
            counts[severity] += 1

    return counts


def _format_evidence_value(
    value
):
    """
    Human-readable compact value.
    """
    if value in (
        None,
        "",
        [],
        {}
    ):
        return None

    if isinstance(
        value,
        (list, tuple, set)
    ):
        values = [
            str(item)
            for item in list(value)[:4]
        ]

        suffix = (
            "..."
            if len(value) > 4
            else ""
        )

        return (
            ", ".join(values)
            + suffix
        )

    if isinstance(
        value,
        dict
    ):
        values = []

        for key, item in list(
            value.items()
        )[:4]:
            values.append(
                f"{key}={item}"
            )

        return ", ".join(values)

    return str(value)


def _build_explanation(
    risk_level,
    risk_score,
    probability,
    evidence,
    severity_counts,
    successful_sources
):
    """
    Build a concise evidence-grounded explanation.
    """
    parts = []

    if risk_score is not None:
        parts.append(
            f"The calculated risk score is "
            f"{risk_score}/100 and the URL is "
            f"classified as {risk_level} risk."
        )

    else:
        parts.append(
            f"The available evidence produced a "
            f"{risk_level} risk classification."
        )

    if probability is not None:
        parts.append(
            f"The trained machine-learning model "
            f"estimated a {probability:.1f}% "
            f"phishing probability."
        )

    threat_count = (
        severity_counts["critical"]
        + severity_counts["high"]
        + severity_counts["medium"]
    )

    if threat_count > 0:
        important = [
            item
            for item in evidence
            if item.get(
                "severity"
            ) in {
                "critical",
                "high",
                "medium"
            }
        ]

        descriptions = []

        for item in important[:6]:
            value = _format_evidence_value(
                item.get("value")
            )

            if value:
                descriptions.append(
                    f"{item['finding']} "
                    f"({value})"
                )

            else:
                descriptions.append(
                    item["finding"]
                )

        parts.append(
            "The strongest observed evidence includes: "
            + "; ".join(
                descriptions
            )
            + "."
        )

    else:
        parts.append(
            "No strong malicious indicator was observed "
            "from the checks that successfully completed."
        )

    if successful_sources:
        parts.append(
            "Evidence was available from "
            + ", ".join(
                successful_sources
            )
            + "."
        )

    return " ".join(parts)


def _build_recommendations(
    risk_level,
    evidence,
    threat_intel,
    ssl_info,
    domain_info
):
    """
    Build recommendations based on the actual findings.
    """
    recommendations = []

    level = str(
        risk_level
    ).strip().lower()

    if level == "high":
        recommendations.extend([
            "Do not enter credentials, OTPs, payment information, or other sensitive data on this destination.",
            "Do not download files from the URL until the destination has been independently verified.",
            "Report or escalate the URL for security review."
        ])

    elif level == "medium":
        recommendations.extend([
            "Verify the domain and sender through an independent trusted channel before interacting with the site.",
            "Avoid submitting credentials until legitimacy is confirmed.",
            "Review the suspicious indicators and OSINT evidence manually."
        ])

    elif level == "low":
        recommendations.extend([
            "Continue normal security precautions because a low score does not guarantee that a URL is safe.",
            "Verify unexpected login, payment, or sensitive-data requests independently."
        ])

    else:
        recommendations.append(
            "Review the collected evidence manually because a reliable risk classification could not be determined."
        )

    findings = {
        item.get(
            "finding"
        )
        for item in evidence
    }

    if (
        "Certificate validation failed"
        in findings
        or "Certificate expired"
        in findings
        or "Certificate hostname mismatch"
        in findings
    ):
        recommendations.append(
            "Do not trust the TLS connection until the certificate problem is independently explained."
        )

    if (
        "Very recently registered domain"
        in findings
        or "Recently registered domain"
        in findings
    ):
        recommendations.append(
            "Treat the new domain age as supporting context and verify the organization through an established official channel."
        )

    malicious = _safe_number(
        threat_intel.get(
            "malicious_detections",
            threat_intel.get(
                "malicious"
            )
        ),
        None
    )

    if (
        malicious is not None
        and malicious > 0
    ):
        recommendations.append(
            "Threat-intelligence engines reported malicious detections; prioritize blocking or escalation according to your security process."
        )

    if threat_intel.get(
        "configured"
    ) is False:
        recommendations.append(
            "Threat-intelligence lookup was not configured, so do not interpret the missing reputation result as evidence that the URL is safe."
        )

    elif (
        threat_intel.get("lookup_performed") is True
        and threat_intel.get("status") != "Available"
    ):
        recommendations.append(
            "Threat-intelligence lookup did not return an existing provider report; treat this as missing evidence, not as a clean reputation result."
        )

    ssl_checked = (
        ssl_info.get("checked") is True
        or ssl_info.get("lookup_performed") is True
    )

    if not ssl_checked:
        recommendations.append(
            "TLS evidence was unavailable; treat that as missing evidence rather than a clean result."
        )

    if domain_info.get(
        "lookup_performed"
    ) is False:
        recommendations.append(
            "Domain-registration intelligence was unavailable; review the remaining evidence before making a decision."
        )

    # Remove duplicates while preserving order.
    unique = []

    for item in recommendations:
        if item not in unique:
            unique.append(
                item
            )

    return unique


def _successful_sources(
    osint,
    domain_info,
    ssl_info,
    threat_intel,
    probability
):
    """
    Show which evidence families actually returned data.
    """
    sources = [
        "URL analysis"
    ]

    if (
        osint.get(
            "lookup_performed"
        ) is True
        or osint.get(
            "dns_lookup_performed"
        ) is True
        or osint.get(
            "resolved_ips"
        )
    ):
        sources.append(
            "DNS/IP OSINT"
        )

    if (
        domain_info.get(
            "lookup_performed"
        ) is True
        or domain_info.get(
            "registrar"
        )
        or domain_info.get(
            "domain_age_days"
        ) is not None
    ):
        sources.append(
            "RDAP/domain intelligence"
        )

    if (
        ssl_info.get(
            "checked"
        ) is True
        or ssl_info.get(
            "lookup_performed"
        ) is True
    ):
        sources.append(
            "SSL/TLS"
        )

    if (
        threat_intel.get("lookup_performed") is True
        and threat_intel.get("status") == "Available"
    ):
        sources.append(
            "threat intelligence"
        )

    if probability is not None:
        sources.append(
            "machine learning"
        )

    return sources


def generate(
    indicators,
    risk,
    ml,
    osint,
    url_features=None,
    threat_intel=None,
    ssl_info=None,
    domain_info=None
):
    """
    Generate a dynamic explanation from real investigation data.

    Important:
    - Missing/unavailable services are not fabricated.
    - Informational OSINT data is not automatically treated as malicious.
    - Risk classification remains controlled by risk_score.py.
    - ML probability is reported as one evidence source, not proof.
    """

    url_features = (
        url_features
        or {}
    )

    threat_intel = (
        threat_intel
        or {}
    )

    ssl_info = (
        ssl_info
        or {}
    )

    domain_info = (
        domain_info
        or {}
    )

    osint = (
        osint
        or {}
    )

    risk = (
        risk
        or {}
    )

    ml = (
        ml
        or {}
    )

    evidence = []
    seen = set()

    # --------------------------------------------------------
    # COLLECT ACTUAL EVIDENCE
    # --------------------------------------------------------

    _collect_url_evidence(
        evidence,
        seen,
        url_features
    )

    _collect_domain_evidence(
        evidence,
        seen,
        domain_info
    )

    _collect_dns_network_evidence(
        evidence,
        seen,
        osint
    )

    _collect_ssl_evidence(
        evidence,
        seen,
        ssl_info
    )

    _collect_threat_evidence(
        evidence,
        seen,
        threat_intel
    )

    _collect_engine_indicators(
        evidence,
        seen,
        indicators
    )

    # --------------------------------------------------------
    # ML RESULT
    # --------------------------------------------------------

    probability = (
        _normalize_probability(
            ml.get(
                "phishing_probability"
            )
        )
    )

    legitimate_probability = (
        _normalize_probability(
            ml.get(
                "legitimate_probability"
            )
        )
    )

    # --------------------------------------------------------
    # RISK
    # --------------------------------------------------------

    risk_level = (
        risk.get(
            "risk_level"
        )
        or risk.get(
            "level"
        )
        or "Unknown"
    )

    risk_score = risk.get(
        "risk_score",
        risk.get(
            "score"
        )
    )

    numeric_risk = _safe_number(
        risk_score,
        None
    )

    if numeric_risk is not None:

        if numeric_risk.is_integer():
            risk_score = int(
                numeric_risk
            )

        else:
            risk_score = round(
                numeric_risk,
                2
            )

    # --------------------------------------------------------
    # EVIDENCE SEVERITY / COVERAGE
    # --------------------------------------------------------

    severity_counts = (
        _severity_counts(
            evidence
        )
    )

    sources = (
        _successful_sources(
            osint,
            domain_info,
            ssl_info,
            threat_intel,
            probability
        )
    )

    risk_coverage = risk.get("evidence_coverage")

    if isinstance(risk_coverage, dict):
        evidence_coverage = _safe_number(
            risk_coverage.get("score"),
            None
        )
    else:
        evidence_coverage = None

    if evidence_coverage is None:
        evidence_coverage = min(
            100,
            round(
                len(sources)
                / 6
                * 100
            )
        )
    else:
        evidence_coverage = int(
            max(0, min(100, round(evidence_coverage)))
        )

    important_findings = [
        item
        for item in evidence
        if item.get(
            "severity"
        ) in {
            "critical",
            "high",
            "medium"
        }
    ]

    informational_findings = [
        item
        for item in evidence
        if item.get(
            "severity"
        ) in {
            "low",
            "info"
        }
    ]

    # --------------------------------------------------------
    # DYNAMIC EXPLANATION
    # --------------------------------------------------------

    explanation = (
        _build_explanation(
            risk_level,
            risk_score,
            probability,
            evidence,
            severity_counts,
            sources
        )
    )

    # --------------------------------------------------------
    # DYNAMIC RECOMMENDATIONS
    # --------------------------------------------------------

    recommendations = (
        _build_recommendations(
            risk_level,
            evidence,
            threat_intel,
            ssl_info,
            domain_info
        )
    )

    primary_recommendation = (
        recommendations[0]
        if recommendations
        else (
            "Review the available evidence manually."
        )
    )

    # --------------------------------------------------------
    # FINAL OUTPUT
    # --------------------------------------------------------

    return {
        "risk_level": risk_level,
        "risk_score": risk_score,
        "ml_probability": probability,
        "legitimate_probability": legitimate_probability,

        "evidence": evidence,
        "important_findings": important_findings,
        "informational_findings": informational_findings,

        "severity_summary": severity_counts,

        "evidence_sources": sources,
        "evidence_coverage": evidence_coverage,

        # Direct correlation evidence from risk_score.py.
        "risk_contributions": risk.get("contributions", []),
        "top_risk_contributors": risk.get("top_contributors", []),
        "risk_scoring_method": risk.get("scoring_method"),
        "unavailable_sources": (
            risk.get("evidence_coverage", {}).get(
                "unavailable_sources",
                []
            )
            if isinstance(
                risk.get("evidence_coverage"),
                dict
            )
            else []
        ),

        "explanation": explanation,

        # Kept for compatibility with the existing frontend.
        "recommendation": primary_recommendation,

        # New richer field for the upgraded frontend.
        "recommendations": recommendations,

        "confidence": {
            "evidence_coverage": evidence_coverage,
            "meaning": (
                "Coverage reflects how many investigation "
                "evidence families returned usable data. "
                "It is not a phishing probability."
            )
        },

        "engine": (
            "Evidence-grounded dynamic investigation engine v3"
        ),

        "notes": [
            "Machine-learning probability is supporting evidence, not proof.",
            "Informational DNS, ASN, hosting, registrar and certificate data are not automatically malicious.",
            "Unavailable external services are treated as missing evidence and are not converted into clean results.",
            "The final risk score is produced by the separate risk-correlation engine."
        ]
    }

# ============================================================
# ADVANCED SOC / XAI EXTENSION v5
# ============================================================
_generate_v3 = generate

def _v4_source_reliability(osint, domain_info, ssl_info, threat_intel, ml):
    sources = []
    def add(name, available, reliability, basis):
        sources.append({"source":name,"available":bool(available),"reliability":reliability if available else "unavailable","basis":basis})
    add("URL Analysis", True, "high", "Direct deterministic URL features")
    add("DNS/IP OSINT", bool(osint.get("lookup_performed") or osint.get("dns_lookup_performed") or osint.get("resolved_ips")), "high", "Observed DNS/network lookup data")
    add("RDAP/Domain", bool(domain_info.get("lookup_performed") or domain_info.get("registrar") or domain_info.get("domain_age_days") is not None), "high", "Registration metadata returned by domain intelligence")
    add("SSL/TLS", bool(ssl_info.get("checked") or ssl_info.get("lookup_performed")), "high", "Observed TLS handshake/certificate metadata")
    add("Threat Intelligence", bool(threat_intel.get("lookup_performed") is True and threat_intel.get("status") == "Available"), "high", "Existing provider reputation report only")
    prob = _normalize_probability((ml or {}).get("phishing_probability"))
    add("Machine Learning", prob is not None, "supporting", "Model probability is supporting evidence, not proof")
    return sources

def _v4_evidence_consistency(evidence, ml_probability, risk_level):
    weights={"critical":4,"high":3,"medium":2,"low":1,"info":0}
    signal=sum(weights.get(str(x.get("severity","info")).lower(),0) for x in evidence)
    ml_high=ml_probability is not None and ml_probability>=70
    ml_low=ml_probability is not None and ml_probability<=30
    risk_high=str(risk_level).lower() in {"high","critical"}
    conflicts=[]
    if ml_high and signal==0: conflicts.append("ML probability is high but corroborating non-ML threat indicators are weak or absent.")
    if ml_low and signal>=6: conflicts.append("ML probability is low but multiple non-ML indicators raise concern.")
    if risk_high and signal==0: conflicts.append("Overall risk is high while collected indicator severity is limited; review risk contributions and evidence coverage.")
    if conflicts: status="conflicting"
    elif signal>=6 and (ml_probability is None or ml_probability>=50): status="strong_agreement"
    elif signal>0: status="partial_agreement"
    else: status="limited_signal"
    return {"status":status,"weighted_indicator_signal":signal,"conflicts":conflicts}

def _v4_techniques(evidence):
    findings={str(x.get("finding","")) for x in evidence}
    out=[]
    def add(name,reason):
        if not any(x["technique"]==name for x in out): out.append({"technique":name,"reason":reason})
    if "Possible brand/domain mismatch detected" in findings or "Punycode hostname detected" in findings: add("Domain impersonation / lookalike infrastructure","URL characteristics may imitate a trusted identity.")
    if "URL shortener detected" in findings: add("Link obfuscation","A shortened URL can conceal the final destination from the user.")
    if "Recently registered domain" in findings or "Very recently registered domain" in findings: add("Newly registered infrastructure","Recent registration can be supporting context in phishing investigations.")
    if "@ symbol detected in URL" in findings or "High URL character entropy" in findings: add("URL obfuscation","URL structure contains characteristics that can reduce human readability.")
    if "Malicious detections" in findings: add("Known malicious reputation","Threat-intelligence providers reported malicious detections.")
    if "Certificate hostname mismatch" in findings or "Certificate validation failed" in findings: add("TLS identity anomaly","TLS identity or validation evidence does not cleanly match the destination.")
    return out

def _v4_priority_actions(risk_level, evidence, unavailable):
    level=str(risk_level).lower()
    actions=[]
    def add(priority,action,reason):
        if not any(x["action"]==action for x in actions): actions.append({"priority":priority,"action":action,"reason":reason})
    if level in {"high","critical"}: add("P1","Prevent user interaction","Do not submit credentials, OTPs, payments, or download content until independently verified.")
    elif level=="medium": add("P2","Require independent verification","Validate the destination through an established trusted channel before interaction.")
    else: add("P3","Maintain normal caution","A low score does not prove a destination is safe.")
    severe=[x for x in evidence if x.get("severity") in {"critical","high"}]
    if severe: add("P1","Escalate collected indicators","High-severity evidence should be reviewed by the defensive security workflow.")
    if unavailable: add("P2","Close evidence gaps","Unavailable sources must be treated as missing evidence, not as clean results.")
    add("P3","Preserve investigation evidence","Retain URL, DNS/RDAP/TLS, model and reputation findings for audit and analyst review.")
    return actions

def _v4_confidence(coverage, consistency, source_reliability):
    available=sum(1 for x in source_reliability if x["available"])
    total=max(1,len(source_reliability))
    source_pct=round(available/total*100)
    cov=_safe_number(coverage,0) or 0
    penalty=20 if consistency.get("status")=="conflicting" else 0
    score=max(0,min(100,round(cov*.65+source_pct*.35-penalty)))
    if score>=80: label="High"
    elif score>=55: label="Moderate"
    else: label="Limited"
    return {"score":score,"label":label,"evidence_coverage":int(cov),"available_source_ratio":f"{available}/{total}","note":"Confidence describes evidence completeness/consistency, not probability that the URL is phishing."}

def generate(indicators, risk, ml, osint, url_features=None, threat_intel=None, ssl_info=None, domain_info=None):
    base=_generate_v3(indicators,risk,ml,osint,url_features,threat_intel,ssl_info,domain_info)
    threat_intel=threat_intel or {}; ssl_info=ssl_info or {}; domain_info=domain_info or {}; osint=osint or {}; ml=ml or {}
    evidence=base.get("evidence",[]); probability=base.get("ml_probability"); risk_level=base.get("risk_level","Unknown")
    reliability=_v4_source_reliability(osint,domain_info,ssl_info,threat_intel,ml)
    consistency=_v4_evidence_consistency(evidence,probability,risk_level)
    unavailable=base.get("unavailable_sources") or [x["source"] for x in reliability if not x["available"]]
    confidence=_v4_confidence(base.get("evidence_coverage",0),consistency,reliability)
    techniques=_v4_techniques(evidence)
    actions=_v4_priority_actions(risk_level,evidence,unavailable)
    base.update({
        "engine":"Evidence-grounded SOC/XAI phishing investigation engine v5",
        "analysis_profile":"AI + OSINT + ML + threat-intelligence evidence correlation",
        "source_reliability":reliability,
        "evidence_consistency":consistency,
        "phishing_techniques":techniques,
        "analyst_confidence":confidence,
        "prioritized_soc_actions":actions,
        "investigation_summary":{
            "risk_level":risk_level,
            "risk_score":base.get("risk_score"),
            "ml_phishing_probability":probability,
            "important_findings":len(base.get("important_findings",[])),
            "informational_findings":len(base.get("informational_findings",[])),
            "evidence_sources":base.get("evidence_sources",[]),
            "unavailable_sources":unavailable,
            "consistency":consistency.get("status"),
            "confidence":confidence.get("label")
        },
        "false_positive_guardrails":[
            "No single URL, domain-age, hosting, TLS, or ML feature is treated as proof of phishing.",
            "Missing external intelligence is represented as unavailable rather than clean.",
            "Informational infrastructure metadata is separated from malicious indicators.",
            "Conflicting ML and OSINT evidence is surfaced for analyst review instead of hidden."
        ]
    })
    base["confidence"]={**base.get("confidence",{}),"analyst_score":confidence["score"],"analyst_label":confidence["label"],"consistency":consistency["status"]}
    return base


# ============================================================
# CORRELATION / XAI COMPATIBILITY EXTENSION v5.1
# ============================================================
_generate_v5 = generate

def _v51_list(value):
    if value is None:
        return []
    if isinstance(value,list):
        return value
    if isinstance(value,(tuple,set)):
        return list(value)
    return [value]

def _v51_correlation_view(correlation):
    if not isinstance(correlation,dict):
        return {"available":False,"supporting_evidence":[],"conflicting_evidence":[],"evidence_gaps":[],"source_coverage":None,"confidence":None,"fingerprint":None}
    return {
        "available":True,
        "supporting_evidence":_v51_list(correlation.get("supporting_evidence") or correlation.get("supporting")),
        "conflicting_evidence":_v51_list(correlation.get("conflicting_evidence") or correlation.get("conflicts")),
        "evidence_gaps":_v51_list(correlation.get("evidence_gaps") or correlation.get("gaps")),
        "source_coverage":correlation.get("source_coverage") or correlation.get("coverage"),
        "confidence":correlation.get("confidence"),
        "fingerprint":correlation.get("fingerprint") or correlation.get("evidence_fingerprint"),
        "assessment":correlation.get("final_assessment") or correlation.get("assessment")
    }

def _v51_xai_view(xai):
    if not isinstance(xai,dict):
        return {"available":False,"top_features":[],"method":None,"quality":None}
    return {
        "available":True,
        "top_features":_v51_list(xai.get("top_features") or xai.get("contributions") or xai.get("feature_contributions"))[:10],
        "method":xai.get("method") or xai.get("explanation_method"),
        "quality":xai.get("quality") or xai.get("explanation_quality"),
        "model_fingerprint":xai.get("model_fingerprint") or xai.get("fingerprint")
    }

def enrich_with_context(result, correlation=None, xai=None, case=None):
    """Attach optional correlation/XAI/case context without changing generate()."""
    if not isinstance(result,dict):
        raise TypeError("result must be a dictionary returned by generate()")
    out=dict(result)
    corr=_v51_correlation_view(correlation)
    xv=_v51_xai_view(xai)
    out["correlation"]=corr
    out["xai"]=xv
    if isinstance(case,dict):
        out["case_context"]={
            "case_id":case.get("case_id") or case.get("id"),
            "status":case.get("status"),
            "created_at":case.get("created_at"),
            "updated_at":case.get("updated_at")
        }
    gaps=list(out.get("unavailable_sources") or [])
    for item in corr.get("evidence_gaps") or []:
        label=item.get("source") if isinstance(item,dict) else str(item)
        if label and label not in gaps:
            gaps.append(label)
    out["evidence_gaps"]=gaps
    out["engine"]="Evidence-grounded SOC/XAI phishing investigation engine v5.1"
    out["schema_version"]="5.1"
    out["integration"]={
        "correlation_available":corr["available"],
        "xai_available":xv["available"],
        "case_context_available":isinstance(case,dict)
    }
    return out

def capabilities():
    return {
        "engine":"ai_explanation",
        "version":"5.1",
        "public_api":["generate","enrich_with_context","capabilities"],
        "generate_signature":"generate(indicators,risk,ml,osint,url_features=None,threat_intel=None,ssl_info=None,domain_info=None)",
        "features":[
            "evidence-grounded explanations",
            "source reliability",
            "evidence consistency/conflict detection",
            "analyst confidence separated from phishing probability",
            "phishing-technique context",
            "prioritized defensive SOC actions",
            "false-positive guardrails",
            "optional evidence-correlation integration",
            "optional XAI integration",
            "optional case context"
        ],
        "safety":"Passive/defensive explanation only; unavailable evidence is never fabricated as clean."
    }

# ============================================================
# CyberLab AI v6: cross-room evidence-grounded SOC reasoning
# ============================================================
import hashlib as _hashlib
import json as _json
from datetime import datetime as _datetime, timezone as _timezone

_ROOM_TECHNIQUES = {
    'phishing': [('T1566', 'Phishing')],
    'credentials': [('T1110', 'Brute Force')],
    'ransomware': [('T1486', 'Data Encrypted for Impact')],
    'propagation': [('T1021', 'Remote Services')],
    'malware': [('T1059', 'Command and Scripting Interpreter')],
    'data-exposure': [('T1530', 'Data from Cloud Storage Object')],
}

def analyze_defensive_finding(finding, analyst_context=None):
    """Evidence-only analyst enrichment. No LLM, live lookup, or ML is implied.

    Accepts the output of an advanced room engine; preserves its scoring.
    Techniques are hypotheses for investigation, not confirmed detections.
    """
    if not isinstance(finding, dict):
        raise TypeError('finding must be a dictionary')
    context = analyst_context if isinstance(analyst_context, dict) else {}
    room = str(finding.get('room') or 'unknown')
    raw = finding.get('evidence') or finding.get('signals') or []
    evidence = []
    for index, item in enumerate(raw[:100]):
        if isinstance(item, dict):
            label = str(item.get('name') or item.get('signal') or item.get('finding') or item.get('description') or 'indicator')[:300]
            weight = item.get('weight')
            source = str(item.get('source') or 'room_engine')
        else:
            label = str(item)[:300]
            weight = None
            source = 'room_engine'
        evidence.append({'id': f'E{index+1:03d}', 'finding': label, 'source': source, 'weight': weight})
    gaps = list(finding.get('evidence_gaps') or [])
    if not evidence:
        gaps.append('No actionable indicators were supplied or detected')
    ml = finding.get('ml_inference') or {}
    if ml.get('status') != 'available':
        gaps.append('Trained room-specific ML prediction unavailable')
    if not context.get('independent_validation'):
        gaps.append('No independent corroboration supplied')
    gaps = list(dict.fromkeys(str(g) for g in gaps))
    score = finding.get('risk_score')
    risk = score if isinstance(score, (int, float)) and not isinstance(score, bool) else None
    coverage = finding.get('evidence_confidence')
    confidence = coverage if isinstance(coverage, (int, float)) and not isinstance(coverage, bool) else None
    model_predictions = ml.get('class_probabilities') if ml.get('status') == 'available' else None
    conflicts = []
    if risk is not None and risk >= 70 and not evidence:
        conflicts.append('High risk score without exposed supporting indicators')
    if model_predictions and len(model_predictions) >= 2:
        conflicts.append('ML output requires independent corroboration before incident confirmation')
    actions = list(dict.fromkeys(str(a) for a in (finding.get('defensive_actions') or finding.get('recommendations') or [])))[:12]
    if not actions:
        actions = ['Collect additional defensive telemetry and review manually']
    techniques = [{'id': tid, 'name': name, 'status': 'investigation_hypothesis',
                   'caution': 'Room context alone does not confirm this ATT&CK technique'}
                  for tid, name in _ROOM_TECHNIQUES.get(room, [])]
    if room in {'xss', 'sqli', 'password', 'social', 'brand-guard'}:
        techniques = []
    narrative = (f'{room} analysis returned {len(evidence)} recorded indicator(s). '
                 + (f'The rule-based risk score is {risk}/100. ' if risk is not None else 'Risk was not quantified. ')
                 + ('A compatible trained model returned a prediction. ' if ml.get('status') == 'available'
                    else 'No trained model prediction is available. ')
                 + 'Findings are triage evidence, not proof of compromise.')
    fingerprint_payload = {'room': room, 'evidence': evidence, 'risk_score': risk, 'ml': ml.get('status')}
    fingerprint = _hashlib.sha256(_json.dumps(fingerprint_payload, sort_keys=True, default=str).encode()).hexdigest()
    return {
        'schema_version': '6.0', 'engine': 'CyberLab evidence-grounded SOC reasoning',
        'reasoning_mode': 'deterministic_evidence_correlation',
        'generative_ai_used': False,
        'room': room, 'assessment': narrative, 'risk_score': risk,
        'evidence_confidence': confidence,
        'confidence_note': 'Evidence completeness is not a calibrated probability of maliciousness.',
        'evidence': evidence, 'evidence_gaps': gaps, 'conflicts': conflicts,
        'ml': {'status': ml.get('status', 'unavailable'), 'class_probabilities': model_predictions},
        'attack_technique_hypotheses': techniques,
        'prioritized_actions': [{'priority': i+1, 'action': a} for i, a in enumerate(actions)],
        'review_required': True, 'evidence_sha256': fingerprint,
        'generated_at': _datetime.now(_timezone.utc).isoformat(),
        'limitations': ['No live telemetry or external reputation lookup is performed by this function',
                        'Model predictions require independently validated trained artifacts',
                        'ATT&CK mappings are hypotheses, not confirmed attacker behavior']
    }

_capabilities_v51 = capabilities
def capabilities():
    out = _capabilities_v51()
    out['version'] = '6.0'
    out['public_api'] = list(dict.fromkeys(out['public_api'] + ['analyze_defensive_finding']))
    out['features'] += ['cross-room SOC triage', 'SHA-256 evidence fingerprint',
                        'ATT&CK hypothesis guardrails', 'explicit ML availability and evidence gaps']
    return out
