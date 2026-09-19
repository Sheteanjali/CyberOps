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
