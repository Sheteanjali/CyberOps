# ============================================================

# File Name: risk_score.py

# Project: AI-Powered Cybersecurity Simulator with

#          OSINT-Based Phishing Detection

# Description:

# Correlates real URL, DNS/IP OSINT, domain/RDAP, SSL/TLS,

# threat-intelligence and ML evidence into a dynamic phishing

# risk score. Missing/unavailable evidence is not treated as

# clean evidence and is not converted into fake zero detections.

# ============================================================





def _number(value, default=None):

    try:

        if value is None:

            return default



        return float(value)



    except (TypeError, ValueError):

        return default





def _integer(value, default=0):

    number = _number(value)



    if number is None:

        return default



    return int(number)





def _truthy_feature(features, *names):

    for name in names:

        if features.get(name) is True:

            return True



    return False





def _normalize_ml_probability(value):

    """

    Accept either 0..1 or 0..100 without silently destroying

    percentage-form probabilities.

    """

    number = _number(value, 0.0)



    if number > 1.0:

        number = number / 100.0



    return max(

        0.0,

        min(

            1.0,

            number

        )

    )





def _severity(points):

    if points >= 20:

        return "High"



    if points >= 8:

        return "Medium"



    if points > 0:

        return "Low"



    return "Info"





def calculate(

    url_features,

    ml_probability,

    osint,

    domain_info=None,

    ssl_info=None,

    threat_intel=None

):

    url_features = url_features or {}

    osint = osint or {}

    domain_info = domain_info or {}

    ssl_info = ssl_info or {}

    threat_intel = threat_intel or {}



    # main.py may pass the complete URL analyzer result rather

    # than only its nested "features" dictionary.

    if isinstance(

        url_features.get("features"),

        dict

    ):

        features = url_features["features"]

    else:

        features = url_features



    raw_score = 0.0

    indicators = []

    contributions = []



    def add_score(

        source,

        indicator,

        points,

        evidence=None

    ):

        nonlocal raw_score



        points = float(points)



        if points <= 0:

            return



        raw_score += points

        indicators.append(indicator)



        contributions.append({

            "source": source,

            "indicator": indicator,

            "points": round(points, 2),

            "severity": _severity(points),

            "evidence": evidence

        })



    # ========================================================

    # 1. URL STRUCTURE

    # ========================================================



    url_boolean_signals = [

        (

            ("is_ip_host", "has_ip"),

            16,

            "IP address used instead of a normal domain"

        ),

        (

            ("has_punycode",),

            18,

            "Punycode / IDN representation detected"

        ),

        (

            ("has_shortener",),

            10,

            "URL shortening service detected"

        ),

        (

            ("has_userinfo",),

            15,

            "User-info section detected in URL"

        ),

        (

            ("many_subdomains",),

            8,

            "Multiple subdomains detected"

        ),

        (

            ("double_slash_path",),

            5,

            "Double slash detected inside URL path"

        )

    ]



    for names, points, message in url_boolean_signals:

        if _truthy_feature(

            features,

            *names

        ):

            add_score(

                "URL Analysis",

                message,

                points

            )



    uses_https = features.get(

        "uses_https"

    )



    if uses_https is None:

        uses_https = features.get(

            "has_https"

        )



    if uses_https is False:

        add_score(

            "URL Analysis",

            "HTTPS is not used",

            8

        )



    suspicious_count = _integer(

        features.get(

            "suspicious_keyword_count"

        ),

        0

    )



    if suspicious_count <= 0 and features.get(

        "has_suspicious_keyword"

    ) is True:

        suspicious_count = 1



    if suspicious_count > 0:

        points = min(

            18,

            suspicious_count * 4

        )



        add_score(

            "URL Analysis",

            (

                f"{suspicious_count} suspicious "

                "keyword(s) detected"

            ),

            points,

            suspicious_count

        )



    mismatch_count = _integer(

        features.get(

            "brand_mismatch_count"

        ),

        0

    )



    if mismatch_count <= 0 and features.get(

        "has_brand_mismatch"

    ) is True:

        mismatch_count = 1



    if mismatch_count > 0:

        add_score(

            "URL Analysis",

            "Possible brand/domain mismatch detected",

            min(

                12,

                mismatch_count * 8

            ),

            mismatch_count

        )



    url_length = _integer(

        features.get("url_length"),

        0

    )



    if url_length >= 100:

        add_score(

            "URL Analysis",

            "Unusually long URL",

            7,

            url_length

        )



    hyphen_count = _integer(

        features.get("hyphen_count"),

        0

    )



    if hyphen_count >= 4:

        add_score(

            "URL Analysis",

            "Large number of hyphens detected",

            5,

            hyphen_count

        )



    at_count = _integer(

        features.get("at_count"),

        0

    )



    if at_count > 0:

        add_score(

            "URL Analysis",

            "@ symbol detected in URL",

            8,

            at_count

        )



    # ========================================================

    # 2. DNS / IP OSINT

    # ========================================================



    osint_performed = (

        osint.get("lookup_performed") is True

        or osint.get("dns_lookup_performed") is True

    )



    resolved_ips = osint.get(

        "resolved_ips",

        []

    ) or []



    # Only score failed resolution if an actual lookup occurred.

    if osint_performed and not resolved_ips:

        add_score(

            "DNS / OSINT",

            "Host did not resolve to an IP address",

            5

        )



    ip_details = osint.get(

        "ip_details",

        []

    ) or []



    for item in ip_details:

        if not isinstance(item, dict):

            continue



        scope = item.get("scope")



        if scope in {

            "private",

            "loopback",

            "reserved",

            "link-local",

            "unspecified"

        }:

            add_score(

                "IP Analysis",

                (

                    "Host resolved to a "

                    f"{scope} IP address"

                ),

                10,

                item.get("ip")

            )

            break



    # ========================================================

    # 3. DOMAIN / RDAP

    # ========================================================



    domain_lookup = (

        domain_info.get("lookup_performed")

        is True

    )



    age = _number(

        domain_info.get(

            "domain_age_days"

        )

    )



    if domain_lookup and age is not None:

        if age < 7:

            add_score(

                "Domain OSINT",

                (

                    "Domain is extremely new "

                    f"({int(age)} days old)"

                ),

                20,

                age

            )



        elif age < 30:

            add_score(

                "Domain OSINT",

                (

                    "Recently registered domain "

                    f"({int(age)} days old)"

                ),

                14,

                age

            )



        elif age < 90:

            add_score(

                "Domain OSINT",

                (

                    "Relatively new domain "

                    f"({int(age)} days old)"

                ),

                7,

                age

            )



    if (

        domain_lookup

        and domain_info.get("expired") is True

    ):

        add_score(

            "Domain OSINT",

            "Domain registration appears expired",

            18

        )



    days_until_expiration = _number(

        domain_info.get(

            "days_until_expiration"

        )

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

            days_until_expiration

        )



    # DNSSEC absence is intentionally not scored as malicious.

    # Many legitimate domains do not deploy DNSSEC.



    # ========================================================

    # 4. SSL / TLS

    # ========================================================



    ssl_checked = (

        ssl_info.get("checked") is True

        or ssl_info.get("lookup_performed") is True

    )



    if ssl_checked:

        certificate_valid = ssl_info.get(

            "certificate_valid"

        )



        if certificate_valid is None:

            certificate_valid = ssl_info.get(

                "valid"

            )



        if certificate_valid is False:

            add_score(

                "SSL/TLS",

                "SSL/TLS certificate validation failed",

                12

            )



        hostname_valid = ssl_info.get(

            "hostname_valid"

        )



        if hostname_valid is None:

            hostname_valid = ssl_info.get(

                "hostname_match"

            )



        if hostname_valid is False:

            add_score(

                "SSL/TLS",

                "Certificate hostname does not match target host",

                16

            )



        if ssl_info.get(

            "not_yet_valid"

        ) is True:

            add_score(

                "SSL/TLS",

                "Certificate validity period has not started",

                12

            )



        if ssl_info.get(

            "expired"

        ) is True:

            add_score(

                "SSL/TLS",

                "SSL/TLS certificate is expired",

                12

            )



        days_remaining = _number(

            ssl_info.get(

                "days_remaining"

            )

        )



        if (

            days_remaining is not None

            and 0 <= days_remaining < 7

        ):

            add_score(

                "SSL/TLS",

                "SSL/TLS certificate is close to expiry",

                3,

                days_remaining

            )



        tls_version = str(

            ssl_info.get(

                "tls_version"

            )

            or ""

        )



        if tls_version in {

            "TLSv1",

            "TLSv1.1"

        }:

            add_score(

                "SSL/TLS",

                (

                    "Legacy TLS protocol negotiated: "

                    + tls_version

                ),

                6,

                tls_version

            )



    # ========================================================

    # 5. THREAT INTELLIGENCE

    # ========================================================



    ti_performed = (

        threat_intel.get(

            "lookup_performed"

        ) is True

        and threat_intel.get(

            "status"

        ) == "Available"

    )



    malicious = threat_intel.get(

        "malicious_detections"

    )



    if malicious is None:

        malicious = threat_intel.get(

            "malicious"

        )



    suspicious = threat_intel.get(

        "suspicious_detections"

    )



    if suspicious is None:

        suspicious = threat_intel.get(

            "suspicious"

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



    if malicious is not None:

        if malicious >= 5:

            add_score(

                "Threat Intelligence",

                (

                    f"{int(malicious)} security engines "

                    "reported the URL as malicious"

                ),

                35,

                malicious

            )



        elif malicious > 0:

            add_score(

                "Threat Intelligence",

                (

                    f"{int(malicious)} security engine(s) "

                    "reported the URL as malicious"

                ),

                25,

                malicious

            )



    if (

        suspicious is not None

        and suspicious > 0

    ):

        add_score(

            "Threat Intelligence",

            (

                f"{int(suspicious)} security engine(s) "

                "reported the URL as suspicious"

            ),

            10,

            suspicious

        )



    reputation = (

        _number(

            threat_intel.get(

                "reputation"

            )

        )

        if ti_performed

        else None

    )



    if (

        reputation is not None

        and reputation < 0

    ):

        add_score(

            "Threat Intelligence",

            "Negative community reputation observed",

            min(

                8,

                max(

                    2,

                    abs(reputation)

                )

            ),

            reputation

        )



    # ========================================================

    # 6. MACHINE LEARNING

    # ========================================================



    ml_probability = _normalize_ml_probability(

        ml_probability

    )



    evidence_score = min(

        100.0,

        raw_score

    )



    # Hybrid correlation:

    # evidence remains dominant because it is explainable and

    # includes real live observations; ML supports the decision.

    final_score = (

        0.60 * evidence_score

        + 0.40 * (

            ml_probability * 100

        )

    )



    score = int(

        round(

            max(

                0,

                min(

                    100,

                    final_score

                )

            )

        )

    )



    # ========================================================

    # 7. FINAL CLASSIFICATION

    # ========================================================



    if score >= 70:

        level = "High"

        verdict = (

            "High-risk phishing indicators detected"

        )



    elif score >= 40:

        level = "Medium"

        verdict = (

            "Suspicious indicators require verification"

        )



    else:

        level = "Low"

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

        "machine_learning": True

    }



    available_count = sum(

        1

        for value in coverage_checks.values()

        if value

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



    # Highest contributors are useful to AI explanation and UI.

    ranked_contributions = sorted(

        contributions,

        key=lambda item: item["points"],

        reverse=True

    )



    return {

        "risk_score": score,

        "risk_level": level,

        "verdict": verdict,



        "ml_probability": round(

            ml_probability * 100,

            2

        ),



        "evidence_score": round(

            evidence_score,

            2

        ),



        "raw_evidence_points": round(

            raw_score,

            2

        ),



        "indicators": indicators,

        "contributions": contributions,

        "top_contributors":

            ranked_contributions[:8],



        "total_indicators":

            len(indicators),



        "evidence_coverage": {

            "score": coverage_score,

            "checks": coverage_checks,

            "unavailable_sources":

                unavailable_sources,

            "meaning": (

                "Coverage describes which evidence sources were "

                "available. It is not the phishing probability."

            )

        },



        "threat_intelligence_used":

            ti_performed,



        "scoring_method": (

            "Dynamic hybrid risk correlation: "

            "60% explainable evidence + "

            "40% trained ML phishing probability"

        ),



        "notes": [

            (

                "Unavailable threat-intelligence data does not "

                "count as zero detections or clean evidence."

            ),

            (

                "DNSSEC absence alone is not treated as malicious."

            ),

            (

                "HTTPS or a valid certificate alone does not prove "

                "that a URL is legitimate."

            ),

            (

                "The final score is a defensive investigation aid, "

                "not proof that a site is malicious."

            )

        ]

    }



# ============================================================

# ADVANCED RISK INTELLIGENCE INTERFACE - v3.0

# ============================================================

ENGINE_VERSION="3.0.0"

def correlation_view(result):

    """Normalize calculate() output for evidence correlation and reporting."""

    result=result or {}

    contributions=[]

    for index,item in enumerate(result.get("contributions") or [],1):

        if not isinstance(item,dict):continue

        row=dict(item);row.setdefault("evidence_id",f"RISK-{index:03d}");contributions.append(row)

    coverage=result.get("evidence_coverage") or {}

    return {"engine":"risk_score","engine_version":ENGINE_VERSION,"risk_score":result.get("risk_score"),"risk_level":result.get("risk_level"),"verdict":result.get("verdict"),"ml_probability":result.get("ml_probability"),"evidence_score":result.get("evidence_score"),"contributions":contributions,"top_contributors":result.get("top_contributors") or [],"coverage":coverage,"scoring_method":result.get("scoring_method"),"notes":result.get("notes") or []}

def capabilities():

    return {"engine_version":ENGINE_VERSION,"hybrid_scoring":True,"evidence_weight":0.60,"ml_weight":0.40,"missing_evidence_is_clean":False,"correlation_ready":True}
