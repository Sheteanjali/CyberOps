
"""
CyberLab AI - Advanced URL Analyzer
File: backend/url_analyzer.py
Version: 5.0.0

Offline lexical and structural URL analysis.

Compatibility:
- Preserves extract_features(raw_url)
- Preserves original 32 ML feature names
- Preserves original feature calculations
- Preserves original output keys
- Adds explainable advanced analysis

No HTTP requests, DNS queries, URL visits,
or external scanning are performed.

Dependency:
    pip install tldextract
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
import unicodedata

from collections import Counter
from datetime import datetime, timezone
from urllib.parse import (
    parse_qs,
    unquote,
    urlparse,
)

import tldextract


VERSION = "5.0.0"

TLD_EXTRACT = tldextract.TLDExtract(
    suffix_list_urls=()
)

MAX_URL_LENGTH = 2048

SUSPICIOUS_WORDS = {
    "login", "signin", "verify", "verification",
    "secure", "account", "update", "confirm",
    "wallet", "bank", "password", "recover",
    "unlock", "billing", "invoice", "urgent",
    "suspended", "support", "authentication",
    "webscr", "security", "credential",
    "authorize", "activation", "validate",
    "payment", "reset", "limited", "alert"
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "rebrand.ly",
    "tiny.cc"
}

BRANDS = {
    "paypal", "google", "microsoft", "apple",
    "amazon", "facebook", "instagram", "netflix",
    "github", "linkedin", "dropbox", "outlook",
    "office365", "whatsapp", "telegram"
}

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1",
    ".js", ".vbs", ".jar", ".msi", ".dll",
    ".hta", ".iso"
}

REDIRECT_PARAMETERS = {
    "url", "redirect", "redirect_url",
    "redirect_uri", "next", "target",
    "destination", "dest", "continue",
    "return", "returnurl", "return_url"
}

CREDENTIAL_PARAMETERS = {
    "password", "passwd", "pwd", "token",
    "access_token", "refresh_token",
    "api_key", "apikey", "secret",
    "session", "sessionid", "otp",
    "authorization", "auth"
}

TRACKING_PARAMETERS = {
    "utm_source", "utm_medium", "utm_campaign",
    "utm_term", "utm_content", "gclid",
    "fbclid", "msclkid"
}

SUSPICIOUS_TLD_HINTS = {
    "zip", "mov", "click", "top", "xyz",
    "work", "support", "country", "stream"
}

COMMON_PORTS = {80, 443}

ML_FEATURES = [
    "url_length",
    "host_length",
    "path_length",
    "query_length",
    "dot_count",
    "hyphen_count",
    "at_count",
    "percent_count",
    "equals_count",
    "digit_count",
    "subdomain_count",
    "uses_https",
    "is_ip_host",
    "has_punycode",
    "has_shortener",
    "has_userinfo",
    "suspicious_keyword_count",
    "brand_mismatch_count",
    "double_slash_path",
    "many_subdomains",
    "host_entropy",
    "url_entropy",
    "path_depth",
    "query_parameter_count",
    "encoded_character_count",
    "digit_ratio",
    "longest_hostname_label",
    "custom_port",
    "redirect_parameter_count",
    "suspicious_extension_count",
    "fragment_present",
    "hostname_label_count",
]


# ============================================================
# ORIGINAL COMPATIBILITY HELPERS
# ============================================================

def _entropy(value: str) -> float:
    if not value:
        return 0.0

    probabilities = [
        value.count(char) / len(value)
        for char in set(value)
    ]

    entropy = -sum(
        p * math.log2(p)
        for p in probabilities
    )

    return round(entropy, 3)


def _registered_domain(host: str) -> str:
    try:
        ipaddress.ip_address(host)
        return host
    except ValueError:
        pass

    result = TLD_EXTRACT(host)

    if not result.domain:
        return host

    if result.suffix:
        return f"{result.domain}.{result.suffix}"

    return result.domain


def _subdomain_count(host: str) -> int:
    try:
        ipaddress.ip_address(host)
        return 0
    except ValueError:
        pass

    result = TLD_EXTRACT(host)

    if not result.subdomain:
        return 0

    return len([
        item
        for item in result.subdomain.split(".")
        if item
    ])


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _brand_analysis(host, registered_domain):
    hits = []

    registered_name = (
        registered_domain.split(".")[0].lower()
    )

    host_lower = host.lower()

    for brand in BRANDS:
        if brand not in host_lower:
            continue

        if registered_name == brand:
            continue

        hits.append(brand)

    return sorted(set(hits))


def _keyword_analysis(url):
    lower = url.lower()

    return sorted({
        word
        for word in SUSPICIOUS_WORDS
        if word in lower
    })


def _redirect_analysis(query):
    found = []

    params = parse_qs(
        query,
        keep_blank_values=True
    )

    for key in params:
        if key.lower() in REDIRECT_PARAMETERS:
            found.append(key)

    return sorted(set(found))


def _suspicious_extension(path):
    lower_path = path.lower()

    return sorted([
        ext
        for ext in SUSPICIOUS_EXTENSIONS
        if lower_path.endswith(ext)
    ])


# ============================================================
# ADVANCED ANALYSIS HELPERS
# ============================================================

def _utc_now():
    return datetime.now(
        timezone.utc
    ).isoformat()


def _sha256(value):
    return hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()


def _safe_display_url(parsed):
    """
    Remove query values and embedded credentials
    from the human-readable investigation view.
    """

    host = parsed.hostname or ""

    try:
        port = parsed.port
    except ValueError:
        port = None

    authority = host

    if ":" in host and not host.startswith("["):
        authority = f"[{host}]"

    if port is not None:
        authority += f":{port}"

    return (
        f"{parsed.scheme}://{authority}"
        f"{parsed.path or '/'}"
        + ("?[redacted]" if parsed.query else "")
        + ("#[redacted]" if parsed.fragment else "")
    )


def _unicode_scripts(value):
    scripts = set()

    for character in value:
        if not character.isalpha():
            continue

        name = unicodedata.name(
            character,
            ""
        )

        if "LATIN" in name:
            scripts.add("Latin")
        elif "CYRILLIC" in name:
            scripts.add("Cyrillic")
        elif "GREEK" in name:
            scripts.add("Greek")
        elif "ARABIC" in name:
            scripts.add("Arabic")
        elif "HEBREW" in name:
            scripts.add("Hebrew")
        elif "DEVANAGARI" in name:
            scripts.add("Devanagari")
        elif "CJK" in name:
            scripts.add("CJK")
        else:
            scripts.add("Other")

    return sorted(scripts)


def _decode_idn(host):
    try:
        return host.encode(
            "ascii"
        ).decode("idna")
    except (UnicodeError, ValueError):
        return host


def _has_mixed_scripts(host):
    decoded = _decode_idn(host)

    scripts = _unicode_scripts(decoded)

    return (
        len(scripts) > 1,
        scripts
    )


def _host_labels(host):
    return [
        label
        for label in host.split(".")
        if label
    ]


def _extract_tld(host):
    if _is_ip(host):
        return ""

    return TLD_EXTRACT(host).suffix.lower()


def _percent_encoding_analysis(raw):
    encoded = re.findall(
        r"%[0-9A-Fa-f]{2}",
        raw
    )

    decoded = unquote(raw)

    double_encoded = bool(
        re.search(
            r"%25[0-9A-Fa-f]{2}",
            raw,
            re.IGNORECASE
        )
    )

    encoded_separators = bool(
        re.search(
            r"%(?:2f|5c|3f|23|40)",
            raw,
            re.IGNORECASE
        )
    )

    return {
        "encoded_sequences": len(encoded),
        "double_encoded": double_encoded,
        "encoded_url_delimiters": encoded_separators,
        "decoded_length": len(decoded)
    }


def _query_security_analysis(query):
    parameters = parse_qs(
        query,
        keep_blank_values=True
    )

    names = {
        key.lower()
        for key in parameters
    }

    credential_names = sorted(
        names.intersection(
            CREDENTIAL_PARAMETERS
        )
    )

    tracking_names = sorted(
        names.intersection(
            TRACKING_PARAMETERS
        )
    )

    redirect_names = sorted(
        names.intersection(
            REDIRECT_PARAMETERS
        )
    )

    return {
        "parameter_count": len(parameters),
        "credential_parameter_names": credential_names,
        "tracking_parameter_names": tracking_names,
        "redirect_parameter_names": redirect_names,
        "contains_potential_secrets": bool(
            credential_names
        )
    }


def _path_analysis(path):
    segments = [
        segment
        for segment in path.split("/")
        if segment
    ]

    decoded_path = unquote(path)

    return {
        "depth": len(segments),
        "repeated_slashes": "//" in path,
        "dot_segments": any(
            segment in {".", ".."}
            for segment in segments
        ),
        "encoded_path_separator": bool(
            re.search(
                r"%(?:2f|5c)",
                path,
                re.IGNORECASE
            )
        ),
        "decoded_dot_segments": (
            "/../" in decoded_path
            or decoded_path.endswith("/..")
        )
    }


def _domain_analysis(host, registered_domain):
    is_ip = _is_ip(host)

    suffix = _extract_tld(host)

    if is_ip:
        ip = ipaddress.ip_address(host)

        ip_info = {
            "version": ip.version,
            "is_private": ip.is_private,
            "is_global": ip.is_global,
            "is_loopback": ip.is_loopback,
            "is_link_local": ip.is_link_local,
            "is_reserved": ip.is_reserved
        }

    else:
        ip_info = None

    mixed_scripts, scripts = _has_mixed_scripts(
        host
    )

    return {
        "host": host,
        "registered_domain": registered_domain,
        "public_suffix": suffix,
        "is_ip": is_ip,
        "ip_information": ip_info,
        "unicode_host": _decode_idn(host),
        "mixed_scripts": mixed_scripts,
        "unicode_scripts": scripts,
        "punycode": "xn--" in host,
        "hostname_labels": _host_labels(host),
        "subdomain_count": _subdomain_count(host),
        "suspicious_tld_hint": (
            suffix in SUSPICIOUS_TLD_HINTS
        )
    }


def _make_signal(
    code,
    finding,
    severity,
    evidence=None,
    explanation=None
):
    return {
        "code": code,
        "finding": finding,
        "severity": severity,
        "evidence": evidence,
        "explanation": explanation
    }


def _advanced_signals(
    features,
    domain_data,
    encoding_data,
    query_data,
    path_data
):
    signals = []

    if domain_data["mixed_scripts"]:
        signals.append(
            _make_signal(
                "URL-001",
                "Mixed Unicode scripts in hostname",
                "high",
                domain_data["unicode_scripts"],
                "May indicate an internationalized-domain lookalike."
            )
        )

    if domain_data["punycode"]:
        signals.append(
            _make_signal(
                "URL-002",
                "Punycode hostname",
                "medium",
                domain_data["unicode_host"],
                "IDN encoding requires visual verification."
            )
        )

    if features["has_userinfo"]:
        signals.append(
            _make_signal(
                "URL-003",
                "Embedded URL user information",
                "high",
                True,
                "Userinfo may obscure the actual destination."
            )
        )

    if encoding_data["double_encoded"]:
        signals.append(
            _make_signal(
                "URL-004",
                "Double-encoded URL content",
                "medium",
                True,
                "Multiple encoding layers can obscure URL components."
            )
        )

    if encoding_data["encoded_url_delimiters"]:
        signals.append(
            _make_signal(
                "URL-005",
                "Encoded URL delimiters",
                "medium",
                True,
                "Encoded delimiters can complicate inspection."
            )
        )

    if query_data["contains_potential_secrets"]:
        signals.append(
            _make_signal(
                "URL-006",
                "Potential credential-bearing query parameters",
                "medium",
                query_data["credential_parameter_names"],
                "Query strings can expose sensitive values."
            )
        )

    if query_data["redirect_parameter_names"]:
        signals.append(
            _make_signal(
                "URL-007",
                "Redirect-related query parameters",
                "low",
                query_data["redirect_parameter_names"],
                "Redirect parameters require destination validation."
            )
        )

    if domain_data["suspicious_tld_hint"]:
        signals.append(
            _make_signal(
                "URL-008",
                "TLD associated with some abuse campaigns",
                "low",
                domain_data["public_suffix"],
                "TLD alone is not evidence of malicious activity."
            )
        )

    if path_data["decoded_dot_segments"]:
        signals.append(
            _make_signal(
                "URL-009",
                "Path traversal-like lexical sequence",
                "medium",
                True,
                "This is a URL-text observation, not proof of exploitation."
            )
        )

    if features["suspicious_extension_count"]:
        signals.append(
            _make_signal(
                "URL-010",
                "Potentially risky file extension",
                "medium",
                True,
                "The extension does not establish actual file content."
            )
        )

    if features["many_subdomains"]:
        signals.append(
            _make_signal(
                "URL-011",
                "Deep subdomain structure",
                "low",
                features["subdomain_count"],
                "Deep nesting may obscure the registrable domain."
            )
        )

    if features["is_ip_host"]:
        signals.append(
            _make_signal(
                "URL-012",
                "IP address used as hostname",
                "low",
                domain_data["ip_information"],
                "IP-based URLs need additional context."
            )
        )

    if not features["uses_https"]:
        signals.append(
            _make_signal(
                "URL-013",
                "URL does not use HTTPS",
                "low",
                False,
                "HTTP lacks TLS transport protection."
            )
        )

    return signals


def _lexical_risk_summary(signals):
    """
    Heuristic triage score, not phishing probability.
    """

    weights = {
        "high": 25,
        "medium": 12,
        "low": 5,
        "info": 0
    }

    raw_score = sum(
        weights.get(
            signal["severity"],
            0
        )
        for signal in signals
    )

    score = min(100, raw_score)

    if score >= 65:
        level = "High"
    elif score >= 35:
        level = "Elevated"
    elif score >= 15:
        level = "Moderate"
    else:
        level = "Low observed"

    return {
        "score": score,
        "level": level,
        "method": "rule_based_lexical_triage",
        "meaning": (
            "This score summarizes lexical indicators. "
            "It is not a calibrated phishing probability."
        )
    }


# ============================================================
# MAIN FEATURE EXTRACTION
# ============================================================

def extract_features(raw_url: str):
    raw = (raw_url or "").strip()

    if not raw:
        raise ValueError("URL is required.")

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        raw
    ):
        raw = "http://" + raw

    if len(raw) > MAX_URL_LENGTH:
        raise ValueError("URL is too long.")

    parsed = urlparse(raw)

    if parsed.scheme not in {"http", "https"}:
        raise ValueError(
            "Only HTTP/HTTPS URLs can be analyzed."
        )

    host = (
        parsed.hostname or ""
    ).lower().strip(".")

    if not host:
        raise ValueError(
            "Invalid URL: hostname not found."
        )

    registered_domain = _registered_domain(host)
    is_ip = _is_ip(host)
    subdomain_count = _subdomain_count(host)

    decoded_url = unquote(raw)

    path = parsed.path or ""
    query = parsed.query or ""

    path_query = (
        path + ("?" + query if query else "")
    )

    suspicious_keywords = _keyword_analysis(
        decoded_url
    )

    brand_hits = _brand_analysis(
        host,
        registered_domain
    )

    redirect_parameters = _redirect_analysis(
        query
    )

    suspicious_extensions = _suspicious_extension(
        path
    )

    path_depth = len([
        item
        for item in path.split("/")
        if item
    ])

    query_parameters = parse_qs(
        query,
        keep_blank_values=True
    )

    query_parameter_count = len(
        query_parameters
    )

    try:
        port_value = parsed.port

        custom_port = (
            port_value is not None
            and port_value not in COMMON_PORTS
        )

    except ValueError:
        port_value = None
        custom_port = True

    encoded_character_count = len(
        re.findall(
            r"%[0-9A-Fa-f]{2}",
            raw
        )
    )

    digit_count = sum(
        char.isdigit()
        for char in raw
    )

    digit_ratio = (
        digit_count / len(raw)
        if raw else 0
    )

    hostname_labels = host.split(".")

    longest_hostname_label = max(
        (
            len(label)
            for label in hostname_labels
        ),
        default=0
    )

    # --------------------------------------------------------
    # EXACT EXISTING ML FEATURES
    # --------------------------------------------------------

    features = {
        "url_length": len(raw),
        "host_length": len(host),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": raw.count("."),
        "hyphen_count": raw.count("-"),
        "at_count": raw.count("@"),
        "percent_count": raw.count("%"),
        "equals_count": raw.count("="),
        "digit_count": digit_count,
        "subdomain_count": subdomain_count,
        "uses_https": parsed.scheme == "https",
        "is_ip_host": is_ip,
        "has_punycode": "xn--" in host,
        "has_shortener": (
            registered_domain in SHORTENERS
        ),
        "has_userinfo": bool(
            parsed.username or parsed.password
        ),
        "suspicious_keyword_count": len(
            suspicious_keywords
        ),
        "brand_mismatch_count": len(
            brand_hits
        ),
        "double_slash_path": "//" in path_query,
        "many_subdomains": subdomain_count >= 3,
        "host_entropy": _entropy(host),
        "url_entropy": _entropy(raw),
        "path_depth": path_depth,
        "query_parameter_count": query_parameter_count,
        "encoded_character_count": encoded_character_count,
        "digit_ratio": round(digit_ratio, 4),
        "longest_hostname_label": longest_hostname_label,
        "custom_port": custom_port,
        "redirect_parameter_count": len(
            redirect_parameters
        ),
        "suspicious_extension_count": len(
            suspicious_extensions
        ),
        "fragment_present": bool(
            parsed.fragment
        ),
        "hostname_label_count": len(
            hostname_labels
        )
    }

    # --------------------------------------------------------
    # ORIGINAL HUMAN-READABLE INDICATORS
    # --------------------------------------------------------

    indicators = []

    if not features["uses_https"]:
        indicators.append(
            "URL does not use HTTPS"
        )

    if is_ip:
        indicators.append(
            "Hostname is a raw IP address"
        )

    if features["has_punycode"]:
        indicators.append(
            "Punycode/IDN hostname detected"
        )

    if features["has_shortener"]:
        indicators.append(
            "Known URL-shortening service detected"
        )

    if features["has_userinfo"]:
        indicators.append(
            "URL contains embedded user information"
        )

    if features["many_subdomains"]:
        indicators.append(
            "Deep subdomain structure detected "
            f"({subdomain_count} subdomains)"
        )

    if len(raw) >= 100:
        indicators.append(
            f"Unusually long URL ({len(raw)} characters)"
        )

    if features["at_count"] > 0:
        indicators.append(
            "@ character appears in the URL"
        )

    if features["hyphen_count"] >= 4:
        indicators.append(
            "Large number of hyphens detected"
        )

    if suspicious_keywords:
        indicators.append(
            "Phishing-related keyword(s): "
            + ", ".join(
                suspicious_keywords[:8]
            )
        )

    if brand_hits:
        indicators.append(
            "Possible brand impersonation: "
            + ", ".join(brand_hits)
        )

    if (
        features["url_entropy"] > 5.1
        and len(raw) > 60
    ):
        indicators.append(
            "URL contains high character randomness"
        )

    if redirect_parameters:
        indicators.append(
            "Possible redirect parameter(s): "
            + ", ".join(redirect_parameters)
        )

    if suspicious_extensions:
        indicators.append(
            "Potentially risky file extension: "
            + ", ".join(suspicious_extensions)
        )

    if custom_port:
        indicators.append(
            "Non-standard network port detected: "
            + str(
                port_value
                if port_value is not None
                else "invalid"
            )
        )

    if encoded_character_count >= 3:
        indicators.append(
            "Multiple URL-encoded characters detected"
        )

    if path_depth >= 6:
        indicators.append(
            "Deep URL path structure detected "
            f"({path_depth} levels)"
        )

    if query_parameter_count >= 8:
        indicators.append(
            "Large number of query parameters "
            f"({query_parameter_count})"
        )

    if digit_ratio >= 0.30:
        indicators.append(
            "URL contains an unusually high proportion of digits"
        )

    # --------------------------------------------------------
    # NEW ADVANCED SECURITY ANALYSIS
    # --------------------------------------------------------

    domain_data = _domain_analysis(
        host,
        registered_domain
    )

    encoding_data = _percent_encoding_analysis(
        raw
    )

    query_data = _query_security_analysis(
        query
    )

    path_data = _path_analysis(
        path
    )

    advanced_signals = _advanced_signals(
        features,
        domain_data,
        encoding_data,
        query_data,
        path_data
    )

    lexical_risk = _lexical_risk_summary(
        advanced_signals
    )

    advanced_analysis = {
        "version": VERSION,
        "analyzed_at": _utc_now(),
        "domain": domain_data,
        "encoding": encoding_data,
        "query_security": query_data,
        "path_security": path_data,
        "signals": advanced_signals,
        "signal_count": len(advanced_signals),
        "lexical_risk": lexical_risk,
        "url_sha256": _sha256(raw),
        "display_url": _safe_display_url(parsed),
        "analysis_mode": "offline_static",
        "network_requests_performed": False,
        "limitations": [
            "Lexical indicators do not prove phishing.",
            "Domain ownership is not verified.",
            "No DNS, TLS, page content or redirects are fetched.",
            "The risk score is heuristic, not ML probability."
        ]
    }

    # --------------------------------------------------------
    # FINAL BACKWARD-COMPATIBLE RESULT
    # --------------------------------------------------------

    return {
        "normalized_url": raw,
        "host": host,
        "registered_domain": registered_domain,
        "scheme": parsed.scheme,
        "port": port_value,
        "path": path,
        "query": query,
        "features": features,
        "detected_keywords": suspicious_keywords,
        "brand_hits": brand_hits,
        "redirect_parameters": redirect_parameters,
        "suspicious_extensions": suspicious_extensions,
        "indicators": indicators,

        # New fields
        "advanced_analysis": advanced_analysis,
        "advanced_signals": advanced_signals,
        "lexical_risk": lexical_risk,
        "feature_schema_version": "legacy-32",
        "feature_count": len(features)
    }


# ============================================================
# OPTIONAL BATCH ANALYSIS
# ============================================================

def analyze_batch(urls, max_items=1000):
    results = []

    for index, url in enumerate(urls):
        if index >= max_items:
            break

        try:
            results.append({
                "index": index,
                "success": True,
                "result": extract_features(url)
            })

        except Exception as exc:
            results.append({
                "index": index,
                "success": False,
                "error": str(exc)[:200]
            })

    return results


# ============================================================
# ENGINE CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine": "CyberLab AI URL Analyzer",
        "version": VERSION,
        "feature_count": len(ML_FEATURES),
        "feature_names": list(ML_FEATURES),
        "offline": True,
        "network_requests": False,
        "supports_batch": True,
        "supports_idn_analysis": True,
        "supports_encoded_url_analysis": True,
        "supports_query_security_analysis": True,
        "supports_path_analysis": True,
        "supports_lexical_risk": True,
        "backward_compatible_output": True
    }
