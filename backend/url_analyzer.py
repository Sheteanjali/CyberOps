
"""
CyberLab AI - Advanced URL Analyzer
===================================

File: backend/url_analyzer.py
Version: 5.1.0

Offline URL lexical and structural analysis.

Compatibility:
- Preserves extract_features(raw_url)
- Preserves all original 32 ML feature names
- Preserves legacy feature calculations
- Preserves existing response keys
- Adds validation and explainable analysis
- Supports bounded batch analysis

No network requests are performed.

Dependency:
    pip install tldextract
"""

from __future__ import annotations

import hashlib
import ipaddress
import math
import re
import unicodedata

from datetime import datetime, timezone
from urllib.parse import (
    parse_qs,
    unquote,
    urlparse,
    urlsplit,
)

import tldextract


VERSION = "5.1.0"
FEATURE_SCHEMA_VERSION = "legacy-32"

MAX_URL_LENGTH = 2048
MAX_BATCH_ITEMS = 1000

TLD_EXTRACT = tldextract.TLDExtract(
    suffix_list_urls=()
)

SUSPICIOUS_WORDS = {
    "login", "signin", "verify", "verification",
    "secure", "account", "update", "confirm",
    "wallet", "bank", "password", "recover",
    "unlock", "billing", "invoice", "urgent",
    "suspended", "support", "authentication",
    "webscr", "security", "credential",
    "authorize", "activation", "validate",
    "payment", "reset", "limited", "alert",
}

SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl",
    "ow.ly", "is.gd", "buff.ly", "cutt.ly",
    "rb.gy", "shorturl.at", "rebrand.ly",
    "tiny.cc",
}

BRANDS = {
    "paypal", "google", "microsoft", "apple",
    "amazon", "facebook", "instagram", "netflix",
    "github", "linkedin", "dropbox", "outlook",
    "office365", "whatsapp", "telegram",
}

SUSPICIOUS_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1",
    ".js", ".vbs", ".jar", ".msi", ".dll",
    ".hta", ".iso",
}

REDIRECT_PARAMETERS = {
    "url", "redirect", "redirect_url",
    "redirect_uri", "next", "target",
    "destination", "dest", "continue",
    "return", "returnurl", "return_url",
}

CREDENTIAL_PARAMETERS = {
    "password", "passwd", "pwd", "token",
    "access_token", "refresh_token",
    "api_key", "apikey", "secret",
    "session", "sessionid", "otp",
    "authorization", "auth",
}

TRACKING_PARAMETERS = {
    "utm_source", "utm_medium", "utm_campaign",
    "utm_term", "utm_content", "gclid",
    "fbclid", "msclkid",
}

SUSPICIOUS_TLD_HINTS = {
    "zip", "mov", "click", "top", "xyz",
    "work", "support", "country", "stream",
}

COMMON_PORTS = {80, 443}

# This order is intentionally preserved.
# Do not modify it without checking the trained model.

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
# GENERAL HELPERS
# ============================================================

def _utc_now():
    return datetime.now(timezone.utc).isoformat()


def _sha256(value):
    return hashlib.sha256(
        value.encode("utf-8")
    ).hexdigest()


def _entropy(value):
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


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _registered_domain(host):
    if _is_ip(host):
        return host

    result = TLD_EXTRACT(host)

    if not result.domain:
        return host

    if result.suffix:
        return f"{result.domain}.{result.suffix}"

    return result.domain


def _subdomain_count(host):
    if _is_ip(host):
        return 0

    result = TLD_EXTRACT(host)

    if not result.subdomain:
        return 0

    return len([
        part
        for part in result.subdomain.split(".")
        if part
    ])


def _extract_tld(host):
    if _is_ip(host):
        return ""

    return TLD_EXTRACT(host).suffix.lower()


def _host_labels(host):
    return [
        label
        for label in host.split(".")
        if label
    ]


# ============================================================
# URL VALIDATION
# ============================================================

def _prepare_url(raw_url):
    """
    Validate input while preserving the original
    lexical representation used by the ML model.

    A missing scheme is treated as HTTP, matching
    the original feature extractor.
    """

    if not isinstance(raw_url, str):
        raise ValueError(
            "URL must be a string."
        )

    raw = raw_url.strip()

    if not raw:
        raise ValueError(
            "URL is required."
        )

    if re.search(r"[\x00-\x20\x7f]", raw):
        raise ValueError(
            "URL contains whitespace or control characters."
        )

    if "\\" in raw:
        raise ValueError(
            "Backslashes are not supported in URLs."
        )

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        raw,
    ):
        if raw.startswith("//"):
            raise ValueError(
                "Protocol-relative URLs require an explicit scheme."
            )

        raw = "http://" + raw

    if len(raw) > MAX_URL_LENGTH:
        raise ValueError(
            "URL is too long."
        )

    try:
        parsed = urlparse(raw)

        if parsed.scheme.lower() not in {
            "http", "https"
        }:
            raise ValueError(
                "Only HTTP/HTTPS URLs are supported."
            )

        host = (
            parsed.hostname or ""
        ).lower().strip(".")

        if not host:
            raise ValueError(
                "Invalid URL: hostname not found."
            )

        if _is_ip(host):
            try:
                address = ipaddress.ip_address(host)
            except ValueError as exc:
                raise ValueError("Invalid IP address.") from exc
            if not address.is_global:
                raise ValueError(
                    "Private, loopback, reserved, link-local and "
                    "multicast network destinations are not supported."
                )

        # Force port validation.
        port = parsed.port

        if port is not None and not (
            1 <= port <= 65535
        ):
            raise ValueError(
                "Invalid network port."
            )

        if "%" in host:
            raise ValueError(
                "Scoped or percent-encoded hostnames "
                "are not supported."
            )

        if not _is_ip(host):
            ascii_host = (
                host.encode("idna")
                .decode("ascii")
                .lower()
            )

            if len(ascii_host) > 253:
                raise ValueError(
                    "Hostname is too long."
                )

            for label in ascii_host.split("."):
                if (
                    not label
                    or len(label) > 63
                    or not re.fullmatch(
                        r"[a-z0-9-]+",
                        label,
                    )
                    or label.startswith("-")
                    or label.endswith("-")
                ):
                    raise ValueError(
                        "Invalid DNS hostname."
                    )

        return raw, parsed, host, port

    except (UnicodeError, ValueError) as exc:
        raise ValueError(
            f"Invalid URL: {exc}"
        ) from exc


# ============================================================
# LEGACY COMPATIBILITY ANALYSIS
# ============================================================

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
        keep_blank_values=True,
    )

    for key in params:
        if key.lower() in REDIRECT_PARAMETERS:
            found.append(key)

    return sorted(set(found))


def _suspicious_extension(path):
    lower_path = path.lower()

    return sorted([
        extension
        for extension in SUSPICIOUS_EXTENSIONS
        if lower_path.endswith(extension)
    ])


# ============================================================
# PRIVACY-AWARE DISPLAY
# ============================================================

def _safe_display_url(parsed):
    """
    Redact user information and query values.

    This is intended for display only.
    The original URL remains available for ML.
    """

    host = parsed.hostname or ""

    if ":" in host and not host.startswith("["):
        authority = f"[{host}]"
    else:
        authority = host

    try:
        port = parsed.port
    except ValueError:
        port = None

    if port is not None:
        authority += f":{port}"

    return (
        f"{parsed.scheme}://{authority}"
        f"{parsed.path or '/'}"
        + ("?[redacted]" if parsed.query else "")
        + ("#[redacted]" if parsed.fragment else "")
    )


def _decode_idn(host):
    try:
        return (
            host.encode("ascii")
            .decode("idna")
        )
    except (UnicodeError, ValueError):
        return host


def _unicode_scripts(value):
    scripts = set()

    for character in value:
        if not character.isalpha():
            continue

        name = unicodedata.name(
            character, ""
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


def _has_mixed_scripts(host):
    decoded = _decode_idn(host)
    scripts = _unicode_scripts(decoded)

    return len(scripts) > 1, scripts


# ============================================================
# ADVANCED ENCODING ANALYSIS
# ============================================================

def _percent_encoding_analysis(raw):
    encoded = re.findall(
        r"%[0-9A-Fa-f]{2}",
        raw,
    )

    decoded = unquote(raw)

    double_encoded = bool(
        re.search(
            r"%25[0-9A-Fa-f]{2}",
            raw,
            re.IGNORECASE,
        )
    )

    encoded_separators = bool(
        re.search(
            r"%(?:2f|5c|3f|23|40)",
            raw,
            re.IGNORECASE,
        )
    )

    return {
        "encoded_sequences": len(encoded),
        "double_encoded": double_encoded,
        "encoded_url_delimiters": encoded_separators,
        "decoded_length": len(decoded),
    }


def _query_security_analysis(query):
    parameters = parse_qs(
        query,
        keep_blank_values=True,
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
        ),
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
                re.IGNORECASE,
            )
        ),
        "decoded_dot_segments": (
            "/../" in decoded_path
            or decoded_path.endswith("/..")
        ),
    }


# ============================================================
# DOMAIN ANALYSIS
# ============================================================

def _domain_analysis(host, registered_domain):
    is_ip = _is_ip(host)
    suffix = _extract_tld(host)

    ip_info = None

    if is_ip:
        ip = ipaddress.ip_address(host)

        ip_info = {
            "version": ip.version,
            "is_private": ip.is_private,
            "is_global": ip.is_global,
            "is_loopback": ip.is_loopback,
            "is_link_local": ip.is_link_local,
            "is_reserved": ip.is_reserved,
        }

    mixed_scripts, scripts = (
        _has_mixed_scripts(host)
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
        ),
    }


# ============================================================
# EXPLAINABLE SECURITY SIGNALS
# ============================================================

def _make_signal(
    code,
    finding,
    severity,
    evidence=None,
    explanation=None,
):
    return {
        "code": code,
        "finding": finding,
        "severity": severity,
        "evidence": evidence,
        "explanation": explanation,
    }


def _advanced_signals(
    features,
    domain_data,
    encoding_data,
    query_data,
    path_data,
):
    signals = []

    def add(
        condition,
        code,
        finding,
        severity,
        evidence,
        explanation,
    ):
        if condition:
            signals.append(
                _make_signal(
                    code,
                    finding,
                    severity,
                    evidence,
                    explanation,
                )
            )

    add(
        domain_data["mixed_scripts"],
        "URL-001",
        "Mixed Unicode scripts in hostname",
        "high",
        domain_data["unicode_scripts"],
        "May indicate an IDN lookalike.",
    )

    add(
        domain_data["punycode"],
        "URL-002",
        "Punycode hostname",
        "medium",
        domain_data["unicode_host"],
        "IDN encoding requires visual verification.",
    )

    add(
        features["has_userinfo"],
        "URL-003",
        "Embedded URL user information",
        "high",
        True,
        "Userinfo can obscure the actual destination.",
    )

    add(
        encoding_data["double_encoded"],
        "URL-004",
        "Double-encoded URL content",
        "medium",
        True,
        "Multiple encoding layers may obscure URL content.",
    )

    add(
        encoding_data["encoded_url_delimiters"],
        "URL-005",
        "Encoded URL delimiters",
        "medium",
        True,
        "Encoded delimiters complicate manual inspection.",
    )

    add(
        query_data["contains_potential_secrets"],
        "URL-006",
        "Potential credential-bearing query parameters",
        "medium",
        query_data["credential_parameter_names"],
        "Query strings may expose sensitive values.",
    )

    add(
        bool(query_data["redirect_parameter_names"]),
        "URL-007",
        "Redirect-related query parameters",
        "low",
        query_data["redirect_parameter_names"],
        "Redirect destinations require independent validation.",
    )

    add(
        domain_data["suspicious_tld_hint"],
        "URL-008",
        "TLD requiring additional context",
        "low",
        domain_data["public_suffix"],
        "A TLD alone does not establish maliciousness.",
    )

    add(
        path_data["decoded_dot_segments"],
        "URL-009",
        "Path traversal-like lexical sequence",
        "medium",
        True,
        "This is not evidence of successful exploitation.",
    )

    add(
        bool(features["suspicious_extension_count"]),
        "URL-010",
        "Potentially risky file extension",
        "medium",
        True,
        "A filename extension does not verify file content.",
    )

    add(
        features["many_subdomains"],
        "URL-011",
        "Deep subdomain structure",
        "low",
        features["subdomain_count"],
        "Deep nesting may obscure the registered domain.",
    )

    add(
        features["is_ip_host"],
        "URL-012",
        "IP address used as hostname",
        "low",
        domain_data["ip_information"],
        "IP-based URLs need additional context.",
    )

    add(
        not features["uses_https"],
        "URL-013",
        "URL does not use HTTPS",
        "low",
        False,
        "HTTP lacks TLS transport protection.",
    )

    return signals


def _lexical_risk_summary(signals):
    """
    Heuristic triage score.

    This is NOT the trained ML model probability.
    """

    weights = {
        "high": 25,
        "medium": 12,
        "low": 5,
        "info": 0,
    }

    raw_score = sum(
        weights.get(
            signal["severity"], 0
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
        ),
    }


# ============================================================
# MAIN FEATURE EXTRACTION
# ============================================================

def extract_features(raw_url: str):
    """
    Extract the original 32 ML features and
    additional explainable URL security evidence.

    No network access is performed.
    """

    raw, parsed, host, port_value = (
        _prepare_url(raw_url)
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
        registered_domain,
    )

    redirect_parameters = _redirect_analysis(
        query
    )

    suspicious_extensions = (
        _suspicious_extension(path)
    )

    path_depth = len([
        item
        for item in path.split("/")
        if item
    ])

    query_parameters = parse_qs(
        query,
        keep_blank_values=True,
    )

    query_parameter_count = len(
        query_parameters
    )

    custom_port = (
        port_value is not None
        and port_value not in COMMON_PORTS
    )

    encoded_character_count = len(
        re.findall(
            r"%[0-9A-Fa-f]{2}",
            raw,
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
        default=0,
    )

    # ========================================================
    # ORIGINAL 32 MODEL FEATURES
    # ========================================================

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
        "query_parameter_count": (
            query_parameter_count
        ),
        "encoded_character_count": (
            encoded_character_count
        ),
        "digit_ratio": round(digit_ratio, 4),
        "longest_hostname_label": (
            longest_hostname_label
        ),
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
        ),
    }

    if list(features) != ML_FEATURES:
        raise RuntimeError(
            "ML feature schema mismatch."
        )

    # ========================================================
    # HUMAN-READABLE INDICATORS
    # ========================================================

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
            + str(port_value)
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
            "URL contains an unusually high "
            "proportion of digits"
        )

    # ========================================================
    # ADVANCED OFFLINE ANALYSIS
    # ========================================================

    domain_data = _domain_analysis(
        host,
        registered_domain,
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
        path_data,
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
        "signal_count": len(
            advanced_signals
        ),
        "lexical_risk": lexical_risk,
        "url_sha256": _sha256(raw),
        "display_url": _safe_display_url(
            parsed
        ),
        "analysis_mode": "offline_static",
        "network_requests_performed": False,
        "limitations": [
            "Lexical indicators do not prove phishing.",
            "Domain ownership is not verified.",
            "No DNS, TLS, HTTP content or redirects are fetched.",
            "The lexical risk score is not ML probability.",
            "Brand and keyword matches are heuristic.",
        ],
    }

    # ========================================================
    # BACKWARD-COMPATIBLE RESPONSE
    # ========================================================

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
        "redirect_parameters": (
            redirect_parameters
        ),
        "suspicious_extensions": (
            suspicious_extensions
        ),
        "indicators": indicators,

        # Advanced fields
        "advanced_analysis": advanced_analysis,
        "advanced_signals": advanced_signals,
        "lexical_risk": lexical_risk,
        "feature_schema_version": (
            FEATURE_SCHEMA_VERSION
        ),
        "feature_count": len(features),
    }


# ============================================================
# BATCH ANALYSIS
# ============================================================

def analyze_batch(urls, max_items=1000):
    """
    Analyze multiple URLs without stopping when
    an individual URL fails validation.
    """

    if isinstance(urls, (str, bytes)):
        raise TypeError(
            "urls must be an iterable of URLs."
        )

    if (
        isinstance(max_items, bool)
        or not isinstance(max_items, int)
        or not 1 <= max_items <= MAX_BATCH_ITEMS
    ):
        raise ValueError(
            "max_items must be between 1 and 1000."
        )

    try:
        iterator = iter(urls)
    except TypeError as exc:
        raise TypeError(
            "urls must be iterable."
        ) from exc

    results = []

    for index, url in enumerate(iterator):
        if index >= max_items:
            break

        try:
            results.append({
                "index": index,
                "success": True,
                "result": extract_features(url),
            })

        except (ValueError, TypeError) as exc:
            results.append({
                "index": index,
                "success": False,
                "error": str(exc)[:200],
            })

    return results


# ============================================================
# CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine": "CyberLab AI URL Analyzer",
        "version": VERSION,
        "feature_count": len(ML_FEATURES),
        "feature_names": list(ML_FEATURES),
        "feature_schema_version": (
            FEATURE_SCHEMA_VERSION
        ),
        "offline": True,
        "network_requests": False,
        "supports_batch": True,
        "supports_idn_analysis": True,
        "supports_encoded_url_analysis": True,
        "supports_query_security_analysis": True,
        "supports_path_analysis": True,
        "supports_lexical_risk": True,
        "backward_compatible_output": True,
    }


# ============================================================
# END - CyberLab AI URL Analyzer v5.1.0
# ============================================================
