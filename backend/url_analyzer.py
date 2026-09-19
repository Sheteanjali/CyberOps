# ============================================================
# File Name: url_analyzer.py
# Project: AI-Powered Cybersecurity Simulator with
#          OSINT-Based Phishing Detection
# Description:
# Dynamically extracts structural and lexical URL features
# used by the phishing ML model, risk engine and AI analysis.
# No URL is executed or opened by this module.
# ============================================================

import ipaddress
import math
import re
from urllib.parse import (
    urlparse,
    parse_qs,
    unquote
)

import tldextract


# ------------------------------------------------------------
# OFFLINE PUBLIC-SUFFIX EXTRACTOR
# ------------------------------------------------------------
# Reuses the packaged suffix snapshot and avoids repeated
# network checks while processing large URL datasets.
# ------------------------------------------------------------

TLD_EXTRACT = tldextract.TLDExtract(
    suffix_list_urls=()
)


# ------------------------------------------------------------
# PHISHING-RELATED WORDS
# ------------------------------------------------------------

SUSPICIOUS_WORDS = {
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "account",
    "update",
    "confirm",
    "wallet",
    "bank",
    "password",
    "recover",
    "unlock",
    "billing",
    "invoice",
    "urgent",
    "suspended",
    "support",
    "authentication",
    "webscr",
    "security",
    "credential",
    "authorize",
    "activation",
    "validate",
    "payment",
    "reset",
    "limited",
    "alert"
}


# ------------------------------------------------------------
# KNOWN URL SHORTENERS
# ------------------------------------------------------------

SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "buff.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "rebrand.ly",
    "tiny.cc"
}


# ------------------------------------------------------------
# COMMON IMPERSONATED BRANDS
# ------------------------------------------------------------

BRANDS = {
    "paypal",
    "google",
    "microsoft",
    "apple",
    "amazon",
    "facebook",
    "instagram",
    "netflix",
    "github",
    "linkedin",
    "dropbox",
    "outlook",
    "office365",
    "whatsapp",
    "telegram"
}


# ------------------------------------------------------------
# EXECUTABLE / HIGH-RISK FILE EXTENSIONS
# ------------------------------------------------------------

SUSPICIOUS_EXTENSIONS = {
    ".exe",
    ".scr",
    ".bat",
    ".cmd",
    ".ps1",
    ".js",
    ".vbs",
    ".jar",
    ".msi",
    ".dll",
    ".hta",
    ".iso"
}


# ------------------------------------------------------------
# REDIRECTION PARAMETERS
# ------------------------------------------------------------

REDIRECT_PARAMETERS = {
    "url",
    "redirect",
    "redirect_url",
    "redirect_uri",
    "next",
    "target",
    "destination",
    "dest",
    "continue",
    "return",
    "returnurl",
    "return_url"
}


# ------------------------------------------------------------
# CHARACTER ENTROPY
# ------------------------------------------------------------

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


# ------------------------------------------------------------
# REGISTERED DOMAIN EXTRACTION
# ------------------------------------------------------------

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

        return (
            f"{result.domain}."
            f"{result.suffix}"
        )

    return result.domain


# ------------------------------------------------------------
# SUBDOMAIN COUNT
# ------------------------------------------------------------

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


# ------------------------------------------------------------
# IP HOST CHECK
# ------------------------------------------------------------

def _is_ip(host: str) -> bool:

    try:

        ipaddress.ip_address(host)

        return True

    except ValueError:

        return False


# ------------------------------------------------------------
# BRAND IMPERSONATION CHECK
# ------------------------------------------------------------

def _brand_analysis(
    host,
    registered_domain
):

    hits = []

    registered_name = (
        registered_domain
        .split(".")[0]
        .lower()
    )

    host_lower = host.lower()

    for brand in BRANDS:

        if brand not in host_lower:
            continue

        # Legitimate domain itself contains brand
        if registered_name == brand:
            continue

        hits.append(brand)

    return sorted(set(hits))


# ------------------------------------------------------------
# SUSPICIOUS KEYWORDS
# ------------------------------------------------------------

def _keyword_analysis(url):

    lower = url.lower()

    return sorted({
        word
        for word in SUSPICIOUS_WORDS
        if word in lower
    })


# ------------------------------------------------------------
# REDIRECTION PARAMETER DETECTION
# ------------------------------------------------------------

def _redirect_analysis(query):

    found = []

    params = parse_qs(
        query,
        keep_blank_values=True
    )

    for key in params:

        if key.lower() in REDIRECT_PARAMETERS:

            found.append(key)

    return sorted(
        set(found)
    )


# ------------------------------------------------------------
# FILE EXTENSION CHECK
# ------------------------------------------------------------

def _suspicious_extension(path):

    lower_path = path.lower()

    return sorted([
        ext
        for ext in SUSPICIOUS_EXTENSIONS
        if lower_path.endswith(ext)
    ])


# ------------------------------------------------------------
# URL FEATURE EXTRACTION
# ------------------------------------------------------------

def extract_features(
    raw_url: str
):

    raw = (
        raw_url or ""
    ).strip()

    if not raw:

        raise ValueError(
            "URL is required."
        )


    # --------------------------------------------------------
    # NORMALIZE SCHEME
    # --------------------------------------------------------

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        raw
    ):

        raw = (
            "http://"
            + raw
        )


    if len(raw) > 2048:

        raise ValueError(
            "URL is too long."
        )


    parsed = urlparse(
        raw
    )


    if parsed.scheme not in {
        "http",
        "https"
    }:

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


    # --------------------------------------------------------
    # BASIC VALUES
    # --------------------------------------------------------

    registered_domain = (
        _registered_domain(
            host
        )
    )

    is_ip = _is_ip(
        host
    )

    subdomain_count = (
        _subdomain_count(
            host
        )
    )

    decoded_url = unquote(
        raw
    )

    path = (
        parsed.path or ""
    )

    query = (
        parsed.query or ""
    )

    path_query = (
        path
        + (
            "?"
            + query
            if query
            else ""
        )
    )


    # --------------------------------------------------------
    # DYNAMIC INDICATORS
    # --------------------------------------------------------

    suspicious_keywords = (
        _keyword_analysis(
            decoded_url
        )
    )

    brand_hits = (
        _brand_analysis(
            host,
            registered_domain
        )
    )

    redirect_parameters = (
        _redirect_analysis(
            query
        )
    )

    suspicious_extensions = (
        _suspicious_extension(
            path
        )
    )


    # --------------------------------------------------------
    # PATH DEPTH
    # --------------------------------------------------------

    path_depth = len([
        item
        for item in path.split("/")
        if item
    ])


    # --------------------------------------------------------
    # QUERY PARAMETER COUNT
    # --------------------------------------------------------

    query_parameters = (
        parse_qs(
            query,
            keep_blank_values=True
        )
    )

    query_parameter_count = len(
        query_parameters
    )


    # --------------------------------------------------------
    # PORT
    # --------------------------------------------------------

    try:

        port_value = parsed.port

        custom_port = (
            port_value
            is not None
            and port_value
            not in {80, 443}
        )

    except ValueError:

        port_value = None
        custom_port = True


    # --------------------------------------------------------
    # ENCODED CHARACTERS
    # --------------------------------------------------------

    encoded_character_count = len(
        re.findall(
            r"%[0-9A-Fa-f]{2}",
            raw
        )
    )


    # --------------------------------------------------------
    # DIGIT RATIO
    # --------------------------------------------------------

    digit_count = sum(
        char.isdigit()
        for char in raw
    )

    digit_ratio = (
        digit_count / len(raw)
        if raw
        else 0
    )


    # --------------------------------------------------------
    # HOSTNAME LABEL LENGTH
    # --------------------------------------------------------

    hostname_labels = (
        host.split(".")
    )

    longest_hostname_label = max(
        (
            len(label)
            for label in hostname_labels
        ),
        default=0
    )


    # --------------------------------------------------------
    # FEATURES
    # --------------------------------------------------------

    features = {

        # Core ML features
        "url_length":
            len(raw),

        "host_length":
            len(host),

        "path_length":
            len(path),

        "query_length":
            len(query),

        "dot_count":
            raw.count("."),

        "hyphen_count":
            raw.count("-"),

        "at_count":
            raw.count("@"),

        "percent_count":
            raw.count("%"),

        "equals_count":
            raw.count("="),

        "digit_count":
            digit_count,

        "subdomain_count":
            subdomain_count,

        "uses_https":
            parsed.scheme == "https",

        "is_ip_host":
            is_ip,

        "has_punycode":
            "xn--"
            in host,

        "has_shortener":
            registered_domain
            in SHORTENERS,

        "has_userinfo":
            bool(
                parsed.username
                or parsed.password
            ),

        "suspicious_keyword_count":
            len(
                suspicious_keywords
            ),

        "brand_mismatch_count":
            len(
                brand_hits
            ),

        "double_slash_path":
            "//"
            in path_query,

        "many_subdomains":
            subdomain_count >= 3,

        "host_entropy":
            _entropy(
                host
            ),

        "url_entropy":
            _entropy(
                raw
            ),

        # Deep features
        "path_depth":
            path_depth,

        "query_parameter_count":
            query_parameter_count,

        "encoded_character_count":
            encoded_character_count,

        "digit_ratio":
            round(
                digit_ratio,
                4
            ),

        "longest_hostname_label":
            longest_hostname_label,

        "custom_port":
            custom_port,

        "redirect_parameter_count":
            len(
                redirect_parameters
            ),

        "suspicious_extension_count":
            len(
                suspicious_extensions
            ),

        "fragment_present":
            bool(
                parsed.fragment
            ),

        "hostname_label_count":
            len(
                hostname_labels
            )
    }


    # --------------------------------------------------------
    # HUMAN-READABLE INDICATORS
    # --------------------------------------------------------

    indicators = []


    if not features[
        "uses_https"
    ]:

        indicators.append(
            "URL does not use HTTPS"
        )


    if is_ip:

        indicators.append(
            "Hostname is a raw IP address"
        )


    if features[
        "has_punycode"
    ]:

        indicators.append(
            "Punycode/IDN hostname detected"
        )


    if features[
        "has_shortener"
    ]:

        indicators.append(
            "Known URL-shortening service detected"
        )


    if features[
        "has_userinfo"
    ]:

        indicators.append(
            "URL contains embedded user information"
        )


    if features[
        "many_subdomains"
    ]:

        indicators.append(
            (
                "Deep subdomain structure detected "
                f"({subdomain_count} subdomains)"
            )
        )


    if len(raw) >= 100:

        indicators.append(
            (
                "Unusually long URL "
                f"({len(raw)} characters)"
            )
        )


    if features[
        "at_count"
    ] > 0:

        indicators.append(
            "@ character appears in the URL"
        )


    if features[
        "hyphen_count"
    ] >= 4:

        indicators.append(
            "Large number of hyphens detected"
        )


    if suspicious_keywords:

        indicators.append(
            (
                "Phishing-related keyword(s): "
                + ", ".join(
                    suspicious_keywords[:8]
                )
            )
        )


    if brand_hits:

        indicators.append(
            (
                "Possible brand impersonation: "
                + ", ".join(
                    brand_hits
                )
            )
        )


    if (
        features[
            "url_entropy"
        ] > 5.1
        and len(raw) > 60
    ):

        indicators.append(
            "URL contains high character randomness"
        )


    if redirect_parameters:

        indicators.append(
            (
                "Possible redirect parameter(s): "
                + ", ".join(
                    redirect_parameters
                )
            )
        )


    if suspicious_extensions:

        indicators.append(
            (
                "Potentially risky file extension: "
                + ", ".join(
                    suspicious_extensions
                )
            )
        )


    if custom_port:

        indicators.append(
            (
                "Non-standard network port "
                f"detected: {port_value if port_value is not None else 'invalid'}"
            )
        )


    if encoded_character_count >= 3:

        indicators.append(
            (
                "Multiple URL-encoded characters "
                "detected"
            )
        )


    if path_depth >= 6:

        indicators.append(
            (
                "Deep URL path structure "
                f"detected ({path_depth} levels)"
            )
        )


    if query_parameter_count >= 8:

        indicators.append(
            (
                "Large number of query "
                f"parameters ({query_parameter_count})"
            )
        )


    if digit_ratio >= 0.30:

        indicators.append(
            (
                "URL contains an unusually "
                "high proportion of digits"
            )
        )


    # --------------------------------------------------------
    # FINAL RESULT
    # --------------------------------------------------------

    return {

        "normalized_url":
            raw,

        "host":
            host,

        "registered_domain":
            registered_domain,

        "scheme":
            parsed.scheme,

        "port":
            port_value,

        "path":
            path,

        "query":
            query,

        "features":
            features,

        "detected_keywords":
            suspicious_keywords,

        "brand_hits":
            brand_hits,

        "redirect_parameters":
            redirect_parameters,

        "suspicious_extensions":
            suspicious_extensions,

        "indicators":
            indicators
    }