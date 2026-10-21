
"""
============================================================
File Name: brand_guard.py
Project: CyberLab AI
Version: 3.0.0

Advanced Brand Impersonation & Typosquatting Intelligence

Defensive, passive URL analysis only.
No network requests, website visits, or active scanning.

Optional dependencies:
    pip install tldextract idna

Recommended:
    tldextract for accurate registered-domain parsing.
    idna for internationalized domain normalization.
============================================================
"""

from __future__ import annotations

import ipaddress
import math
import re
import unicodedata

from datetime import datetime, timezone
from difflib import SequenceMatcher
from hashlib import sha256
from typing import Any, Dict, List, Optional
from urllib.parse import urlsplit


ENGINE_VERSION = "3.0.0"


# ============================================================
# OFFICIAL BRAND REGISTRY
# ============================================================

BRANDS = {
    "microsoft": [
        "microsoft.com",
        "office.com",
        "live.com",
        "outlook.com",
        "microsoftonline.com"
    ],
    "google": [
        "google.com",
        "gmail.com",
        "googleapis.com"
    ],
    "apple": [
        "apple.com",
        "icloud.com"
    ],
    "amazon": [
        "amazon.com",
        "amazon.in",
        "amazonaws.com"
    ],
    "paypal": [
        "paypal.com"
    ],
    "github": [
        "github.com",
        "githubusercontent.com"
    ],
    "linkedin": [
        "linkedin.com"
    ],
    "facebook": [
        "facebook.com",
        "fb.com"
    ],
    "instagram": [
        "instagram.com"
    ],
    "netflix": [
        "netflix.com"
    ],
    "dropbox": [
        "dropbox.com"
    ],
    "adobe": [
        "adobe.com"
    ],
    "openai": [
        "openai.com",
        "chatgpt.com"
    ],
    "whatsapp": [
        "whatsapp.com"
    ],
    "telegram": [
        "telegram.org"
    ],
    "flipkart": [
        "flipkart.com"
    ],
    "phonepe": [
        "phonepe.com"
    ],
    "paytm": [
        "paytm.com"
    ],
    "hdfc": [
        "hdfcbank.com"
    ],
    "icici": [
        "icicibank.com"
    ],
    "sbi": [
        "sbi.co.in",
        "onlinesbi.sbi"
    ]
}

# This is a configurable triage registry, not a
# comprehensive or continuously verified ownership database.


# ============================================================
# CONFIGURATION
# ============================================================

RISKY_TLD_HINTS = {
    "xyz",
    "top",
    "click",
    "zip",
    "mov",
    "work",
    "support",
    "help",
    "shop",
    "site",
    "online"
}

# These TLDs are not inherently malicious.
# Treat them only as weak contextual indicators.

LURE_KEYWORDS = {
    "login",
    "signin",
    "verify",
    "verification",
    "secure",
    "security",
    "account",
    "password",
    "update",
    "unlock",
    "recovery",
    "billing",
    "payment",
    "wallet",
    "support",
    "auth",
    "authenticate",
    "otp",
    "kyc",
    "refund",
    "suspended"
}

# Common visual substitutions.
# These are heuristic mappings, not a complete
# Unicode confusables implementation.

ASCII_SUBSTITUTIONS = {
    "0": "o",
    "1": "l",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a"
}

UNICODE_CONFUSABLES = {
    "а": "a",   # Cyrillic
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "х": "x",
    "у": "y",
    "і": "i",
    "ј": "j",
    "Α": "a",   # Greek
    "Β": "b",
    "Ε": "e",
    "Ζ": "z",
    "Η": "h",
    "Ι": "i",
    "Κ": "k",
    "Μ": "m",
    "Ν": "n",
    "Ο": "o",
    "Ρ": "p",
    "Τ": "t",
    "Χ": "x",
    "α": "a",
    "ο": "o",
    "ρ": "p",
    "ν": "v"
}


# ============================================================
# OPTIONAL PUBLIC SUFFIX SUPPORT
# ============================================================

try:
    import tldextract

    # Disable live suffix-list downloading.
    # The bundled snapshot is used when available.
    _TLD_EXTRACTOR = tldextract.TLDExtract(
        suffix_list_urls=(),
        include_psl_private_domains=True
    )

except ImportError:
    _TLD_EXTRACTOR = None


try:
    import idna
except ImportError:
    idna = None


# ============================================================
# GENERAL HELPERS
# ============================================================

def _now() -> str:
    return datetime.now(
        timezone.utc
    ).isoformat()


def _clamp(value, low=0, high=100):
    return max(low, min(high, value))


def _unique(values):
    result = []

    for value in values:
        if value not in result:
            result.append(value)

    return result


def _fingerprint(payload: Any) -> str:
    import json

    raw = json.dumps(
        payload,
        sort_keys=True,
        ensure_ascii=False,
        default=str
    ).encode("utf-8")

    return sha256(raw).hexdigest()


# ============================================================
# URL NORMALIZATION
# ============================================================

def _parse_url(value: str):

    raw = str(value or "").strip()

    if not raw:
        return None

    if len(raw) > 8192:
        return None

    # Prevent ambiguous parsing of backslash-based URLs.
    if "\\" in raw:
        return None

    if re.search(r"[\x00-\x20\x7f]", raw):
        return None

    if "://" not in raw:
        raw = "https://" + raw

    try:
        parsed = urlsplit(raw)

        if parsed.scheme.lower() not in {
            "http",
            "https"
        }:
            return None

        if not parsed.hostname:
            return None

        # Reject malformed ports.
        _ = parsed.port

        return parsed

    except (ValueError, TypeError):
        return None


def _normalize_host(host: str) -> str:

    host = str(host or "").strip().rstrip(".")

    if not host:
        return ""

    try:
        if idna:
            return idna.encode(
                host,
                uts46=True,
                std3_rules=True
            ).decode("ascii").lower()

        return host.encode(
            "idna"
        ).decode("ascii").lower()

    except (UnicodeError, ValueError, idna.IDNAError if idna else ValueError):
        return ""


def _decode_idn(host: str) -> str:

    try:
        if idna:
            return idna.decode(host)

        return host.encode(
            "ascii"
        ).decode("idna")

    except (UnicodeError, ValueError, idna.IDNAError if idna else ValueError):
        return host


def _host(value: str) -> str:
    parsed = _parse_url(value)

    if not parsed:
        return ""

    return _normalize_host(parsed.hostname)


# ============================================================
# REGISTERED DOMAIN EXTRACTION
# ============================================================

def _domain_parts(host: str):

    if not host:
        return {
            "registered_domain": "",
            "subdomain": "",
            "suffix": "",
            "label": "",
            "reliable": False
        }

    try:
        ipaddress.ip_address(host)

        return {
            "registered_domain": host,
            "subdomain": "",
            "suffix": "",
            "label": host,
            "reliable": True
        }

    except ValueError:
        pass

    if _TLD_EXTRACTOR:

        extracted = _TLD_EXTRACTOR(host)

        registered = ".".join(
            part for part in [
                extracted.domain,
                extracted.suffix
            ]
            if part
        )

        return {
            "registered_domain": registered,
            "subdomain": extracted.subdomain,
            "suffix": extracted.suffix,
            "label": extracted.domain,
            "reliable": bool(
                extracted.domain
                and extracted.suffix
            )
        }

    # Conservative fallback.
    # Do not assume last-two-label parsing is correct
    # for domains such as example.co.uk.
    labels = host.split(".")

    return {
        "registered_domain": "",
        "subdomain": ".".join(labels[:-2])
        if len(labels) > 2 else "",
        "suffix": labels[-1] if labels else "",
        "label": labels[-2]
        if len(labels) >= 2 else labels[0],
        "reliable": False
    }


# ============================================================
# OFFICIAL DOMAIN VERIFICATION
# ============================================================

def _official_match(host: str, domains: List[str]):

    for domain in domains:

        official = _normalize_host(domain)

        if not official:
            continue

        if (
            host == official
            or host.endswith("." + official)
        ):
            return True

    return False


def is_official_domain(
    value: str,
    brand: str
) -> bool:

    host = _host(value)

    official = BRANDS.get(
        str(brand).lower().strip(),
        []
    )

    return bool(
        host and _official_match(host, official)
    )


# ============================================================
# STRING SIMILARITY
# ============================================================

def _similarity(a: str, b: str) -> float:

    if not a or not b:
        return 0.0

    return SequenceMatcher(
        None,
        a,
        b
    ).ratio() * 100


def _edit_distance(a: str, b: str) -> int:

    if a == b:
        return 0

    if not a:
        return len(b)

    if not b:
        return len(a)

    previous = list(range(len(b) + 1))

    for i, char_a in enumerate(a, 1):

        current = [i]

        for j, char_b in enumerate(b, 1):

            cost = 0 if char_a == char_b else 1

            current.append(
                min(
                    previous[j] + 1,
                    current[j - 1] + 1,
                    previous[j - 1] + cost
                )
            )

        previous = current

    return previous[-1]


def _normalize_visual(value: str) -> str:

    value = unicodedata.normalize(
        "NFKC",
        str(value).lower()
    )

    result = []

    for char in value:

        if char in UNICODE_CONFUSABLES:
            char = UNICODE_CONFUSABLES[char]

        char = ASCII_SUBSTITUTIONS.get(
            char,
            char
        )

        if char.isascii() and char.isalnum():
            result.append(char)

    return "".join(result)


def _transposition(a: str, b: str) -> bool:

    if len(a) != len(b):
        return False

    differences = [
        i for i in range(len(a))
        if a[i] != b[i]
    ]

    if len(differences) != 2:
        return False

    i, j = differences

    return (
        j == i + 1
        and a[i] == b[j]
        and a[j] == b[i]
    )


# ============================================================
# TYPO-SQUATTING CLASSIFICATION
# ============================================================

def classify_typosquatting(
    observed: str,
    expected: str
) -> Dict[str, Any]:

    observed = str(observed).lower()
    expected = str(expected).lower()

    similarity = _similarity(
        observed,
        expected
    )

    distance = _edit_distance(
        observed,
        expected
    )

    techniques = []

    if observed == expected:
        techniques.append(
            "exact_brand_label"
        )

    elif distance == 1:
        techniques.append(
            "single_character_edit"
        )

    if _transposition(observed, expected):
        techniques.append(
            "adjacent_character_transposition"
        )

    if (
        observed != expected
        and _normalize_visual(observed)
        == _normalize_visual(expected)
    ):
        techniques.append(
            "visual_character_substitution"
        )

    if (
        expected in observed
        and observed != expected
    ):
        techniques.append(
            "brand_keyword_embedding"
        )

    if (
        observed.startswith(expected)
        and len(observed) > len(expected)
    ):
        techniques.append(
            "brand_suffix_addition"
        )

    return {
        "similarity": round(similarity, 2),
        "edit_distance": distance,
        "techniques": _unique(techniques)
    }


# ============================================================
# URL STRUCTURAL FEATURES
# ============================================================

def extract_url_features(value: str):

    parsed = _parse_url(value)

    if not parsed:
        return {
            "valid_url": False,
            "reason": "Invalid or unsupported URL"
        }

    host = _normalize_host(
        parsed.hostname
    )

    if not host:
        return {
            "valid_url": False,
            "reason": "Invalid hostname"
        }

    decoded = _decode_idn(host)

    parts = _domain_parts(host)

    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False

    labels = host.split(".")

    has_punycode = any(
        label.startswith("xn--")
        for label in labels
    )

    unicode_scripts = set()

    for char in decoded:

        if not char.isalpha():
            continue

        name = unicodedata.name(
            char,
            ""
        )

        for script in [
            "LATIN",
            "CYRILLIC",
            "GREEK",
            "ARABIC",
            "HEBREW",
            "DEVANAGARI"
        ]:
            if script in name:
                unicode_scripts.add(script)
                break

    mixed_scripts = (
        len(unicode_scripts) > 1
    )

    try:
        port = parsed.port
    except ValueError:
        port = None

    return {
        "valid_url": True,
        "scheme": parsed.scheme.lower(),
        "host": host,
        "unicode_host": decoded,
        "registered_domain":
            parts["registered_domain"],
        "subdomain": parts["subdomain"],
        "suffix": parts["suffix"],
        "domain_label": parts["label"],
        "domain_parsing_reliable":
            parts["reliable"],
        "has_punycode": has_punycode,
        "mixed_unicode_scripts": mixed_scripts,
        "unicode_scripts": sorted(
            unicode_scripts
        ),
        "is_ip_host": is_ip,
        "has_userinfo": (
            parsed.username is not None
            or parsed.password is not None
        ),
        "has_nonstandard_port": (
            port is not None
            and port not in {80, 443}
        ),
        "uses_https": (
            parsed.scheme.lower() == "https"
        ),
        "hostname_length": len(host),
        "subdomain_depth": max(
            0,
            len(labels) - 2
        ),
        "hyphen_count": host.count("-"),
        "digit_count": sum(
            char.isdigit()
            for char in host
        ),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "has_at_symbol": (
            parsed.username is not None
        ),
        "suspicious_tld_hint": (
            parts["suffix"].lower()
            in RISKY_TLD_HINTS
        )
    }


# ============================================================
# BRAND CANDIDATE DISCOVERY
# ============================================================

def _brand_candidates(
    host: str,
    features: Dict[str, Any],
    claimed_brand: Optional[str]
):

    decoded_host = features.get(
        "unicode_host",
        host
    )

    parts = _domain_parts(host)

    domain_label = parts["label"]

    unicode_parts = _domain_parts(
        decoded_host
    )

    unicode_label = unicode_parts["label"]

    # When suffix parsing is unreliable, use only
    # conservative candidates and avoid strong
    # domain-ownership conclusions.

    candidates = []

    for brand, official_domains in BRANDS.items():

        official = _official_match(
            host,
            official_domains
        )

        similarity = _similarity(
            _normalize_visual(unicode_label),
            brand
        )

        raw_similarity = _similarity(
            unicode_label,
            brand
        )

        typo = classify_typosquatting(
            unicode_label,
            brand
        )

        brand_in_host = (
            brand in _normalize_visual(
                decoded_host
            )
        )

        brand_in_label = (
            brand in _normalize_visual(
                unicode_label
            )
        )

        relevant = (
            official
            or similarity >= 65
            or raw_similarity >= 65
            or typo["edit_distance"] <= 2
            or brand_in_label
            or brand_in_host
            or brand == claimed_brand
        )

        if not relevant:
            continue

        candidates.append({
            "brand": brand,
            "similarity": round(
                max(similarity, raw_similarity),
                1
            ),
            "raw_similarity": round(
                raw_similarity,
                1
            ),
            "edit_distance":
                typo["edit_distance"],
            "typosquatting_techniques":
                typo["techniques"],
            "official_domains":
                official_domains,
            "official_match": official,
            "brand_in_hostname":
                brand_in_host,
            "brand_in_registered_label":
                brand_in_label,
            "claimed_brand_match": (
                brand == claimed_brand
            )
        })

    candidates.sort(
        key=lambda item: (
            item["claimed_brand_match"],
            item["official_match"],
            item["similarity"],
            -item["edit_distance"]
        ),
        reverse=True
    )

    return candidates


# ============================================================
# RISK SIGNAL CREATION
# ============================================================

def _signal(
    identifier,
    finding,
    severity,
    score,
    evidence,
    source="Brand Guard"
):

    return {
        "id": identifier,
        "finding": finding,
        "severity": severity,
        "risk_points": score,
        "evidence": evidence,
        "source": source
    }


# ============================================================
# MAIN BRAND GUARD ENGINE
# ============================================================

def analyze_brand(
    value: str,
    claimed_brand: Optional[str] = None
) -> Dict[str, Any]:

    """
    Analyze a URL for brand impersonation indicators.

    Existing integration remains compatible:

        analyze_brand(url)

        analyze_brand(url, claimed_brand="microsoft")

    Returns evidence-based findings and risk indicators.

    Does not establish maliciousness or brand ownership.
    """

    features = extract_url_features(value)

    if not features.get("valid_url"):

        return {
            "engine": "CyberLab AI Brand Guard",
            "engine_version": ENGINE_VERSION,
            "host": "",
            "claimed_brand": claimed_brand,
            "candidates": [],
            "signals": [],
            "risk_score": None,
            "risk_level": "Unknown",
            "status": "invalid_input",
            "error": features.get("reason"),
            "disclaimer": (
                "No security verdict can be produced "
                "from invalid input."
            )
        }

    host = features["host"]

    claimed = (
        str(claimed_brand).lower().strip()
        if claimed_brand
        else None
    )

    candidates = _brand_candidates(
        host,
        features,
        claimed
    )

    signals = []

    official_brands = [
        item["brand"]
        for item in candidates
        if item["official_match"]
    ]

    verified_official = bool(
        official_brands
    )

    # --------------------------------------------------------
    # IDN / PUNYCODE
    # --------------------------------------------------------

    if features["has_punycode"]:

        signals.append(
            _signal(
                "BG-001",
                "Punycode / IDN hostname detected",
                "medium",
                8,
                (
                    "Hostname contains an IDN "
                    "punycode label. This alone "
                    "does not imply phishing."
                )
            )
        )

    # --------------------------------------------------------
    # MIXED UNICODE SCRIPTS
    # --------------------------------------------------------

    if features["mixed_unicode_scripts"]:

        signals.append(
            _signal(
                "BG-002",
                "Mixed Unicode scripts detected",
                "high",
                18,
                (
                    "Hostname contains characters "
                    "from multiple writing systems."
                )
            )
        )

    # --------------------------------------------------------
    # URL AUTHORITY CONFUSION
    # --------------------------------------------------------

    if features["has_userinfo"]:

        signals.append(
            _signal(
                "BG-003",
                "URL authority confusion",
                "high",
                25,
                (
                    "URL contains user-info before "
                    "the destination hostname."
                )
            )
        )

    # --------------------------------------------------------
    # DIRECT IP HOST
    # --------------------------------------------------------

    if features["is_ip_host"]:

        signals.append(
            _signal(
                "BG-004",
                "Direct IP destination",
                "medium",
                10,
                (
                    "URL uses an IP address "
                    "instead of a DNS hostname."
                )
            )
        )

    # --------------------------------------------------------
    # NONSTANDARD PORT
    # --------------------------------------------------------

    if features["has_nonstandard_port"]:

        signals.append(
            _signal(
                "BG-005",
                "Nonstandard destination port",
                "low",
                4,
                (
                    "URL specifies a port other "
                    "than standard HTTP/HTTPS ports."
                )
            )
        )

    # --------------------------------------------------------
    # TLD CONTEXT
    # --------------------------------------------------------

    if features["suspicious_tld_hint"]:

        signals.append(
            _signal(
                "BG-006",
                "TLD requires contextual review",
                "low",
                3,
                (
                    "The TLD appears in a configurable "
                    "triage list. TLD choice alone "
                    "is not evidence of maliciousness."
                )
            )
        )

    # --------------------------------------------------------
    # SUBDOMAIN DEPTH
    # --------------------------------------------------------

    if features["subdomain_depth"] >= 4:

        signals.append(
            _signal(
                "BG-007",
                "Deep subdomain structure",
                "low",
                4,
                (
                    "Hostname contains multiple "
                    "nested subdomain labels."
                )
            )
        )

    # --------------------------------------------------------
    # BRAND IMPERSONATION
    # --------------------------------------------------------

    for candidate in candidates[:5]:

        brand = candidate["brand"]

        if candidate["official_match"]:
            continue

        similarity = candidate["similarity"]

        distance = candidate["edit_distance"]

        if not features["domain_parsing_reliable"]:
            continue

        if (
            similarity >= 85
            and distance <= 2
        ):

            signals.append(
                _signal(
                    "BG-008",
                    f"Possible {brand} typosquatting",
                    "high",
                    30,
                    (
                        f"Registered-domain label resembles "
                        f"{brand}; similarity {similarity}%, "
                        f"edit distance {distance}."
                    )
                )
            )

        elif (
            similarity >= 72
            and distance <= 3
        ):

            signals.append(
                _signal(
                    "BG-009",
                    f"Possible {brand} lookalike",
                    "medium",
                    16,
                    (
                        f"Domain resembles {brand}, "
                        "but ownership is unverified."
                    )
                )
            )

        # Brand keyword in the registered label
        # with extra login/security/payment words.

        label = features["domain_label"]

        if brand in _normalize_visual(label):

            lure_words = [
                keyword
                for keyword in LURE_KEYWORDS
                if keyword in label.lower()
            ]

            if lure_words:

                signals.append(
                    _signal(
                        "BG-010",
                        f"Possible {brand} combo-squatting",
                        "high",
                        25,
                        (
                            "Brand keyword is combined "
                            "with account/security-related "
                            "terms in the registered label."
                        )
                    )
                )

    # --------------------------------------------------------
    # DECEPTIVE BRAND SUBDOMAIN
    # --------------------------------------------------------

    if features["domain_parsing_reliable"]:

        subdomain = features["subdomain"].lower()

        for brand in BRANDS:

            if (
                brand in subdomain
                and not _official_match(
                    host,
                    BRANDS[brand]
                )
            ):

                signals.append(
                    _signal(
                        "BG-011",
                        f"Brand reference in subdomain: {brand}",
                        "high",
                        22,
                        (
                            "Brand appears in a subdomain, "
                            "but the registered domain "
                            "is not configured as official."
                        )
                    )
                )

    # --------------------------------------------------------
    # CLAIMED BRAND VERIFICATION
    # --------------------------------------------------------

    if claimed:

        if claimed not in BRANDS:

            signals.append(
                _signal(
                    "BG-012",
                    "Claimed brand is not configured",
                    "info",
                    0,
                    (
                        "The claimed brand is absent "
                        "from the local registry."
                    )
                )
            )

        elif not _official_match(
            host,
            BRANDS[claimed]
        ):

            signals.append(
                _signal(
                    "BG-013",
                    f"Claimed {claimed} brand not verified",
                    "medium",
                    15,
                    (
                        "Destination does not match "
                        "the configured official domains "
                        "for the claimed brand."
                    )
                )
            )

    # --------------------------------------------------------
    # FALSE POSITIVE SAFEGUARDS
    # --------------------------------------------------------

    # Avoid treating a configured official hostname
    # as an impersonation solely because it resembles
    # another brand.

    if verified_official:

        signals = [
            signal
            for signal in signals
            if signal["id"] not in {
                "BG-008",
                "BG-009",
                "BG-010",
                "BG-011"
            }
        ]

    # Remove exact duplicate findings.
    seen = set()
    unique_signals = []

    for signal in signals:

        key = (
            signal["id"],
            signal["finding"]
        )

        if key not in seen:
            seen.add(key)
            unique_signals.append(signal)

    signals = unique_signals

    # --------------------------------------------------------
    # RISK SCORING
    # --------------------------------------------------------

    # Cap contribution by signal family to avoid
    # inflating risk from multiple matching brands.

    family_scores = {}

    for signal in signals:

        identifier = signal["id"]

        family = {
            "BG-008": "brand_similarity",
            "BG-009": "brand_similarity",
            "BG-010": "brand_lure",
            "BG-011": "subdomain_brand",
            "BG-013": "claimed_brand"
        }.get(identifier, identifier)

        family_scores[family] = max(
            family_scores.get(family, 0),
            signal["risk_points"]
        )

    risk_score = _clamp(
        sum(family_scores.values())
    )

    if risk_score >= 70:
        risk_level = "High"

    elif risk_score >= 40:
        risk_level = "Elevated"

    elif risk_score >= 15:
        risk_level = "Moderate"

    else:
        risk_level = "Low Observed"

    # --------------------------------------------------------
    # EVIDENCE CONFIDENCE
    # --------------------------------------------------------

    confidence_score = 35

    if features["domain_parsing_reliable"]:
        confidence_score += 25

    if claimed in BRANDS:
        confidence_score += 10

    if candidates:
        confidence_score += 10

    if verified_official:
        confidence_score += 10

    confidence_score = _clamp(
        confidence_score
    )

    # Confidence is evidence completeness, not
    # probability that a URL is phishing.

    # --------------------------------------------------------
    # IOC EXTRACTION
    # --------------------------------------------------------

    iocs = {
        "hostname": host,
        "registered_domain":
            features["registered_domain"],
        "unicode_hostname":
            features["unicode_host"],
        "claimed_brand": claimed,
        "matched_brands": _unique([
            item["brand"]
            for item in candidates
        ])
    }

    # --------------------------------------------------------
    # SOC RECOMMENDATIONS
    # --------------------------------------------------------

    recommendations = [
        (
            "Correlate the domain with passive DNS, "
            "RDAP, TLS and threat-intelligence evidence."
        ),
        (
            "Do not treat visual similarity as "
            "proof of malicious intent."
        )
    ]

    if risk_score >= 40:

        recommendations.append(
            "Escalate the suspicious brand-domain "
            "relationship for analyst verification."
        )

    if features["has_punycode"]:

        recommendations.append(
            "Compare Unicode and punycode hostname "
            "representations for visual impersonation."
        )

    if claimed and not is_official_domain(
        value,
        claimed
    ):

        recommendations.append(
            "Verify the claimed organization through "
            "an independently trusted official channel."
        )

    if risk_score >= 70:

        recommendations.append(
            "Consider protective controls only "
            "after corroborating the findings "
            "and following organizational policy."
        )

    # --------------------------------------------------------
    # FINAL INVESTIGATION RESULT
    # --------------------------------------------------------

    result = {
        "engine": (
            "CyberLab AI Advanced Brand "
            "Impersonation Intelligence"
        ),
        "engine_version": ENGINE_VERSION,
        "generated_at": _now(),

        # Backward-compatible fields
        "host": host,
        "claimed_brand": claimed,
        "candidates": candidates[:5],
        "signals": signals,

        # Advanced fields
        "status": "completed",
        "risk_score": risk_score,
        "risk_level": risk_level,
        "analyst_confidence": {
            "score": confidence_score,
            "meaning": (
                "Heuristic evidence completeness; "
                "not phishing probability."
            )
        },
        "official_domain_match":
            verified_official,
        "official_brands":
            official_brands,
        "url_features":
            features,
        "iocs":
            iocs,
        "soc_recommendations":
            recommendations,
        "signal_count": len(signals),
        "limitations": [
            (
                "Brand registry entries are configured "
                "locally and may be incomplete."
            ),
            (
                "Brand resemblance does not establish "
                "malicious intent or ownership."
            ),
            (
                "Unicode confusable detection is "
                "heuristic and not exhaustive."
            ),
            (
                "No live DNS, RDAP, TLS or reputation "
                "lookup is performed by this module."
            ),
            (
                "A configured official domain match "
                "does not prove the website is safe."
            )
        ],
        "disclaimer": (
            "Similarity is a triage signal, not proof "
            "of impersonation. Verify ownership "
            "and context."
        )
    }

    fingerprint_payload = {
        "host": host,
        "claimed_brand": claimed,
        "candidates": result["candidates"],
        "signals": signals,
        "risk_score": risk_score,
        "url_features": features
    }

    result["evidence_fingerprint"] = _fingerprint(
        fingerprint_payload
    )

    return result


# ============================================================
# BATCH ANALYSIS
# ============================================================

def analyze_batch(
    urls: List[str],
    claimed_brand: Optional[str] = None,
    max_urls: int = 100
):

    if not isinstance(urls, list):
        raise TypeError("urls must be a list")

    max_urls = max(
        1,
        min(int(max_urls), 1000)
    )

    results = [
        analyze_brand(url, claimed_brand)
        for url in urls[:max_urls]
    ]

    distribution = {}

    for item in results:

        level = item.get(
            "risk_level",
            "Unknown"
        )

        distribution[level] = (
            distribution.get(level, 0) + 1
        )

    return {
        "engine": "CyberLab AI Brand Guard Batch",
        "engine_version": ENGINE_VERSION,
        "analyzed_count": len(results),
        "risk_distribution": distribution,
        "results": results
    }


# ============================================================
# BRAND REGISTRY MANAGEMENT
# ============================================================

def register_brand(
    brand: str,
    official_domains: List[str]
):

    brand = str(brand).lower().strip()

    if not re.fullmatch(
        r"[a-z0-9][a-z0-9_-]{1,49}",
        brand
    ):
        raise ValueError(
            "Invalid brand identifier"
        )

    if not isinstance(
        official_domains,
        list
    ):
        raise TypeError(
            "official_domains must be a list"
        )

    normalized = []

    for domain in official_domains:

        host = _host(domain)

        if not host:
            raise ValueError(
                f"Invalid official domain: {domain}"
            )

        normalized.append(host)

    if not normalized:
        raise ValueError(
            "At least one domain is required"
        )

    # Important: Only privileged administrators should
    # be allowed to modify the brand registry.

    BRANDS[brand] = _unique(
        normalized
    )

    return {
        "status": "registered",
        "brand": brand,
        "official_domains": BRANDS[brand]
    }


# ============================================================
# ENGINE CAPABILITIES
# ============================================================

def capabilities():

    return {
        "engine": "CyberLab AI Brand Guard",
        "version": ENGINE_VERSION,
        "mode": "passive_defensive",
        "registered_brands": len(BRANDS),
        "features": [
            "Brand impersonation analysis",
            "Typosquatting detection",
            "Edit-distance comparison",
            "Visual substitution heuristics",
            "Punycode and IDN detection",
            "Mixed-script detection",
            "Subdomain deception analysis",
            "Combo-squatting indicators",
            "Claimed-brand verification",
            "URL structural analysis",
            "Explainable risk scoring",
            "Evidence confidence",
            "IOC extraction",
            "SOC recommendations",
            "Evidence fingerprinting",
            "Batch URL analysis",
            "Configurable brand registry"
        ],
        "optional_dependencies": {
            "tldextract": (
                _TLD_EXTRACTOR is not None
            ),
            "idna": (
                idna is not None
            )
        },
        "network_activity": False,
        "trained_ml_model": False
    }


# ============================================================
# MAIN TEST
# ============================================================

if __name__ == "__main__":

    import json

    test_urls = [
        "https://microsoft.com",
        "https://micros0ft-login.example",
        "https://paypal.verify.example.com",
        "https://github.com",
        "https://google-security.example",
        "https://example.com"
    ]

    for url in test_urls:

        result = analyze_brand(url)

        print("=" * 60)
        print("URL:", url)
        print("Risk:", result["risk_level"])
        print("Score:", result["risk_score"])

        print(
            json.dumps(
                result["signals"],
                indent=2
            )
        )
