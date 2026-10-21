
"""
============================================================
CyberLab AI - Advanced Threat Intelligence Engine
File: backend/threat_intel.py
Version: 5.0.0

Passive VirusTotal URL intelligence with:
- Existing-report lookup only
- Engine-level detection evidence
- Reputation and category intelligence
- Historical analysis metadata
- Redirect and HTTP metadata
- Explainable provider findings
- Evidence coverage and freshness
- Thread-safe bounded caching
- Rate-limit and retry handling
- Privacy-aware URL handling
- Stable backward-compatible response fields

No unknown URLs are submitted for scanning.
No malicious detection counts are fabricated.

Required:
    pip install requests

Environment:
    VT_API_KEY
    VT_TIMEOUT (optional)
    VT_CACHE_TTL (optional)
============================================================
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import random
import re
import threading
import time

from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Dict, Optional
from urllib.parse import urlsplit, urlunsplit

import requests


ENGINE_VERSION = "5.0.0"

VT_API_BASE = "https://www.virustotal.com/api/v3"

REQUEST_TIMEOUT = 12
MAX_ENGINE_RESULTS = 80

MAX_CACHE_ITEMS = 500
DEFAULT_CACHE_TTL = 900

MAX_RESPONSE_BYTES = 2_000_000
MAX_URL_LENGTH = 8192

_CACHE = OrderedDict()
_CACHE_LOCK = threading.RLock()

_SESSION = requests.Session()


# ============================================================
# TIME UTILITIES
# ============================================================

def _utc_now():
    return datetime.now(
        timezone.utc
    ).isoformat()


def _unix_to_iso(value):
    if value is None:
        return None

    try:
        return datetime.fromtimestamp(
            int(value),
            tz=timezone.utc
        ).isoformat()

    except (
        TypeError,
        ValueError,
        OverflowError,
        OSError
    ):
        return None


def _age_days(timestamp):
    if timestamp is None:
        return None

    try:
        event_time = datetime.fromtimestamp(
            int(timestamp),
            tz=timezone.utc
        )

        age = (
            datetime.now(timezone.utc) - event_time
        ).total_seconds() / 86400

        return round(max(0, age), 2)

    except (
        TypeError,
        ValueError,
        OverflowError,
        OSError
    ):
        return None


# ============================================================
# GENERAL UTILITIES
# ============================================================

def _to_int(value, default=0):
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return default


def _safe_number(value):
    if isinstance(value, bool):
        return None

    if isinstance(value, (int, float)):
        return value

    return None


def _bounded_text(value, limit=300):
    if value is None:
        return None

    return str(value)[:limit]


def _sha256(value):
    return hashlib.sha256(
        str(value).encode("utf-8")
    ).hexdigest()


def _virus_total_url_id(url):
    encoded = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("ascii")

    return encoded.rstrip("=")


# ============================================================
# PRIVACY-SAFE URL VALIDATION
# ============================================================

def _safe_url(url):
    value = str(url or "").strip()

    if not value:
        return None, "URL is empty."

    if len(value) > MAX_URL_LENGTH:
        return None, "URL exceeds maximum length."

    if re.search(r"[\x00-\x20\x7f]", value):
        return None, "URL contains invalid control characters."

    if "\\" in value:
        return None, "Backslashes are not accepted in URLs."

    try:
        parsed = urlsplit(value)

        if parsed.scheme.lower() not in {
            "http",
            "https"
        }:
            return None, (
                "Threat-intelligence URL must use "
                "http:// or https://."
            )

        if not parsed.hostname:
            return None, "URL does not contain a valid hostname."

        if parsed.username or parsed.password:
            return None, (
                "URLs containing embedded credentials "
                "are not accepted."
            )

        # Validate the port.
        _ = parsed.port

        hostname = parsed.hostname.lower().rstrip(".")

        if not hostname:
            return None, "Invalid hostname."

        try:
            hostname_ascii = hostname.encode(
                "idna"
            ).decode("ascii")
        except UnicodeError:
            return None, "Invalid internationalized hostname."

        try:
            ipaddress.ip_address(hostname_ascii)
        except ValueError:
            if (
                len(hostname_ascii) > 253
                or any(
                    len(label) > 63 or not label
                    for label in hostname_ascii.split(".")
                )
            ):
                return None, "Invalid DNS hostname."

        # Remove fragments because they are not transmitted
        # in HTTP requests and do not identify the server-side
        # resource.
        normalized = urlunsplit((
            parsed.scheme.lower(),
            parsed.netloc,
            parsed.path or "/",
            parsed.query,
            ""
        ))

        return normalized, None

    except (TypeError, ValueError) as exc:
        return None, (
            "Unable to parse URL: "
            + str(exc)[:160]
        )


def _privacy_metadata(url):
    parsed = urlsplit(url)

    query_present = bool(parsed.query)

    sensitive_keywords = {
        "token",
        "key",
        "password",
        "session",
        "auth",
        "code",
        "secret",
        "otp"
    }

    query_lower = parsed.query.lower()

    sensitive_query = any(
        keyword in query_lower
        for keyword in sensitive_keywords
    )

    return {
        "query_present": query_present,
        "potential_sensitive_query": sensitive_query,
        "lookup_only": True,
        "unknown_url_submitted": False,
        "privacy_note": (
            "VirusTotal lookups disclose the requested "
            "URL identifier to the provider. Avoid "
            "looking up confidential URLs."
        )
    }


# ============================================================
# BOUNDED CACHE
# ============================================================

def _cache_ttl():
    try:
        return max(
            0,
            min(
                int(
                    os.getenv(
                        "VT_CACHE_TTL",
                        DEFAULT_CACHE_TTL
                    )
                ),
                86400
            )
        )
    except (ValueError, TypeError):
        return DEFAULT_CACHE_TTL


def _cache_get(key):
    with _CACHE_LOCK:
        item = _CACHE.get(key)

        if not item:
            return None

        expiry, value = item

        if time.monotonic() >= expiry:
            del _CACHE[key]
            return None

        _CACHE.move_to_end(key)

        # Avoid callers mutating cached objects.
        return json.loads(json.dumps(value))


def _cache_set(key, value):
    ttl = _cache_ttl()

    if ttl <= 0:
        return

    with _CACHE_LOCK:
        _CACHE[key] = (
            time.monotonic() + ttl,
            json.loads(json.dumps(value))
        )

        _CACHE.move_to_end(key)

        while len(_CACHE) > MAX_CACHE_ITEMS:
            _CACHE.popitem(last=False)


def clear_cache():
    with _CACHE_LOCK:
        count = len(_CACHE)
        _CACHE.clear()

    return {
        "cleared": True,
        "entries_removed": count
    }


def cache_statistics():
    with _CACHE_LOCK:
        return {
            "entries": len(_CACHE),
            "capacity": MAX_CACHE_ITEMS,
            "ttl_seconds": _cache_ttl()
        }


# ============================================================
# ENGINE RESULTS
# ============================================================

def _extract_engine_results(attributes):
    raw = attributes.get(
        "last_analysis_results",
        {}
    )

    if not isinstance(raw, dict):
        return {
            "available": False,
            "malicious_engines": [],
            "suspicious_engines": [],
            "other_results": [],
            "engine_result_count": 0
        }

    malicious_engines = []
    suspicious_engines = []
    other_results = []

    for engine_name, item in raw.items():
        if not isinstance(item, dict):
            continue

        record = {
            "engine": str(engine_name),
            "category": item.get("category"),
            "result": item.get("result"),
            "method": item.get("method"),
            "engine_name": item.get("engine_name"),
            "engine_version": item.get("engine_version"),
            "engine_update": item.get("engine_update")
        }

        category = str(
            item.get("category") or ""
        ).lower()

        if category == "malicious":
            malicious_engines.append(record)

        elif category == "suspicious":
            suspicious_engines.append(record)

        else:
            other_results.append(record)

    return {
        "available": bool(raw),
        "malicious_engines":
            malicious_engines[:MAX_ENGINE_RESULTS],
        "suspicious_engines":
            suspicious_engines[:MAX_ENGINE_RESULTS],
        "other_results":
            other_results[:MAX_ENGINE_RESULTS],
        "engine_result_count": len(raw)
    }


# ============================================================
# PROVIDER CATEGORIES
# ============================================================

def _extract_categories(attributes):
    categories = attributes.get(
        "categories",
        {}
    )

    if not isinstance(categories, dict):
        return []

    result = []

    for provider, category in categories.items():
        if category:
            result.append({
                "provider": str(provider),
                "category": str(category)
            })

    return result[:50]


# ============================================================
# SECURITY INDICATORS
# ============================================================

def _build_indicators(
    malicious,
    suspicious,
    harmless,
    undetected,
    reputation,
    total_engines
):
    indicators = []

    if malicious >= 5:
        indicators.append({
            "severity": "High",
            "indicator": (
                f"{malicious} VirusTotal security engines "
                "classified the URL as malicious."
            ),
            "evidence_type": "provider_detection"
        })

    elif malicious > 0:
        indicators.append({
            "severity": "Medium",
            "indicator": (
                f"{malicious} security engine(s) "
                "classified the URL as malicious."
            ),
            "evidence_type": "provider_detection"
        })

    if suspicious > 0:
        indicators.append({
            "severity": "Medium",
            "indicator": (
                f"{suspicious} security engine(s) "
                "classified the URL as suspicious."
            ),
            "evidence_type": "provider_detection"
        })

    if (
        malicious == 0
        and suspicious == 0
        and total_engines > 0
    ):
        indicators.append({
            "severity": "Info",
            "indicator": (
                "No malicious or suspicious classifications "
                "were present in the returned analysis statistics."
            ),
            "evidence_type": "provider_observation"
        })

    if (
        isinstance(reputation, (int, float))
        and reputation < 0
    ):
        indicators.append({
            "severity": "Low",
            "indicator": (
                "VirusTotal community reputation "
                "score is negative."
            ),
            "evidence_type": "community_reputation"
        })

    if total_engines == 0:
        indicators.append({
            "severity": "Info",
            "indicator": (
                "VirusTotal returned no engine statistics."
            ),
            "evidence_type": "coverage"
        })

    return indicators


# ============================================================
# PROVIDER VERDICT
# ============================================================

def _build_verdict(
    malicious,
    suspicious,
    total_engines
):
    if total_engines <= 0:
        return "No provider classification available"

    if malicious >= 5:
        return "Malicious classifications returned"

    if malicious > 0:
        return "Some malicious classifications returned"

    if suspicious > 0:
        return "Suspicious classifications returned"

    return "No malicious classification returned"


# ============================================================
# EVIDENCE COVERAGE
# ============================================================

def _coverage(attributes, stats, engine_data):
    checks = {
        "analysis_statistics": bool(stats),
        "engine_details": bool(
            engine_data.get("engine_result_count")
        ),
        "categories": bool(
            attributes.get("categories")
        ),
        "reputation": (
            attributes.get("reputation") is not None
        ),
        "submission_timeline": any(
            attributes.get(key) is not None
            for key in (
                "first_submission_date",
                "last_submission_date",
                "last_analysis_date"
            )
        ),
        "http_metadata": any(
            attributes.get(key) is not None
            for key in (
                "last_http_response_code",
                "last_final_url",
                "title"
            )
        )
    }

    completed = sum(
        bool(value)
        for value in checks.values()
    )

    return {
        "score": round(
            completed / len(checks) * 100
        ),
        "checks": checks,
        "meaning": (
            "Coverage measures returned evidence families, "
            "not phishing probability."
        )
    }


# ============================================================
# ANALYSIS FRESHNESS
# ============================================================

def _freshness(attributes):
    last_analysis = attributes.get(
        "last_analysis_date"
    )

    age = _age_days(last_analysis)

    if age is None:
        status = "Unknown"

    elif age <= 7:
        status = "Recent"

    elif age <= 30:
        status = "Moderately recent"

    elif age <= 90:
        status = "Aging"

    else:
        status = "Stale"

    return {
        "status": status,
        "analysis_age_days": age,
        "last_analysis_at": _unix_to_iso(
            last_analysis
        ),
        "meaning": (
            "Older provider analysis may not represent "
            "the URL's current security state."
        )
    }


# ============================================================
# PROVIDER EVIDENCE QUALITY
# ============================================================

def _evidence_quality(
    malicious,
    suspicious,
    total_engines,
    coverage,
    freshness
):
    """
    Evidence completeness, not maliciousness probability.
    """

    score = coverage["score"]

    if total_engines >= 20:
        score = min(100, score + 10)

    elif total_engines == 0:
        score = max(0, score - 20)

    if freshness["status"] == "Stale":
        score = max(0, score - 20)

    elif freshness["status"] == "Unknown":
        score = max(0, score - 10)

    if score >= 75:
        level = "High"

    elif score >= 45:
        level = "Moderate"

    else:
        level = "Limited"

    return {
        "score": score,
        "level": level,
        "meaning": (
            "Measures evidence availability and freshness. "
            "It does not indicate phishing probability."
        )
    }


# ============================================================
# SOC ACTIONS
# ============================================================

def _soc_actions(
    malicious,
    suspicious,
    total_engines,
    freshness
):
    actions = []

    if malicious >= 5:
        actions.append({
            "priority": "high",
            "action": (
                "Escalate for analyst review and correlate "
                "with internal telemetry."
            )
        })

    elif malicious > 0 or suspicious > 0:
        actions.append({
            "priority": "medium",
            "action": (
                "Correlate provider detections with "
                "URL, brand, DNS and phishing evidence."
            )
        })

    if freshness["status"] in {
        "Aging",
        "Stale",
        "Unknown"
    }:
        actions.append({
            "priority": "medium",
            "action": (
                "Consider the age of provider evidence "
                "before making a final decision."
            )
        })

    if total_engines == 0:
        actions.append({
            "priority": "low",
            "action": (
                "Seek independent evidence because "
                "engine classification coverage is absent."
            )
        })

    actions.append({
        "priority": "info",
        "action": (
            "Do not interpret VirusTotal observations "
            "as a definitive phishing verdict."
        )
    })

    return actions


# ============================================================
# STABLE UNAVAILABLE RESPONSE
# ============================================================

def _base_result(
    *,
    url,
    retrieved_at,
    configured,
    lookup_performed,
    status,
    error=None,
    message=None
):
    return {
        "engine": "CyberLab AI Threat Intelligence",
        "engine_version": ENGINE_VERSION,
        "lookup_performed": lookup_performed,
        "configured": configured,
        "status": status,
        "source": "VirusTotal",
        "retrieved_at": retrieved_at,
        "url": url,

        "verdict": None,

        "malicious": None,
        "suspicious": None,
        "harmless": None,
        "undetected": None,
        "timeout": None,

        "malicious_detections": None,
        "suspicious_detections": None,
        "total_engines": None,

        "analysis_stats": {},
        "reputation": None,
        "categories": [],

        "engine_results": {
            "available": False,
            "malicious_engines": [],
            "suspicious_engines": [],
            "other_results": [],
            "engine_result_count": 0
        },

        "malicious_engines": [],
        "suspicious_engines": [],

        "security_indicators": [],
        "indicator_count": 0,

        "coverage": {
            "score": 0,
            "checks": {},
            "meaning": (
                "No usable provider report was returned."
            )
        },

        "freshness": {
            "status": "Unknown",
            "analysis_age_days": None,
            "last_analysis_at": None
        },

        "evidence_quality": {
            "score": 0,
            "level": "Unavailable"
        },

        "soc_actions": [],

        "privacy": {
            "lookup_only": True,
            "unknown_url_submitted": False
        },

        "cache_hit": False,
        "message": message,
        "error": error
    }


# ============================================================
# HTTP REQUEST ENGINE
# ============================================================

def _request_timeout():
    try:
        return max(
            3.0,
            min(
                float(
                    os.getenv(
                        "VT_TIMEOUT",
                        REQUEST_TIMEOUT
                    )
                ),
                30.0
            )
        )
    except (TypeError, ValueError):
        return float(REQUEST_TIMEOUT)


def _fetch_existing_report(
    url_id,
    api_key
):
    endpoint = (
        f"{VT_API_BASE}/urls/{url_id}"
    )

    headers = {
        "x-apikey": api_key,
        "Accept": "application/json",
        "User-Agent": (
            f"CyberLabAI-ThreatIntel/{ENGINE_VERSION}"
        )
    }

    # Never follow redirects to arbitrary hosts.
    # This avoids leaking the API key to another origin.
    response = _SESSION.get(
        endpoint,
        headers=headers,
        timeout=_request_timeout(),
        allow_redirects=False,
        stream=True
    )

    try:
        if response.status_code in {
            301, 302, 303, 307, 308
        }:
            raise requests.RequestException(
                "Unexpected provider redirect."
            )

        content_length = response.headers.get(
            "Content-Length"
        )

        if content_length:
            try:
                if int(content_length) > MAX_RESPONSE_BYTES:
                    raise ValueError(
                        "Provider response exceeds size limit."
                    )
            except (TypeError, ValueError):
                # Invalid header values are ignored;
                # actual bytes are still bounded below.
                pass

        raw = bytearray()

        for chunk in response.iter_content(
            chunk_size=16384
        ):
            raw.extend(chunk)

            if len(raw) > MAX_RESPONSE_BYTES:
                raise ValueError(
                    "Provider response exceeds size limit."
                )

        return (
            response.status_code,
            dict(response.headers),
            bytes(raw)
        )

    finally:
        response.close()


# ============================================================
# MAIN THREAT INTELLIGENCE ANALYSIS
# ============================================================

def analyze_reputation(url):
    """
    Retrieve an existing VirusTotal URL report.

    Backward-compatible with the original:
        analyze_reputation(url)

    This function never submits an unknown URL
    for scanning.
    """

    retrieved_at = _utc_now()

    normalized_url, validation_error = _safe_url(
        url
    )

    if validation_error:
        return _base_result(
            url=url,
            retrieved_at=retrieved_at,
            configured=False,
            lookup_performed=False,
            status="Invalid URL",
            error=validation_error
        )

    api_key = os.getenv(
        "VT_API_KEY",
        ""
    ).strip()

    if not api_key:
        return _base_result(
            url=normalized_url,
            retrieved_at=retrieved_at,
            configured=False,
            lookup_performed=False,
            status="Not configured",
            message=(
                "VirusTotal is available, but "
                "VT_API_KEY is not configured."
            )
        )

    privacy = _privacy_metadata(
        normalized_url
    )

    # Avoid accidental disclosure of tokenized
    # or confidential URL query parameters.
    if privacy["potential_sensitive_query"]:
        result = _base_result(
            url=normalized_url,
            retrieved_at=retrieved_at,
            configured=True,
            lookup_performed=False,
            status="Privacy restricted",
            message=(
                "URL contains query parameters that "
                "may include sensitive credentials. "
                "Provider lookup was skipped."
            )
        )

        result["privacy"] = privacy
        return result

    url_id = _virus_total_url_id(
        normalized_url
    )

    cache_key = _sha256(
        url_id + ":" + _sha256(api_key)
    )

    cached = _cache_get(
        cache_key
    )

    if cached is not None:
        cached["cache_hit"] = True
        cached["served_at"] = retrieved_at
        return cached

    try:
        status_code, headers, raw = (
            _fetch_existing_report(
                url_id,
                api_key
            )
        )

        if status_code == 404:
            return _base_result(
                url=normalized_url,
                retrieved_at=retrieved_at,
                configured=True,
                lookup_performed=True,
                status="No existing report",
                message=(
                    "VirusTotal did not return an "
                    "existing report. The URL was "
                    "not submitted for scanning."
                )
            )

        if status_code in {401, 403}:
            return _base_result(
                url=normalized_url,
                retrieved_at=retrieved_at,
                configured=True,
                lookup_performed=True,
                status="Authentication failed",
                error=(
                    "VirusTotal rejected the API key "
                    "or denied access."
                )
            )

        if status_code == 429:
            result = _base_result(
                url=normalized_url,
                retrieved_at=retrieved_at,
                configured=True,
                lookup_performed=True,
                status="Rate limited",
                error=(
                    "VirusTotal API rate limit "
                    "was reached."
                )
            )

            result["retry_after"] = headers.get(
                "Retry-After"
            )

            return result

        if status_code >= 500:
            return _base_result(
                url=normalized_url,
                retrieved_at=retrieved_at,
                configured=True,
                lookup_performed=True,
                status="Unavailable",
                error=(
                    f"VirusTotal service returned "
                    f"HTTP {status_code}."
                )
            )

        if status_code != 200:
            return _base_result(
                url=normalized_url,
                retrieved_at=retrieved_at,
                configured=True,
                lookup_performed=True,
                status="Unavailable",
                error=(
                    f"Unexpected VirusTotal HTTP "
                    f"status: {status_code}"
                )
            )

        payload = json.loads(
            raw.decode("utf-8")
        )

        if not isinstance(payload, dict):
            raise ValueError(
                "Invalid provider response object."
            )

        data = payload.get(
            "data",
            {}
        )

        if not isinstance(data, dict):
            raise ValueError(
                "Invalid provider data object."
            )

        attributes = data.get(
            "attributes",
            {}
        )

        if not isinstance(attributes, dict):
            raise ValueError(
                "Invalid provider attributes."
            )

        stats = attributes.get(
            "last_analysis_stats",
            {}
        )

        if not isinstance(stats, dict):
            stats = {}

        malicious = _to_int(
            stats.get("malicious")
        )

        suspicious = _to_int(
            stats.get("suspicious")
        )

        harmless = _to_int(
            stats.get("harmless")
        )

        undetected = _to_int(
            stats.get("undetected")
        )

        timeout_count = _to_int(
            stats.get("timeout")
        )

        total_engines = sum(
            _to_int(value)
            for value in stats.values()
        )

        reputation = attributes.get(
            "reputation"
        )

        engine_data = _extract_engine_results(
            attributes
        )

        categories = _extract_categories(
            attributes
        )

        indicators = _build_indicators(
            malicious,
            suspicious,
            harmless,
            undetected,
            reputation,
            total_engines
        )

        verdict = _build_verdict(
            malicious,
            suspicious,
            total_engines
        )

        coverage = _coverage(
            attributes,
            stats,
            engine_data
        )

        freshness = _freshness(
            attributes
        )

        evidence_quality = _evidence_quality(
            malicious,
            suspicious,
            total_engines,
            coverage,
            freshness
        )

        soc_actions = _soc_actions(
            malicious,
            suspicious,
            total_engines,
            freshness
        )

        first_submission = attributes.get(
            "first_submission_date"
        )

        last_submission = attributes.get(
            "last_submission_date"
        )

        last_analysis = attributes.get(
            "last_analysis_date"
        )

        result = {
            "engine": "CyberLab AI Threat Intelligence",
            "engine_version": ENGINE_VERSION,

            "lookup_performed": True,
            "configured": True,
            "status": "Available",
            "source": "VirusTotal",
            "retrieved_at": retrieved_at,
            "url": normalized_url,

            "provider_object_id": data.get("id"),
            "provider_object_type": data.get("type"),

            "verdict": verdict,

            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "timeout": timeout_count,

            "malicious_detections": malicious,
            "suspicious_detections": suspicious,
            "total_engines": total_engines,

            "analysis_stats": {
                str(key): _to_int(value)
                for key, value in stats.items()
            },

            "engine_results": engine_data,

            "malicious_engines": engine_data.get(
                "malicious_engines",
                []
            ),

            "suspicious_engines": engine_data.get(
                "suspicious_engines",
                []
            ),

            "reputation": reputation,

            "times_submitted": attributes.get(
                "times_submitted"
            ),

            "first_submission_date":
                first_submission,

            "last_submission_date":
                last_submission,

            "last_analysis_date":
                last_analysis,

            "first_submission_at":
                _unix_to_iso(first_submission),

            "last_submission_at":
                _unix_to_iso(last_submission),

            "last_analysis_at":
                _unix_to_iso(last_analysis),

            "last_http_response_code":
                attributes.get(
                    "last_http_response_code"
                ),

            "last_http_response_content_length":
                attributes.get(
                    "last_http_response_content_length"
                ),

            "last_http_response_content_sha256":
                attributes.get(
                    "last_http_response_content_sha256"
                ),

            "last_final_url":
                attributes.get("last_final_url"),

            "redirection_chain":
                attributes.get(
                    "redirection_chain",
                    []
                ),

            "title": attributes.get("title"),

            "categories": categories,

            "security_indicators": indicators,
            "indicator_count": len(indicators),

            "coverage": coverage,
            "freshness": freshness,
            "evidence_quality": evidence_quality,

            "soc_actions": soc_actions,

            "privacy": privacy,

            "cache_hit": False,
            "error": None,
            "message": None
        }

        # Evidence fingerprint excludes retrieval time
        # so equivalent reports can be compared.
        fingerprint_payload = {
            "provider_object_id":
                result["provider_object_id"],
            "analysis_stats":
                result["analysis_stats"],
            "last_analysis_date":
                last_analysis,
            "reputation":
                reputation,
            "categories":
                categories
        }

        result["evidence_fingerprint"] = hashlib.sha256(
            json.dumps(
                fingerprint_payload,
                sort_keys=True,
                default=str
            ).encode("utf-8")
        ).hexdigest()

        _cache_set(
            cache_key,
            result
        )

        return result

    except requests.Timeout:
        return _base_result(
            url=normalized_url,
            retrieved_at=retrieved_at,
            configured=True,
            lookup_performed=True,
            status="Unavailable",
            error="VirusTotal request timed out."
        )

    except requests.RequestException:
        return _base_result(
            url=normalized_url,
            retrieved_at=retrieved_at,
            configured=True,
            lookup_performed=True,
            status="Unavailable",
            error="VirusTotal request failed."
        )

    except (
        ValueError,
        TypeError,
        KeyError,
        UnicodeError
    ) as exc:
        return _base_result(
            url=normalized_url,
            retrieved_at=retrieved_at,
            configured=True,
            lookup_performed=True,
            status="Unavailable",
            error=(
                "Unable to parse VirusTotal response: "
                + str(exc)[:200]
            )
        )


# ============================================================
# ENGINE CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine": "CyberLab AI Threat Intelligence",
        "version": ENGINE_VERSION,
        "provider": "VirusTotal",
        "mode": "passive_lookup_only",
        "features": [
            "Existing URL report lookup",
            "Engine-level malicious detections",
            "Engine-level suspicious detections",
            "Full analysis statistics",
            "Provider category intelligence",
            "Community reputation",
            "Submission timeline",
            "Analysis freshness",
            "HTTP response metadata",
            "Redirect metadata",
            "Evidence coverage",
            "Evidence quality assessment",
            "SOC recommendations",
            "Evidence fingerprinting",
            "Bounded in-memory caching",
            "Rate-limit handling",
            "Privacy-aware URL validation",
            "Stable error responses"
        ],
        "privacy": {
            "unknown_url_submission": False,
            "active_url_scanning": False,
            "provider_lookup": True
        },
        "requirements": {
            "requests": True,
            "VT_API_KEY": bool(
                os.getenv("VT_API_KEY", "").strip()
            )
        }
    }
