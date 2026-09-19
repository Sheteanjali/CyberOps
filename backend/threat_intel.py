# ============================================================
# File Name: threat_intel.py
# Project: AI-Powered Cybersecurity Simulator with
#          OSINT-Based Phishing Detection
# Description:
# Performs advanced real passive URL threat-intelligence analysis
# using VirusTotal when VT_API_KEY is configured. It returns live
# provider statistics, engine-level detections, categories,
# reputation, submission timeline, redirect metadata and evidence
# coverage. It never submits an unknown URL for scanning and never
# fabricates malicious/suspicious detection counts.
# ============================================================

import base64
import os
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests


VT_API_BASE = "https://www.virustotal.com/api/v3"
REQUEST_TIMEOUT = 12
MAX_ENGINE_RESULTS = 80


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
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def _virus_total_url_id(url):
    encoded = base64.urlsafe_b64encode(
        url.encode("utf-8")
    ).decode("ascii")

    return encoded.rstrip("=")


def _to_int(value, default=0):
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _safe_url(url):
    value = str(url or "").strip()

    if not value:
        return None, "URL is empty."

    try:
        parsed = urlparse(value)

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

        return value, None

    except Exception as exc:
        return None, (
            "Unable to parse URL: "
            + str(exc)[:160]
        )


def _extract_categories(attributes):
    categories = attributes.get(
        "categories",
        {}
    )

    if not isinstance(categories, dict):
        return []

    results = []

    for provider, category in categories.items():
        if category:
            results.append({
                "provider": str(provider),
                "category": str(category)
            })

    return results[:50]


def _extract_engine_results(attributes):
    """
    Return only actual provider engine results.

    Engines that classify the URL as malicious/suspicious are
    separated so the frontend can show exactly which providers
    produced the finding.
    """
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
        "available": True,
        "malicious_engines":
            malicious_engines[:MAX_ENGINE_RESULTS],
        "suspicious_engines":
            suspicious_engines[:MAX_ENGINE_RESULTS],
        "other_results":
            other_results[:MAX_ENGINE_RESULTS],
        "engine_result_count": len(raw)
    }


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
                f"{malicious} VirusTotal security engine(s) "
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
                "No malicious or suspicious classification was "
                "present in the returned VirusTotal analysis "
                "statistics at the time of this lookup."
            ),
            "evidence_type": "provider_observation"
        })

    if (
        reputation is not None
        and isinstance(reputation, (int, float))
        and reputation < 0
    ):
        indicators.append({
            "severity": "Low",
            "indicator":
                "VirusTotal community reputation score is negative.",
            "evidence_type": "community_reputation"
        })

    if total_engines == 0:
        indicators.append({
            "severity": "Info",
            "indicator":
                "VirusTotal returned no engine statistics.",
            "evidence_type": "coverage"
        })

    return indicators


def _build_verdict(malicious, suspicious, total_engines):
    """
    Provider-evidence summary only.

    This is intentionally not the project's final phishing verdict;
    risk_score.py correlates this evidence with URL/ML/OSINT data.
    """
    if total_engines <= 0:
        return "No provider classification available"

    if malicious >= 5:
        return "Malicious classifications returned"

    if malicious > 0:
        return "Some malicious classifications returned"

    if suspicious > 0:
        return "Suspicious classifications returned"

    return "No malicious classification returned"


def _coverage(attributes, stats, engine_data):
    checks = {
        "analysis_statistics": bool(stats),
        "engine_details":
            bool(engine_data.get("engine_result_count")),
        "categories":
            bool(attributes.get("categories")),
        "reputation":
            attributes.get("reputation") is not None,
        "submission_timeline":
            any(
                attributes.get(key) is not None
                for key in (
                    "first_submission_date",
                    "last_submission_date",
                    "last_analysis_date"
                )
            ),
        "http_metadata":
            any(
                attributes.get(key) is not None
                for key in (
                    "last_http_response_code",
                    "last_final_url",
                    "title"
                )
            )
    }

    completed = sum(
        1
        for value in checks.values()
        if value
    )

    return {
        "score": round(
            completed / len(checks) * 100
        ),
        "checks": checks,
        "meaning": (
            "Coverage shows which VirusTotal evidence families "
            "returned usable data. It is not a phishing probability."
        )
    }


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
    """
    Stable shape for unavailable/error results.

    Detection counts remain None when there is no actual report.
    """
    return {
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
        "reputation": None,
        "categories": [],
        "engine_results": {
            "available": False,
            "malicious_engines": [],
            "suspicious_engines": [],
            "other_results": [],
            "engine_result_count": 0
        },
        "security_indicators": [],
        "indicator_count": 0,
        "coverage": {
            "score": 0,
            "checks": {},
            "meaning":
                "No usable provider report was returned."
        },
        "message": message,
        "error": error
    }


def analyze_reputation(url):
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
                "VirusTotal threat intelligence is available, "
                "but VT_API_KEY is not configured."
            )
        )

    url_id = _virus_total_url_id(
        normalized_url
    )

    endpoint = (
        f"{VT_API_BASE}/urls/{url_id}"
    )

    headers = {
        "x-apikey": api_key,
        "Accept": "application/json"
    }

    try:
        # Passive lookup only. This code intentionally does not POST
        # the URL to /urls when the object is unknown.
        response = requests.get(
            endpoint,
            headers=headers,
            timeout=REQUEST_TIMEOUT
        )

        if response.status_code == 404:
            return _base_result(
                url=normalized_url,
                retrieved_at=retrieved_at,
                configured=True,
                lookup_performed=True,
                status="No existing report",
                message=(
                    "VirusTotal did not return an existing analysis "
                    "report. The URL was not submitted for scanning."
                )
            )

        if response.status_code in {
            401,
            403
        }:
            return _base_result(
                url=normalized_url,
                retrieved_at=retrieved_at,
                configured=True,
                lookup_performed=False,
                status="Authentication failed",
                error=(
                    "VirusTotal rejected the configured API key."
                )
            )

        if response.status_code == 429:
            retry_after = response.headers.get(
                "Retry-After"
            )

            result = _base_result(
                url=normalized_url,
                retrieved_at=retrieved_at,
                configured=True,
                lookup_performed=False,
                status="Rate limited",
                error=(
                    "VirusTotal API rate limit was reached."
                )
            )

            result["retry_after"] = retry_after
            return result

        response.raise_for_status()

        payload = response.json()
        data = payload.get("data", {})
        attributes = data.get(
            "attributes",
            {}
        )

        if not isinstance(attributes, dict):
            raise ValueError(
                "VirusTotal attributes object is invalid."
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

        categories = _extract_categories(
            attributes
        )

        coverage = _coverage(
            attributes,
            stats,
            engine_data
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

        return {
            "lookup_performed": True,
            "configured": True,
            "status": "Available",
            "source": "VirusTotal",
            "retrieved_at": retrieved_at,
            "url": normalized_url,

            "provider_object_id":
                data.get("id"),
            "provider_object_type":
                data.get("type"),

            # Provider evidence summary.
            "verdict": verdict,

            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "timeout": timeout_count,

            # Compatibility with risk_score.py / AI.
            "malicious_detections":
                malicious,
            "suspicious_detections":
                suspicious,
            "total_engines":
                total_engines,

            # Full analysis statistics as returned by VT.
            "analysis_stats": {
                str(key): _to_int(value)
                for key, value in stats.items()
            },

            # Engine-level evidence.
            "engine_results":
                engine_data,
            "malicious_engines":
                engine_data.get(
                    "malicious_engines",
                    []
                ),
            "suspicious_engines":
                engine_data.get(
                    "suspicious_engines",
                    []
                ),

            "reputation": reputation,
            "times_submitted":
                attributes.get("times_submitted"),

            # Keep raw Unix values for compatibility.
            "last_analysis_date":
                last_analysis,
            "last_submission_date":
                last_submission,
            "first_submission_date":
                first_submission,

            # Human-readable timestamps for frontend/report.
            "last_analysis_at":
                _unix_to_iso(last_analysis),
            "last_submission_at":
                _unix_to_iso(last_submission),
            "first_submission_at":
                _unix_to_iso(first_submission),

            # HTTP / redirect metadata from the existing VT object.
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
                attributes.get(
                    "last_final_url"
                ),
            "redirection_chain":
                attributes.get(
                    "redirection_chain",
                    []
                ),
            "title":
                attributes.get("title"),

            "categories": categories,

            "security_indicators":
                indicators,
            "indicator_count":
                len(indicators),

            "coverage": coverage,

            "privacy": {
                "unknown_url_submitted":
                    False,
                "lookup_only":
                    True
            },

            "error": None
        }

    except requests.Timeout:
        return _base_result(
            url=normalized_url,
            retrieved_at=retrieved_at,
            configured=True,
            lookup_performed=False,
            status="Unavailable",
            error="VirusTotal request timed out."
        )

    except requests.RequestException as exc:
        return _base_result(
            url=normalized_url,
            retrieved_at=retrieved_at,
            configured=True,
            lookup_performed=False,
            status="Unavailable",
            error=str(exc)[:300]
        )

    except (
        ValueError,
        TypeError,
        KeyError
    ) as exc:
        return _base_result(
            url=normalized_url,
            retrieved_at=retrieved_at,
            configured=True,
            lookup_performed=False,
            status="Unavailable",
            error=(
                "Unable to parse VirusTotal response: "
                + str(exc)[:200]
            )
        )
