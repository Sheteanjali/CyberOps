"""CyberLab AI: existing-report-only VirusTotal URL intelligence.

No URL is submitted for scanning. The URL identifier is disclosed to VirusTotal
when a lookup is made; do not use confidential URLs.
"""
from __future__ import annotations

import base64
import copy
import hashlib
import ipaddress
import json
import math
import os
import re
import threading
import time
from collections import OrderedDict
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import requests

ENGINE_VERSION = "5.1.0"
VT_API_BASE = "https://www.virustotal.com/api/v3"
REQUEST_TIMEOUT = 12
MAX_ENGINE_RESULTS = 80
MAX_CACHE_ITEMS = 500
DEFAULT_CACHE_TTL = 900
MAX_RESPONSE_BYTES = 2_000_000
MAX_URL_LENGTH = 8192
_CACHE = OrderedDict()
_CACHE_LOCK = threading.RLock()
_SENSITIVE = re.compile(r"(?:token|api[_-]?key|password|passwd|session|auth|code|secret|otp|jwt|access[_-]?key|signature|sig|credential)", re.I)
_HOST_LABEL = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


def _unix_to_iso(value):
    try:
        return datetime.fromtimestamp(int(value), timezone.utc).isoformat() if value is not None else None
    except (ValueError, TypeError, OverflowError, OSError):
        return None


def _age_days(value):
    try:
        return round(max(0.0, (time.time() - int(value)) / 86400), 2) if value is not None else None
    except (ValueError, TypeError, OverflowError):
        return None


def _to_int(value, default=0):
    try:
        if isinstance(value, bool):
            return default
        return max(0, int(value))
    except (ValueError, TypeError, OverflowError):
        return default


def _safe_number(value):
    return value if isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value) else None


def _bounded_text(value, limit=300):
    return None if value is None else str(value)[:limit]


def _sha256(value):
    return hashlib.sha256(str(value).encode("utf-8")).hexdigest()


def _virus_total_url_id(url):
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _safe_url(url):
    if not isinstance(url, str):
        return None, "URL must be a string."
    value = url.strip()
    if not value or len(value) > MAX_URL_LENGTH:
        return None, "URL is empty or exceeds the maximum length."
    if re.search(r"[\x00-\x20\x7f\\]", value):
        return None, "URL contains forbidden whitespace, control characters, or backslashes."
    try:
        parsed = urlsplit(value)
        if parsed.scheme.lower() not in ("http", "https") or not parsed.netloc or not parsed.hostname:
            return None, "A complete HTTP/HTTPS URL is required."
        if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
            return None, "Credential-bearing URLs are not accepted."
        port = parsed.port  # force malformed port detection
        host = parsed.hostname.lower().rstrip(".")
        if "%" in host:
            return None, "Scoped IP addresses are not supported."
        try:
            ip = ipaddress.ip_address(host)
            ascii_host = str(ip)
        except ValueError:
            ascii_host = host.encode("idna").decode("ascii").lower()
            if len(ascii_host) > 253 or not all(_HOST_LABEL.fullmatch(p) for p in ascii_host.split(".")):
                return None, "Invalid DNS hostname."
        if ":" in ascii_host:  # IPv6 netloc requires brackets
            authority = f"[{ascii_host}]"
        else:
            authority = ascii_host
        if port is not None:
            authority += f":{port}"
        normalized = urlunsplit((parsed.scheme.lower(), authority, parsed.path or "/", parsed.query, ""))
        if len(normalized) > MAX_URL_LENGTH:
            return None, "Normalized URL exceeds the maximum length."
        return normalized, None
    except (ValueError, TypeError, UnicodeError) as exc:
        return None, "Invalid URL: " + str(exc)[:120]


def _privacy_metadata(url):
    parsed = urlsplit(url)
    params = parse_qsl(parsed.query, keep_blank_values=True)
    sensitive = any(_SENSITIVE.search(k) for k, _ in params)
    # Sensitive path segments may contain bearer tokens or private identifiers;
    # users should opt in to lookup of such URLs outside this module.
    return {
        "query_present": bool(parsed.query),
        "potential_sensitive_query": sensitive,
        "lookup_only": True,
        "unknown_url_submitted": False,
        "privacy_note": "A VirusTotal lookup discloses a URL identifier to the provider; avoid confidential URLs.",
    }


def _cache_ttl():
    try:
        return max(0, min(86400, int(os.getenv("VT_CACHE_TTL", DEFAULT_CACHE_TTL))))
    except (TypeError, ValueError):
        return DEFAULT_CACHE_TTL


def _cache_get(key):
    with _CACHE_LOCK:
        item = _CACHE.get(key)
        if item is None:
            return None
        expires, result = item
        if time.monotonic() >= expires:
            del _CACHE[key]
            return None
        _CACHE.move_to_end(key)
        return copy.deepcopy(result)


def _cache_set(key, value):
    ttl = _cache_ttl()
    if ttl <= 0:
        return
    with _CACHE_LOCK:
        _CACHE[key] = (time.monotonic() + ttl, copy.deepcopy(value))
        _CACHE.move_to_end(key)
        while len(_CACHE) > MAX_CACHE_ITEMS:
            _CACHE.popitem(last=False)


def clear_cache():
    with _CACHE_LOCK:
        n = len(_CACHE)
        _CACHE.clear()
    return {"cleared": True, "entries_removed": n}


def cache_statistics():
    with _CACHE_LOCK:
        expired = [k for k, (deadline, _) in _CACHE.items() if deadline <= time.monotonic()]
        for k in expired:
            _CACHE.pop(k, None)
        return {"entries": len(_CACHE), "capacity": MAX_CACHE_ITEMS, "ttl_seconds": _cache_ttl()}


def _extract_engine_results(attributes):
    raw = attributes.get("last_analysis_results")
    if not isinstance(raw, dict):
        raw = {}
    buckets = {"malicious_engines": [], "suspicious_engines": [], "other_results": []}
    for name, item in raw.items():
        if not isinstance(item, dict):
            continue
        record = {"engine": str(name), **{key: _bounded_text(item.get(key)) for key in ("category", "result", "method", "engine_name", "engine_version", "engine_update")}}
        category = str(item.get("category") or "").lower()
        bucket = "malicious_engines" if category == "malicious" else "suspicious_engines" if category == "suspicious" else "other_results"
        if len(buckets[bucket]) < MAX_ENGINE_RESULTS:
            buckets[bucket].append(record)
    return {"available": bool(raw), **buckets, "engine_result_count": len(raw)}


def _extract_categories(attributes):
    categories = attributes.get("categories")
    if not isinstance(categories, dict):
        return []
    return [{"provider": str(k), "category": _bounded_text(v)} for k, v in list(categories.items())[:50] if v]


def _build_indicators(malicious, suspicious, harmless, undetected, reputation, total_engines):
    indicators = []
    if malicious:
        indicators.append({"severity": "High" if malicious >= 5 else "Medium", "indicator": f"{malicious} VirusTotal engine(s) classified the URL as malicious.", "evidence_type": "provider_detection"})
    if suspicious:
        indicators.append({"severity": "Medium", "indicator": f"{suspicious} engine(s) classified the URL as suspicious.", "evidence_type": "provider_detection"})
    if total_engines and not (malicious or suspicious):
        indicators.append({"severity": "Info", "indicator": "No malicious or suspicious classifications in returned statistics; this does not establish safety.", "evidence_type": "provider_observation"})
    if _safe_number(reputation) is not None and reputation < 0:
        indicators.append({"severity": "Low", "indicator": "VirusTotal community reputation is negative.", "evidence_type": "community_reputation"})
    if not total_engines:
        indicators.append({"severity": "Info", "indicator": "No engine statistics were returned.", "evidence_type": "coverage"})
    return indicators


def _build_verdict(malicious, suspicious, total_engines):
    if not total_engines:
        return "No provider classification available"
    if malicious >= 5:
        return "Malicious classifications returned"
    if malicious:
        return "Some malicious classifications returned"
    if suspicious:
        return "Suspicious classifications returned"
    return "No malicious classification returned"


def _coverage(attributes, stats, engine_data):
    checks = {
        "analysis_statistics": bool(stats),
        "engine_details": bool(engine_data.get("engine_result_count")),
        "categories": bool(attributes.get("categories")),
        "reputation": attributes.get("reputation") is not None,
        "submission_timeline": any(attributes.get(k) is not None for k in ("first_submission_date", "last_submission_date", "last_analysis_date")),
        "http_metadata": any(attributes.get(k) is not None for k in ("last_http_response_code", "last_final_url", "title")),
    }
    return {"score": round(100 * sum(checks.values()) / len(checks)), "checks": checks, "meaning": "Coverage is evidence completeness, not phishing probability."}


def _freshness(attributes):
    timestamp = attributes.get("last_analysis_date")
    age = _age_days(timestamp)
    status = "Unknown" if age is None else "Recent" if age <= 7 else "Moderately recent" if age <= 30 else "Aging" if age <= 90 else "Stale"
    return {"status": status, "analysis_age_days": age, "last_analysis_at": _unix_to_iso(timestamp), "meaning": "Old provider reports may not reflect current URL safety."}


def _evidence_quality(malicious, suspicious, total_engines, coverage, freshness):
    score = coverage["score"]
    score += 10 if total_engines >= 20 else -20 if total_engines == 0 else 0
    score -= 20 if freshness["status"] == "Stale" else 10 if freshness["status"] == "Unknown" else 0
    score = max(0, min(100, score))
    return {"score": score, "level": "High" if score >= 75 else "Moderate" if score >= 45 else "Limited", "meaning": "Evidence availability/freshness only, not maliciousness probability."}


def _soc_actions(malicious, suspicious, total_engines, freshness):
    actions = []
    if malicious >= 5:
        actions.append({"priority": "high", "action": "Escalate for analyst review and correlate with internal telemetry."})
    elif malicious or suspicious:
        actions.append({"priority": "medium", "action": "Correlate detections with URL, brand, DNS and phishing evidence."})
    if freshness["status"] in ("Aging", "Stale", "Unknown"):
        actions.append({"priority": "medium", "action": "Consider provider evidence age before final decisions."})
    if total_engines == 0:
        actions.append({"priority": "low", "action": "Seek independent evidence; provider engine classifications are absent."})
    actions.append({"priority": "info", "action": "VirusTotal observations are not definitive phishing verdicts."})
    return actions


def _base_result(*, url, retrieved_at, configured, lookup_performed, status, error=None, message=None):
    return {
        "engine": "CyberLab AI Threat Intelligence", "engine_version": ENGINE_VERSION,
        "lookup_performed": lookup_performed, "configured": configured, "status": status,
        "source": "VirusTotal", "retrieved_at": retrieved_at, "url": url, "verdict": None,
        "malicious": None, "suspicious": None, "harmless": None, "undetected": None, "timeout": None,
        "malicious_detections": None, "suspicious_detections": None, "total_engines": None,
        "analysis_stats": {}, "reputation": None, "categories": [],
        "engine_results": {"available": False, "malicious_engines": [], "suspicious_engines": [], "other_results": [], "engine_result_count": 0},
        "malicious_engines": [], "suspicious_engines": [],
        "security_indicators": [], "indicator_count": 0,
        "coverage": {"score": 0, "checks": {}, "meaning": "No usable provider report returned."},
        "freshness": {"status": "Unknown", "analysis_age_days": None, "last_analysis_at": None},
        "evidence_quality": {"score": 0, "level": "Unavailable"}, "soc_actions": [],
        "privacy": {"lookup_only": True, "unknown_url_submitted": False},
        "cache_hit": False, "message": message, "error": error,
    }


def _request_timeout():
    try:
        value = float(os.getenv("VT_TIMEOUT", REQUEST_TIMEOUT))
        return min(30.0, max(3.0, value)) if math.isfinite(value) else float(REQUEST_TIMEOUT)
    except (TypeError, ValueError):
        return float(REQUEST_TIMEOUT)


def _fetch_existing_report(url_id, api_key):
    endpoint = f"{VT_API_BASE}/urls/{url_id}"
    headers = {"x-apikey": api_key, "Accept": "application/json", "User-Agent": f"CyberLabAI-ThreatIntel/{ENGINE_VERSION}"}
    # No shared session: avoid shared mutable headers/cookies across concurrent calls.
    with requests.get(endpoint, headers=headers, timeout=_request_timeout(), allow_redirects=False, stream=True) as response:
        if response.status_code in (301, 302, 303, 307, 308):
            raise requests.RequestException("Unexpected provider redirect.")
        content_length = response.headers.get("Content-Length")
        if content_length:
            try:
                if int(content_length) > MAX_RESPONSE_BYTES:
                    raise ValueError("Provider response exceeds size limit.")
            except ValueError as exc:
                if "exceeds size limit" in str(exc):
                    raise
        raw = bytearray()
        for chunk in response.iter_content(chunk_size=16384):
            raw.extend(chunk)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise ValueError("Provider response exceeds size limit.")
        return response.status_code, dict(response.headers), bytes(raw)


def analyze_reputation(url):
    retrieved_at = _utc_now()
    normalized, error = _safe_url(url)
    if error:
        return _base_result(url=_bounded_text(url, 300), retrieved_at=retrieved_at, configured=False, lookup_performed=False, status="Invalid URL", error=error)
    api_key = os.getenv("VT_API_KEY", "").strip()
    if not api_key:
        return _base_result(url=normalized, retrieved_at=retrieved_at, configured=False, lookup_performed=False, status="Not configured", message="Set VT_API_KEY to enable existing-report lookups.")
    privacy = _privacy_metadata(normalized)
    if privacy["potential_sensitive_query"]:
        result = _base_result(url="[redacted sensitive URL]", retrieved_at=retrieved_at, configured=True, lookup_performed=False, status="Privacy restricted", message="Sensitive query parameter detected; provider lookup skipped.")
        result["privacy"] = privacy
        return result
    url_id = _virus_total_url_id(normalized)
    cache_key = _sha256(url_id + ":" + _sha256(api_key))
    cached = _cache_get(cache_key)
    if cached is not None:
        cached.update(cache_hit=True, served_at=retrieved_at)
        return cached
    try:
        status_code, headers, raw = _fetch_existing_report(url_id, api_key)
        if status_code != 200:
            statuses = {404: "No existing report", 401: "Authentication failed", 403: "Authentication failed", 429: "Rate limited"}
            status = statuses.get(status_code, "Unavailable")
            message = "No existing report; URL was not submitted for scanning." if status_code == 404 else None
            result = _base_result(url=normalized, retrieved_at=retrieved_at, configured=True, lookup_performed=True, status=status, message=message, error=None if status_code == 404 else f"VirusTotal returned HTTP {status_code}.")
            if status_code == 429:
                result["retry_after"] = _bounded_text(headers.get("Retry-After"), 100)
            return result
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict) or not isinstance(payload.get("data"), dict):
            raise ValueError("Missing provider data object.")
        data = payload["data"]
        attributes = data.get("attributes")
        if not isinstance(attributes, dict):
            raise ValueError("Missing provider attributes.")
        stats = attributes.get("last_analysis_stats")
        if not isinstance(stats, dict):
            stats = {}
        clean_stats = {str(k): _to_int(v) for k, v in stats.items()}
        malicious = clean_stats.get("malicious", 0)
        suspicious = clean_stats.get("suspicious", 0)
        harmless = clean_stats.get("harmless", 0)
        undetected = clean_stats.get("undetected", 0)
        timeout_count = clean_stats.get("timeout", 0)
        total_engines = sum(clean_stats.values())
        reputation = _safe_number(attributes.get("reputation"))
        engine_data = _extract_engine_results(attributes)
        categories = _extract_categories(attributes)
        indicators = _build_indicators(malicious, suspicious, harmless, undetected, reputation, total_engines)
        coverage = _coverage(attributes, stats, engine_data)
        freshness = _freshness(attributes)
        first = attributes.get("first_submission_date")
        last = attributes.get("last_submission_date")
        analysis = attributes.get("last_analysis_date")
        result = {
            "engine": "CyberLab AI Threat Intelligence", "engine_version": ENGINE_VERSION,
            "lookup_performed": True, "configured": True, "status": "Available", "source": "VirusTotal",
            "retrieved_at": retrieved_at, "url": normalized, "provider_object_id": data.get("id"),
            "provider_object_type": data.get("type"),
            "verdict": _build_verdict(malicious, suspicious, total_engines),
            "malicious": malicious, "suspicious": suspicious, "harmless": harmless, "undetected": undetected,
            "timeout": timeout_count, "malicious_detections": malicious, "suspicious_detections": suspicious,
            "total_engines": total_engines, "analysis_stats": clean_stats, "engine_results": engine_data,
            "malicious_engines": engine_data["malicious_engines"], "suspicious_engines": engine_data["suspicious_engines"],
            "reputation": reputation, "times_submitted": attributes.get("times_submitted"),
            "first_submission_date": first, "last_submission_date": last, "last_analysis_date": analysis,
            "first_submission_at": _unix_to_iso(first), "last_submission_at": _unix_to_iso(last),
            "last_analysis_at": _unix_to_iso(analysis),
            "last_http_response_code": attributes.get("last_http_response_code"),
            "last_http_response_content_length": attributes.get("last_http_response_content_length"),
            "last_http_response_content_sha256": attributes.get("last_http_response_content_sha256"),
            "last_final_url": attributes.get("last_final_url"),
            "redirection_chain": attributes.get("redirection_chain") if isinstance(attributes.get("redirection_chain"), list) else [],
            "title": attributes.get("title"), "categories": categories,
            "security_indicators": indicators, "indicator_count": len(indicators), "coverage": coverage,
            "freshness": freshness,
            "evidence_quality": _evidence_quality(malicious, suspicious, total_engines, coverage, freshness),
            "soc_actions": _soc_actions(malicious, suspicious, total_engines, freshness),
            "privacy": privacy, "cache_hit": False, "error": None, "message": None,
        }
        fingerprint_payload = {"provider_object_id": result["provider_object_id"], "analysis_stats": clean_stats, "last_analysis_date": analysis, "reputation": reputation, "categories": categories}
        result["evidence_fingerprint"] = _sha256(json.dumps(fingerprint_payload, sort_keys=True, default=str))
        _cache_set(cache_key, result)
        return result
    except requests.Timeout:
        error = "VirusTotal request timed out."
    except requests.RequestException:
        error = "VirusTotal request failed."
    except (ValueError, TypeError, KeyError, UnicodeError, json.JSONDecodeError) as exc:
        error = "Unable to parse VirusTotal response: " + str(exc)[:200]
    return _base_result(url=normalized, retrieved_at=retrieved_at, configured=True, lookup_performed=True, status="Unavailable", error=error)


def capabilities():
    return {
        "engine": "CyberLab AI Threat Intelligence", "version": ENGINE_VERSION,
        "provider": "VirusTotal", "mode": "passive_lookup_only",
        "features": ["Existing URL report lookup", "Engine-level malicious detections", "Engine-level suspicious detections", "Full analysis statistics", "Provider category intelligence", "Community reputation", "Submission timeline", "Analysis freshness", "HTTP response metadata", "Redirect metadata", "Evidence coverage", "Evidence quality assessment", "SOC recommendations", "Evidence fingerprinting", "Bounded in-memory caching", "Rate-limit handling", "Privacy-aware URL validation", "Stable error responses"],
        "privacy": {"unknown_url_submission": False, "active_url_scanning": False, "provider_lookup": True},
        "requirements": {"requests": True, "VT_API_KEY": bool(os.getenv("VT_API_KEY", "").strip())},
    }
