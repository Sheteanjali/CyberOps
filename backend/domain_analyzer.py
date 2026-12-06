
# ============================================================
# File: backend/domain_analyzer.py
# Project: CyberLab AI
# Version: 4.1.0
#
# Advanced Passive Domain Intelligence Engine
#
# Features:
# - RDAP registration intelligence
# - DNS A, AAAA, MX, NS, TXT, CNAME, SOA, CAA, DS
# - SPF, DMARC, MTA-STS, TLS-RPT, BIMI discovery
# - DNSSEC delegation indicators
# - IDN / Unicode hostname analysis
# - Domain age and expiration analysis
# - Registrar and public entity intelligence
# - Explainable security indicators
# - Coverage and confidence separation
# - Evidence fingerprints
# - Safe RDAP request handling
# - Optional TTL caching
#
# Install:
# pip install requests dnspython tldextract
#
# Existing API:
# analyze_domain(host)
# ============================================================

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
import threading
import time
import unicodedata

from copy import deepcopy
from datetime import datetime, timezone
from urllib.parse import urlsplit

import requests
import dns.resolver
import dns.exception
import tldextract


ENGINE_VERSION = "4.1.0"

RDAP_BASE_URL = "https://rdap.org/domain/"
REQUEST_TIMEOUT = 8
DNS_TIMEOUT = 2
DNS_LIFETIME = 4

MAX_HOST_LENGTH = 253
MAX_RDAP_BYTES = 2_000_000
MAX_RECORDS = 30
MAX_TEXT_LENGTH = 2000

CACHE_TTL = 300
CACHE_MAX_ITEMS = 256

USER_AGENT = (
    "CyberLab-AI/4.1 "
    "Passive-Domain-Intelligence"
)

TLD_EXTRACT = tldextract.TLDExtract(
    suffix_list_urls=()
)

_CACHE = {}
_CACHE_LOCK = threading.RLock()

DNS_TYPES = (
    "A",
    "AAAA",
    "MX",
    "NS",
    "TXT",
    "CNAME",
    "SOA",
    "CAA",
    "DS",
)

RISK_WEIGHTS = {
    "new_domain_7d": 25,
    "new_domain_30d": 15,
    "new_domain_90d": 7,
    "mixed_unicode": 15,
    "punycode": 5,
    "expired_registration": 12,
    "registry_hold": 15,
    "spf_permissive": 8,
    "dmarc_none": 5,
    "no_dmarc": 3,
}

# ============================================================
# GENERAL UTILITIES
# ============================================================

def _now():
    return datetime.now(timezone.utc).isoformat()


def _hash(data):
    payload = json.dumps(
        data,
        sort_keys=True,
        ensure_ascii=False,
        default=str,
        separators=(",", ":")
    )
    return hashlib.sha256(
        payload.encode("utf-8")
    ).hexdigest()


def _text(value, limit=MAX_TEXT_LENGTH):
    if value is None:
        return None
    return str(value).strip()[:limit]


def _unique(values):
    return sorted(set(
        str(x).strip()
        for x in values
        if x is not None and str(x).strip()
    ))


def _items(value):
    return value if isinstance(value, list) else []


def _parse_datetime(value):
    if not value:
        return None

    try:
        result = datetime.fromisoformat(
            str(value).replace("Z", "+00:00")
        )
        if result.tzinfo is None:
            result = result.replace(tzinfo=timezone.utc)
        return result.astimezone(timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return None


def _days_since(value):
    dt = _parse_datetime(value)
    if dt is None:
        return None
    return (datetime.now(timezone.utc) - dt).days


def _days_until(value):
    dt = _parse_datetime(value)
    if dt is None:
        return None
    return (dt - datetime.now(timezone.utc)).days


def _calculate_domain_age(registration_date):
    days = _days_since(registration_date)

    if days is None:
        return {
            "days": None,
            "years": None,
            "human_readable": None
        }

    days = max(0, days)
    years = round(days / 365.25, 2)

    return {
        "days": days,
        "years": years,
        "human_readable": f"{years} years ({days} days)"
    }


def _calculate_expiration(expiration_date):
    days = _days_until(expiration_date)

    return {
        "days_remaining": days,
        "expired": days < 0 if days is not None else None
    }


# ============================================================
# DOMAIN NORMALIZATION AND VALIDATION
# ============================================================

def _unicode_scripts(value):
    scripts = set()

    for char in value:
        if not char.isalpha():
            continue

        name = unicodedata.name(char, "")

        for script in (
            "LATIN", "CYRILLIC", "GREEK",
            "ARABIC", "HEBREW", "DEVANAGARI"
        ):
            if script in name:
                scripts.add(script.title())
                break
        else:
            scripts.add("Other")

    return sorted(scripts)


def _normalize_domain(host):
    result = {
        "input_host": None,
        "registered_domain": None,
        "subdomain": None,
        "suffix": None,
        "is_ip": False,
        "is_idn": False,
        "unicode_host": None,
        "unicode_scripts": [],
        "mixed_scripts": False,
        "error": None,
    }

    if not isinstance(host, str):
        result["error"] = "Domain must be a string."
        return result

    original = host.strip()
    if not original:
        result["error"] = "Domain is empty."
        return result

    try:
        if "://" in original:
            parsed = urlsplit(original)
            if parsed.scheme.lower() not in ("http", "https"):
                raise ValueError("Only HTTP/HTTPS URLs are supported.")
            if parsed.username is not None or parsed.password is not None:
                raise ValueError("Credential-bearing URLs are not supported.")
            _ = parsed.port  # Validate malformed ports.
            value = parsed.hostname or ""
        else:
            if any(character in original for character in ("/", "?", "#", "@", ":")):
                raise ValueError("Provide a hostname or complete HTTP/HTTPS URL.")
            value = original

        value = value.strip().rstrip(".").lower()
        if not value:
            raise ValueError("Hostname is missing.")
        if len(value) > 1024:
            raise ValueError("Hostname input is too long.")
        if any(ord(character) < 33 or ord(character) == 127 for character in value):
            raise ValueError("Invalid hostname characters.")

        result["input_host"] = value
        try:
            ipaddress.ip_address(value.strip("[]"))
        except ValueError:
            pass
        else:
            result["is_ip"] = True
            raise ValueError("IP address supplied. Domain RDAP is not applicable.")

        ascii_host = value.encode("idna").decode("ascii").lower()
        if len(ascii_host) > MAX_HOST_LENGTH:
            raise ValueError("Hostname exceeds maximum length.")
        labels = ascii_host.split(".")
        if any(
            not label or len(label) > 63
            or not re.fullmatch(r"[a-z0-9-]+", label)
            or label.startswith("-") or label.endswith("-")
            for label in labels
        ):
            raise ValueError("Invalid DNS hostname.")

        extracted = TLD_EXTRACT(ascii_host)
        if not extracted.domain or not extracted.suffix:
            raise ValueError("No recognized public suffix or registrable domain.")

        registered = extracted.domain + "." + extracted.suffix
        unicode_host = ascii_host.encode("ascii").decode("idna")
        scripts = _unicode_scripts(unicode_host)
        result.update({
            "input_host": ascii_host,
            "registered_domain": registered,
            "subdomain": extracted.subdomain or None,
            "suffix": extracted.suffix,
            "is_idn": any(label.startswith("xn--") for label in labels),
            "unicode_host": unicode_host,
            "unicode_scripts": scripts,
            "mixed_scripts": len(scripts) > 1,
        })
    except (ValueError, UnicodeError) as exc:
        result["error"] = str(exc)
    return result


# ============================================================
# SAFE RDAP INTELLIGENCE
# ============================================================

def _fetch_rdap(domain):
    """
    Query the fixed RDAP gateway only.

    Redirects are disabled to prevent unexpected HTTP
    requests to untrusted destinations.
    """

    url = RDAP_BASE_URL + domain

    try:
        with requests.Session() as session:
            response = session.get(
                url,
                timeout=REQUEST_TIMEOUT,
                allow_redirects=False,
                headers={
                    "Accept": "application/rdap+json, application/json",
                    "User-Agent": USER_AGENT
                },
                stream=True
            )

            try:
                if response.status_code == 404:
                    return None, "No RDAP record found.", 404

                if 300 <= response.status_code < 400:
                    return (
                        None,
                        "RDAP redirect was not followed.",
                        response.status_code
                    )

                response.raise_for_status()

                content_length = response.headers.get(
                    "Content-Length"
                )

                if content_length:
                    if int(content_length) > MAX_RDAP_BYTES:
                        raise ValueError(
                            "RDAP response exceeds size limit."
                        )

                chunks = []
                total = 0

                for chunk in response.iter_content(16384):
                    total += len(chunk)

                    if total > MAX_RDAP_BYTES:
                        raise ValueError(
                            "RDAP response exceeds size limit."
                        )

                    chunks.append(chunk)

                payload = b"".join(chunks)
                data = json.loads(payload.decode("utf-8"))

                if not isinstance(data, dict):
                    raise ValueError(
                        "RDAP returned an invalid JSON structure."
                    )

                return data, None, response.status_code

            finally:
                response.close()

    except requests.Timeout:
        return None, "RDAP lookup timed out.", None

    except requests.RequestException as exc:
        return None, f"RDAP request failed: {type(exc).__name__}", None

    except (ValueError, UnicodeError) as exc:
        return None, str(exc)[:250], None


# ============================================================
# DNS INTELLIGENCE
# ============================================================

def _dns_lookup(host, record_type):
    """
    Passive DNS lookup.

    Returns explicit lookup state so missing records
    are not confused with network failures.
    """

    resolver = dns.resolver.Resolver(
        configure=True
    )

    resolver.timeout = DNS_TIMEOUT
    resolver.lifetime = DNS_LIFETIME

    try:
        answers = resolver.resolve(
            host,
            record_type,
            raise_on_no_answer=False,
            search=False
        )

        records = []

        if answers.rrset is not None:
            for answer in answers:
                if record_type == "TXT":
                    if hasattr(answer, "strings"):
                        value = b"".join(
                            answer.strings
                        ).decode("utf-8", "replace")
                    else:
                        value = answer.to_text().strip('"')
                else:
                    value = answer.to_text()

                records.append(value.rstrip("."))

        return {
            "records": _unique(records)[:MAX_RECORDS],
            "status": "success" if records else "no_answer",
            "error": None
        }

    except dns.resolver.NXDOMAIN:
        status = "nxdomain"

    except dns.resolver.NoAnswer:
        status = "no_answer"

    except dns.resolver.NoNameservers:
        status = "resolver_failure"

    except dns.exception.Timeout:
        status = "timeout"

    except Exception:
        status = "error"

    return {
        "records": [],
        "status": status,
        "error": status
    }


def _analyze_dns(host):
    raw = {
        record_type: _dns_lookup(host, record_type)
        for record_type in DNS_TYPES
    }

    return {
        "a_records": raw["A"]["records"],
        "aaaa_records": raw["AAAA"]["records"],
        "mx_records": raw["MX"]["records"],
        "ns_records": raw["NS"]["records"],
        "txt_records": raw["TXT"]["records"],
        "cname_records": raw["CNAME"]["records"],
        "soa_records": raw["SOA"]["records"],
        "caa_records": raw["CAA"]["records"],
        "ds_records": raw["DS"]["records"],
        "lookup_status": {
            key: value["status"]
            for key, value in raw.items()
        },
        "dns_lookup_errors": {
            key: value["error"]
            for key, value in raw.items()
            if value["error"]
        }
    }


# ============================================================
# EMAIL SECURITY
# ============================================================

def _parse_tags(record):
    tags = {}

    for section in record.split(";"):
        if "=" not in section:
            continue

        key, value = section.split("=", 1)
        tags[key.strip().lower()] = value.strip()

    return tags


def _find_txt(records, prefix):
    return [
        record
        for record in records
        if record.strip().lower().startswith(prefix.lower())
    ]


def _analyze_email_security(domain, dns_data):
    txt_records = dns_data.get("txt_records") or []

    spf_records = _find_txt(
        txt_records,
        "v=spf1"
    )

    dmarc_lookup = _dns_lookup(
        "_dmarc." + domain,
        "TXT"
    )

    dmarc_records = _find_txt(
        dmarc_lookup["records"],
        "v=DMARC1"
    )

    mta_lookup = _dns_lookup(
        "_mta-sts." + domain,
        "TXT"
    )

    mta_records = _find_txt(
        mta_lookup["records"],
        "v=STSv1"
    )

    tls_lookup = _dns_lookup(
        "_smtp._tls." + domain,
        "TXT"
    )

    tls_records = _find_txt(
        tls_lookup["records"],
        "v=TLSRPTv1"
    )

    bimi_lookup = _dns_lookup(
        "default._bimi." + domain,
        "TXT"
    )

    bimi_records = _find_txt(
        bimi_lookup["records"],
        "v=BIMI1"
    )

    spf = spf_records[0] if spf_records else None
    dmarc = dmarc_records[0] if dmarc_records else None

    spf_all = None

    if spf:
        match = re.search(
            r"(?<!\S)([+~?-]?)all(?:\s|$)",
            spf,
            re.IGNORECASE
        )
        if match:
            spf_all = match.group(1) or "+"

    dmarc_tags = _parse_tags(dmarc or "")

    return {
        # Legacy compatibility
        "spf_configured": bool(spf_records),
        "spf_record": spf,
        "dmarc_configured": bool(dmarc_records),
        "dmarc_policy": dmarc_tags.get("p"),
        "dmarc_record": dmarc,

        # Advanced
        "spf": {
            "configured": bool(spf_records),
            "record_count": len(spf_records),
            "multiple_records": len(spf_records) > 1,
            "all_qualifier": spf_all,
            "permissive": spf_all == "+"
        },
        "dmarc": {
            "configured": bool(dmarc_records),
            "record_count": len(dmarc_records),
            "policy": dmarc_tags.get("p"),
            "subdomain_policy": dmarc_tags.get("sp"),
            "percentage": dmarc_tags.get("pct"),
            "alignment_spf": dmarc_tags.get("aspf"),
            "alignment_dkim": dmarc_tags.get("adkim"),
            "lookup_status": dmarc_lookup["status"]
        },
        "mta_sts": {
            "configured": bool(mta_records),
            "record": mta_records[0] if mta_records else None,
            "lookup_status": mta_lookup["status"],
            "policy_fetched": False
        },
        "tls_reporting": {
            "configured": bool(tls_records),
            "record": tls_records[0] if tls_records else None,
            "lookup_status": tls_lookup["status"]
        },
        "bimi": {
            "configured": bool(bimi_records),
            "record": bimi_records[0] if bimi_records else None,
            "lookup_status": bimi_lookup["status"]
        },
        "notes": [
            "DKIM cannot be comprehensively checked without "
            "known selector names.",
            "MTA-STS policy content was not fetched.",
            "DNS records alone do not prove email security."
        ]
    }


# ============================================================
# RDAP PARSING
# ============================================================

def _parse_vcard(entity):
    result = {
        "name": None,
        "organization": None,
        "email": None,
        "phone": None,
        "address": None
    }

    vcard = entity.get("vcardArray")

    if (
        not isinstance(vcard, list)
        or len(vcard) < 2
        or not isinstance(vcard[1], list)
    ):
        return result

    mapping = {
        "fn": "name",
        "org": "organization",
        "email": "email",
        "tel": "phone",
        "adr": "address"
    }

    for item in vcard[1]:
        if not isinstance(item, list) or len(item) < 4:
            continue

        key = mapping.get(str(item[0]).lower())

        if not key:
            continue

        value = item[3]

        if isinstance(value, list):
            value = ", ".join(
                str(x) for x in value if x
            )

        result[key] = _text(value)

    return result


def _analyze_entities(entities):
    results = []
    registrar = None
    registrar_iana_id = None
    abuse_contacts = []

    for entity in _items(entities)[:50]:
        if not isinstance(entity, dict):
            continue

        roles = [
            str(role).lower()
            for role in _items(entity.get("roles"))
        ]

        card = _parse_vcard(entity)

        public_ids = []

        for item in _items(entity.get("publicIds")):
            if not isinstance(item, dict):
                continue

            public_ids.append({
                "type": item.get("type"),
                "identifier": item.get("identifier")
            })

            if (
                "registrar" in roles
                and "iana" in str(item.get("type", "")).lower()
            ):
                registrar_iana_id = _text(
                    item.get("identifier")
                )

        if "registrar" in roles:
            registrar = (
                card["organization"]
                or card["name"]
                or entity.get("handle")
            )

        if "abuse" in roles:
            abuse_contacts.append({
                "name": card["name"],
                "organization": card["organization"],
                "email": card["email"],
                "phone": card["phone"]
            })

        results.append({
            "handle": entity.get("handle"),
            "roles": roles,
            "name": card["name"],
            "organization": card["organization"],
            "public_ids": public_ids
        })

    return {
        "registrar": registrar,
        "registrar_iana_id": registrar_iana_id,
        "entities": results,
        "abuse_contacts": abuse_contacts
    }


def _find_event(events, actions):
    wanted = {
        action.lower()
        for action in actions
    }

    for event in _items(events):
        if not isinstance(event, dict):
            continue

        if str(event.get("eventAction", "")).lower() in wanted:
            return event.get("eventDate")

    return None


def _all_events(events):
    return [
        {
            "action": event.get("eventAction"),
            "date": event.get("eventDate"),
            "actor": event.get("eventActor")
        }
        for event in _items(events)[:50]
        if isinstance(event, dict)
    ]


def _extract_nameservers(data):
    return _unique(
        item.get("ldhName") or item.get("unicodeName")
        for item in _items(data.get("nameservers"))
        if isinstance(item, dict)
    )


def _extract_dnssec(data):
    secure = data.get("secureDNS")

    if not isinstance(secure, dict):
        return {
            "available": False,
            "delegation_signed": None,
            "zone_signed": None,
            "max_signature_life": None
        }

    return {
        "available": True,
        "delegation_signed": secure.get("delegationSigned"),
        "zone_signed": secure.get("zoneSigned"),
        "max_signature_life": secure.get("maxSigLife")
    }


def _extract_metadata_list(data, field, limit=30):
    return deepcopy(
        _items(data.get(field))[:limit]
    )


# ============================================================
# SECURITY INDICATORS
# ============================================================

def _indicator(code, severity, message, weight=0):
    return {
        "code": code,
        "severity": severity,
        "indicator": message,
        "weight": weight
    }


def _build_security_indicators(
    domain_age_days,
    expiration,
    dnssec,
    dmarc,
    dns_data,
    normalization=None,
    registry_status=None,
    email_security=None
):
    findings = []

    def add(code, severity, message):
        findings.append(
            _indicator(
                code,
                severity,
                message,
                RISK_WEIGHTS.get(code, 0)
            )
        )

    if domain_age_days is not None:
        if domain_age_days < 7:
            add(
                "new_domain_7d",
                "High",
                "Domain registered less than 7 days ago."
            )
        elif domain_age_days < 30:
            add(
                "new_domain_30d",
                "Medium",
                "Domain registered less than 30 days ago."
            )
        elif domain_age_days < 90:
            add(
                "new_domain_90d",
                "Low",
                "Domain registered less than 90 days ago."
            )

    remaining = expiration.get("days_remaining")

    if expiration.get("expired") is True:
        add(
            "expired_registration",
            "Medium",
            "RDAP expiration date is in the past."
        )
    elif remaining is not None and 0 <= remaining <= 30:
        add(
            "expires_soon",
            "Info",
            "Domain registration expires within 30 days."
        )

    normalization = normalization or {}

    if normalization.get("mixed_scripts"):
        add(
            "mixed_unicode",
            "Medium",
            "Hostname contains multiple Unicode writing scripts."
        )

    if normalization.get("is_idn"):
        add(
            "punycode",
            "Info",
            "Internationalized domain encoding detected."
        )

    statuses = [
        str(x).lower()
        for x in (registry_status or [])
    ]

    if any(
        "hold" in status
        for status in statuses
    ):
        add(
            "registry_hold",
            "Medium",
            "RDAP registry status contains a hold condition."
        )

    if dnssec.get("delegation_signed") is False:
        add(
            "dnssec_unsigned",
            "Info",
            "RDAP reports unsigned DNSSEC delegation."
        )

    if dns_data.get("lookup_status", {}).get("A") == "no_answer":
        add(
            "no_ipv4",
            "Info",
            "No IPv4 A record returned."
        )

    email_security = email_security or {}

    spf_details = email_security.get("spf") or {}

    if spf_details.get("permissive"):
        add(
            "spf_permissive",
            "Medium",
            "SPF uses a permissive +all mechanism."
        )

    if spf_details.get("multiple_records"):
        add(
            "multiple_spf",
            "Low",
            "Multiple SPF records were discovered."
        )

    dmarc_details = email_security.get("dmarc") or {}

    if dmarc_details.get("policy") == "none":
        add(
            "dmarc_none",
            "Low",
            "DMARC monitoring-only policy detected."
        )

    if (
        not dmarc.get("configured")
        and dmarc_details.get("lookup_status")
        in ("success", "no_answer", "nxdomain")
    ):
        add(
            "no_dmarc",
            "Info",
            "No DMARC policy was discovered."
        )

    return findings


def _risk_assessment(indicators):
    """
    Heuristic investigation priority.

    Not a calibrated phishing probability.
    """

    score = min(
        100,
        sum(
            item.get("weight", 0)
            for item in indicators
        )
    )

    if score >= 60:
        level = "High"
    elif score >= 30:
        level = "Elevated"
    elif score >= 10:
        level = "Moderate"
    else:
        level = "Low observed"

    return {
        "score": score,
        "level": level,
        "method": "explainable_domain_heuristics",
        "is_phishing_probability": False,
        "interpretation": (
            "This score summarizes selected domain indicators. "
            "It does not establish maliciousness or attacker identity."
        )
    }


# ============================================================
# EVIDENCE COVERAGE
# ============================================================

def _coverage(data):
    dns_data = data.get("dns") or {}

    dns_status = dns_data.get("lookup_status") or {}

    checks = {
        "registry_id": bool(data.get("registry_id")),
        "registrar": bool(data.get("registrar")),
        "registration_date": bool(
            data.get("registration_date")
        ),
        "expiration_date": bool(
            data.get("expiration_date")
        ),
        "registry_status": bool(data.get("status")),
        "nameservers": bool(data.get("nameservers")),
        "dnssec": (
            (data.get("dnssec") or {}).get("available") is True
        ),
        "dns": any(
            value in ("success", "no_answer", "nxdomain")
            for value in dns_status.values()
        ),
        "entities": bool(data.get("entities"))
    }

    completed = sum(checks.values())

    return {
        "score": round(
            completed / len(checks) * 100
        ),
        "checks": checks,
        "meaning": (
            "Coverage measures public intelligence availability, "
            "not maliciousness probability."
        )
    }


# ============================================================
# CACHING
# ============================================================

def _cache_get(domain):
    with _CACHE_LOCK:
        entry = _CACHE.get(domain)

        if not entry:
            return None

        if time.monotonic() >= entry["expires"]:
            _CACHE.pop(domain, None)
            return None

        result = deepcopy(entry["data"])
        result["cache_hit"] = True
        return result


def _cache_set(domain, result):
    with _CACHE_LOCK:
        if len(_CACHE) >= CACHE_MAX_ITEMS:
            oldest = next(iter(_CACHE))
            _CACHE.pop(oldest, None)

        _CACHE[domain] = {
            "expires": time.monotonic() + CACHE_TTL,
            "data": deepcopy(result)
        }


def clear_cache():
    with _CACHE_LOCK:
        count = len(_CACHE)
        _CACHE.clear()

    return {"cleared": count}


# ============================================================
# ERROR RESULT
# ============================================================

def _error_result(normalization, message, lookup=False):
    return {
        "lookup_performed": lookup,
        "rdap_found": False,
        "source": "Live RDAP + DNS",
        "retrieved_at": _now(),
        "input_host": normalization.get("input_host"),
        "domain": (
            normalization.get("registered_domain")
            or normalization.get("input_host")
        ),
        "registered_domain": normalization.get(
            "registered_domain"
        ),
        "normalization": normalization,
        "error": message,
        "engine_version": ENGINE_VERSION
    }


# ============================================================
# MAIN DOMAIN ANALYSIS
# ============================================================

def analyze_domain(host, use_cache=True):
    """
    Perform defensive passive domain intelligence.

    Compatibility:
        analyze_domain(host)

    Returns the existing result structure plus
    additional advanced intelligence fields.

    RDAP and DNS are queried independently:
    an unavailable RDAP record does not prevent
    DNS intelligence collection.
    """

    normalization = _normalize_domain(host)

    if normalization.get("error"):
        return _error_result(
            normalization,
            normalization["error"]
        )

    domain = normalization["registered_domain"]
    # Host-specific Unicode indicators must not be reused across subdomains.
    cache_key = normalization["input_host"]

    if use_cache:
        cached = _cache_get(cache_key)

        if cached is not None:
            cached["input_host"] = normalization["input_host"]
            cached["subdomain"] = normalization["subdomain"]
            cached["normalization"] = normalization
            return cached

    retrieved_at = _now()

    rdap_data, rdap_error, rdap_status = _fetch_rdap(
        domain
    )

    rdap = rdap_data or {}

    # DNS is independent of RDAP availability.
    dns_data = _analyze_dns(domain)

    email_security = _analyze_email_security(
        domain,
        dns_data
    )

    events = _items(rdap.get("events"))

    registration_date = _find_event(
        events,
        {"registration", "registered"}
    )

    expiration_date = _find_event(
        events,
        {"expiration", "expiry"}
    )

    last_changed = _find_event(
        events,
        {
            "last changed",
            "changed",
            "last update of rdap database"
        }
    )

    last_transfer = _find_event(
        events,
        {"transfer"}
    )

    domain_age = _calculate_domain_age(
        registration_date
    )

    expiration = _calculate_expiration(
        expiration_date
    )

    entity_data = _analyze_entities(
        rdap.get("entities")
    )

    nameservers = _extract_nameservers(
        rdap
    )

    dnssec = _extract_dnssec(
        rdap
    )

    status = [
        str(item)
        for item in _items(rdap.get("status"))
    ]

    indicators = _build_security_indicators(
        domain_age["days"],
        expiration,
        dnssec,
        {
            "configured": email_security[
                "dmarc_configured"
            ]
        },
        dns_data,
        normalization=normalization,
        registry_status=status,
        email_security=email_security
    )

    risk = _risk_assessment(
        indicators
    )

    summary_parts = [
        f"Domain analyzed: {domain}."
    ]

    if entity_data["registrar"]:
        summary_parts.append(
            f"Registrar: {entity_data['registrar']}."
        )

    if domain_age["human_readable"]:
        summary_parts.append(
            f"Domain age: {domain_age['human_readable']}."
        )

    if registration_date:
        summary_parts.append(
            f"Registered: {registration_date}."
        )

    if expiration_date:
        summary_parts.append(
            f"Expiration: {expiration_date}."
        )

    if not rdap_data:
        summary_parts.append(
            "RDAP information was unavailable."
        )

    result = {
        # Core compatibility
        "lookup_performed": True,
        "rdap_found": rdap_data is not None,
        "source": "Live RDAP + DNS",
        "retrieved_at": retrieved_at,
        "rdap_url": RDAP_BASE_URL + domain,

        # Domain identity
        "input_host": normalization["input_host"],
        "domain": domain,
        "registered_domain": domain,
        "subdomain": normalization["subdomain"],
        "public_suffix": normalization["suffix"],
        "normalization": normalization,

        # RDAP identity
        "ldh_name": rdap.get("ldhName"),
        "unicode_name": rdap.get("unicodeName"),
        "registry_id": rdap.get("handle"),
        "object_class": rdap.get("objectClassName"),
        "port43": rdap.get("port43"),

        # Registrar
        "registrar": entity_data["registrar"],
        "registrar_iana_id": entity_data[
            "registrar_iana_id"
        ],

        # Registration timeline
        "registration_date": registration_date,
        "creation_date": registration_date,
        "last_changed": last_changed,
        "last_transfer": last_transfer,
        "expiration_date": expiration_date,
        "domain_age_days": domain_age["days"],
        "domain_age_years": domain_age["years"],
        "domain_age": domain_age["human_readable"],
        "days_until_expiration": expiration[
            "days_remaining"
        ],
        "expired": expiration["expired"],
        "events": _all_events(events),

        # Registry and DNS
        "status": status,
        "nameservers": nameservers,
        "dnssec": dnssec,
        "dns": dns_data,

        # Email security
        "email_security": email_security,

        # Public entities
        "entities": entity_data["entities"],
        "abuse_contacts": entity_data[
            "abuse_contacts"
        ],

        # RDAP metadata
        "rdap_conformance": _extract_metadata_list(
            rdap, "rdapConformance"
        ),
        "rdap_links": _extract_metadata_list(
            rdap, "links"
        ),
        "rdap_notices": _extract_metadata_list(
            rdap, "notices"
        ),
        "rdap_remarks": _extract_metadata_list(
            rdap, "remarks"
        ),

        # Security interpretation
        "security_indicators": indicators,
        "indicator_count": len(indicators),
        "summary": " ".join(summary_parts),
        "error": rdap_error,

        # Advanced fields
        "engine_version": ENGINE_VERSION,
        "rdap_http_status": rdap_status,
        "risk_assessment": risk,
        "dns_record_types_checked": list(DNS_TYPES),
        "analysis_mode": "passive",
        "webpage_fetched": False,
        "network_activity": {
            "rdap": True,
            "dns": True,
            "website_crawling": False,
            "port_scanning": False
        },
        "cache_hit": False,
        "limitations": [
            "Domain age alone does not prove phishing.",
            "DNS records may change after retrieval.",
            "RDAP information may be incomplete or redacted.",
            "DNSSEC delegation information is not a full "
            "cryptographic validation.",
            "SPF and DMARC discovery does not verify "
            "actual email authentication outcomes.",
            "The heuristic score is not an ML probability."
        ]
    }

    result["coverage"] = _coverage(
        result
    )

    # Fingerprint excludes volatile retrieval metadata.
    evidence = {
        "domain": domain,
        "registry_id": result["registry_id"],
        "registrar": result["registrar"],
        "registration_date": registration_date,
        "expiration_date": expiration_date,
        "nameservers": nameservers,
        "dns": dns_data,
        "dnssec": dnssec,
        "email_security": email_security
    }

    result["evidence_fingerprint"] = _hash(
        evidence
    )

    if use_cache:
        _cache_set(
            cache_key,
            result
        )

    return result


# ============================================================
# BATCH DOMAIN INTELLIGENCE
# ============================================================

def analyze_domains(domains, use_cache=True, max_items=50):
    """Analyze a bounded batch; individual failures do not abort it."""
    if isinstance(domains, (str, bytes)):
        raise TypeError("domains must be an iterable of domain strings.")
    if isinstance(max_items, bool) or not isinstance(max_items, int):
        raise ValueError("max_items must be an integer.")
    if not 1 <= max_items <= 50:
        raise ValueError("max_items must be between 1 and 50.")
    try:
        iterator = iter(domains)
    except TypeError as exc:
        raise TypeError("domains must be iterable.") from exc

    results = []
    for index, domain in enumerate(iterator):
        if index >= max_items:
            break
        try:
            results.append(analyze_domain(domain, use_cache=use_cache))
        except Exception as exc:
            results.append({
                "domain": str(domain)[:253],
                "lookup_performed": False,
                "rdap_found": False,
                "error": "Analysis failed: " + type(exc).__name__,
                "engine_version": ENGINE_VERSION,
            })
    return results


# ============================================================
# ENGINE CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine": "CyberLab AI Domain Intelligence",
        "version": ENGINE_VERSION,
        "rdap": True,
        "dns": True,
        "dns_record_types": list(DNS_TYPES),
        "spf": True,
        "dmarc": True,
        "mta_sts_discovery": True,
        "tls_reporting_discovery": True,
        "bimi_discovery": True,
        "dnssec_indicators": True,
        "domain_age": True,
        "expiration_analysis": True,
        "unicode_analysis": True,
        "registrar_intelligence": True,
        "security_indicators": True,
        "evidence_fingerprinting": True,
        "batch_analysis": True,
        "ttl_cache": True,
        "passive_only": True,
        "website_crawling": False,
        "port_scanning": False,
        "backward_compatible_entrypoint": True
    }
