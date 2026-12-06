
"""
CyberLab AI - Advanced Passive OSINT Analyzer
==============================================

File: backend/osint_analyzer.py
Version: 3.1.0

Features:
- DNS A, AAAA, NS, MX, TXT, CNAME, CAA
- SPF and DMARC discovery
- Public IP classification
- Reverse DNS
- Public IP RDAP registration
- Passive evidence collection
- Evidence coverage assessment
- SOC correlation interface

Compatibility:
    analyze_host(host, url=None)
    correlation_view(result)
    capabilities()

No port scanning, exploitation, or target HTTP probing.

Domain registration, SSL/TLS, and threat intelligence
remain in their dedicated backend modules.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
from datetime import datetime, timezone
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
import requests


ENGINE_VERSION = "3.1.0"

logger = logging.getLogger(__name__)

USER_AGENT = "CyberLab-AI-Passive-OSINT/3.1"

MAX_IPS = 12
MAX_RECORDS = 30

RDAP_TIMEOUT = (3, 7)


# ============================================================
# HOST VALIDATION
# ============================================================

def _validate_host(host):
    if not isinstance(host, str):
        raise ValueError("Host must be a string.")

    value = host.strip()

    if not value:
        raise ValueError("Host is required.")

    if len(value) > 2048:
        raise ValueError("Host input is too long.")

    if "://" in value:
        parsed = urlsplit(value)
    else:
        parsed = urlsplit("//" + value)

    if parsed.username is not None:
        raise ValueError(
            "Credentials in host input are not supported."
        )

    if parsed.password is not None:
        raise ValueError(
            "Credentials in host input are not supported."
        )

    try:
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError as exc:
        raise ValueError(
            "Invalid hostname or port."
        ) from exc

    if not hostname:
        raise ValueError("A valid hostname is required.")

    hostname = hostname.strip().lower().rstrip(".")

    if "%" in hostname:
        raise ValueError(
            "Scoped IP addresses are not supported."
        )

    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        pass

    try:
        hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError(
            "Invalid internationalized hostname."
        ) from exc

    if len(hostname) > 253:
        raise ValueError("Hostname is too long.")

    labels = hostname.split(".")

    pattern = re.compile(
        r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
    )

    if not all(pattern.fullmatch(label) for label in labels):
        raise ValueError(
            "Hostname contains invalid characters."
        )

    return hostname


def _is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _is_public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _utc_now():
    return datetime.now(timezone.utc)


# ============================================================
# DNS LOOKUP
# ============================================================

def _dns_detailed(name, rtype):
    result = {
        "query": name,
        "record_type": rtype,
        "lookup_performed": False,
        "status": "Unavailable",
        "records": [],
        "error": None,
    }

    try:
        resolver = dns.resolver.Resolver()
        resolver.timeout = 2.0
        resolver.lifetime = 4.0

        answers = resolver.resolve(
            name,
            rtype,
            raise_on_no_answer=False,
        )

        result["lookup_performed"] = True

        if answers.rrset is None:
            result["status"] = "No answer"
            return result

        records = []

        for answer in answers:
            if rtype == "TXT":
                strings = getattr(answer, "strings", None)

                if strings is not None:
                    value = "".join(
                        part.decode("utf-8", errors="replace")
                        for part in strings
                    )
                else:
                    value = str(answer).strip('"')
            else:
                value = str(answer).rstrip(".")

            if value not in records:
                records.append(value)

        result["records"] = records[:MAX_RECORDS]
        result["status"] = (
            "Resolved" if records else "No answer"
        )

    except dns.resolver.NXDOMAIN:
        result["lookup_performed"] = True
        result["status"] = "NXDOMAIN"

    except dns.resolver.NoAnswer:
        result["lookup_performed"] = True
        result["status"] = "No answer"

    except dns.resolver.NoNameservers as exc:
        result["lookup_performed"] = True
        result["status"] = "No nameserver response"
        result["error"] = str(exc)[:200]

    except dns.exception.Timeout:
        result["status"] = "Timeout"
        result["error"] = "DNS request timed out"

    except Exception as exc:
        logger.debug(
            "DNS lookup failed",
            exc_info=True,
        )
        result["status"] = "Lookup failed"
        result["error"] = type(exc).__name__

    return result


def _dns(name, rtype):
    return _dns_detailed(
        name,
        rtype,
    )["records"][:20]


def _normalize_txt(records):
    result = []

    for value in records:
        cleaned = (
            str(value)
            .replace('" "', "")
            .strip('"')
            .strip()
        )

        if cleaned and cleaned not in result:
            result.append(cleaned)

    return result


# ============================================================
# EMAIL SECURITY
# ============================================================

def _email_security(host, txt_records):
    spf_records = [
        value
        for value in txt_records
        if value.lower().startswith("v=spf1")
    ]

    if _is_ip(host):
        dmarc_query = {
            "lookup_performed": False,
            "status": "Not applicable",
            "records": [],
            "error": None,
        }
    else:
        dmarc_query = _dns_detailed(
            "_dmarc." + host,
            "TXT",
        )

    dmarc_records = [
        value
        for value in _normalize_txt(
            dmarc_query.get("records", [])
        )
        if value.lower().startswith("v=dmarc1")
    ]

    policy = None

    for record in dmarc_records:
        for component in record.split(";"):
            component = component.strip()

            if component.lower().startswith("p="):
                policy = (
                    component.split("=", 1)[1]
                    .strip()
                    .lower()
                )
                break

        if policy is not None:
            break

    return {
        "spf": {
            "present": bool(spf_records),
            "records": spf_records,
        },
        "dmarc": {
            "lookup_performed": dmarc_query[
                "lookup_performed"
            ],
            "status": dmarc_query["status"],
            "present": bool(dmarc_records),
            "policy": policy,
            "records": dmarc_records,
            "error": dmarc_query["error"],
        },
    }


# ============================================================
# IP CLASSIFICATION
# ============================================================

def _ip_scope(obj):
    if obj.is_loopback:
        return "loopback"

    if obj.is_link_local:
        return "link_local"

    if obj.is_multicast:
        return "multicast"

    if obj.is_unspecified:
        return "unspecified"

    if obj.is_reserved:
        return "reserved"

    if obj.is_global:
        return "public"

    if obj.is_private:
        return "private"

    return "non_public"


def _ip_info(ip):
    obj = ipaddress.ip_address(ip)

    result = {
        "ip": str(obj),
        "scope": _ip_scope(obj),
        "reverse_dns": None,
        "version": obj.version,
        "is_private": obj.is_private,
        "is_global": obj.is_global,
        "is_loopback": obj.is_loopback,
        "is_reserved": obj.is_reserved,
        "is_multicast": obj.is_multicast,
        "is_link_local": obj.is_link_local,
        "is_unspecified": obj.is_unspecified,
    }

    # Reverse DNS is only attempted for public IPs.
    # This avoids querying private/internal addresses.
    if obj.is_global:
        try:
            result["reverse_dns"] = (
                socket.gethostbyaddr(str(obj))[0]
            )
        except (OSError, socket.herror):
            pass

    return result


# ============================================================
# PUBLIC IP RDAP
# ============================================================

def _ip_rdap(ip):
    result = {
        "lookup_performed": False,
        "status": "Unavailable",
        "source": "RDAP.org",
        "ip": ip,
        "handle": None,
        "network_name": None,
        "network_type": None,
        "start_address": None,
        "end_address": None,
        "country": None,
        "parent_handle": None,
        "entities": [],
        "events": [],
        "error": None,
    }

    if not _is_public_ip(ip):
        result["status"] = "Skipped for non-public IP"
        return result

    try:
        response = requests.get(
            "https://rdap.org/ip/" + ip,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": (
                    "application/rdap+json, "
                    "application/json"
                ),
            },
            timeout=RDAP_TIMEOUT,
            allow_redirects=True,
        )

        result["lookup_performed"] = True

        if response.status_code != 200:
            result["status"] = (
                f"RDAP HTTP {response.status_code}"
            )
            return result

        data = response.json()

        if not isinstance(data, dict):
            raise ValueError("Invalid RDAP response")

        result.update({
            "status": "Checked",
            "handle": data.get("handle"),
            "network_name": data.get("name"),
            "network_type": data.get("type"),
            "start_address": data.get("startAddress"),
            "end_address": data.get("endAddress"),
            "country": data.get("country"),
            "parent_handle": data.get("parentHandle"),
        })

        result["entities"] = [
            {
                "handle": entity.get("handle"),
                "roles": entity.get("roles", []),
            }
            for entity in data.get("entities", [])[:15]
            if isinstance(entity, dict)
        ]

        result["events"] = [
            {
                "action": event.get("eventAction"),
                "date": event.get("eventDate"),
            }
            for event in data.get("events", [])[:15]
            if isinstance(event, dict)
        ]

    except requests.Timeout:
        result["status"] = "Timeout"
        result["error"] = "IP RDAP request timed out"

    except requests.RequestException as exc:
        result["status"] = "Lookup failed"
        result["error"] = type(exc).__name__

    except (ValueError, TypeError, KeyError) as exc:
        result["status"] = "Invalid response"
        result["error"] = type(exc).__name__

    return result


def _advanced_ip_info(ip):
    result = _ip_info(ip)
    rdap = _ip_rdap(ip)

    result.update({
        "rdap": rdap,
        "network_handle": rdap["handle"],
        "network_name": rdap["network_name"],
        "network_type": rdap["network_type"],
        "network_start": rdap["start_address"],
        "network_end": rdap["end_address"],
        "country": rdap["country"],
    })

    return result


# ============================================================
# MAIN PASSIVE OSINT ANALYSIS
# ============================================================

def analyze_host(host, url=None):
    started_at = _utc_now()
    host = _validate_host(host)

    record_types = (
        "A", "AAAA", "NS", "MX",
        "TXT", "CNAME", "CAA",
    )

    if _is_ip(host):
        queries = {
            record_type: {
                "query": host,
                "record_type": record_type,
                "lookup_performed": False,
                "status": "Not applicable to IP literal",
                "records": [],
                "error": None,
            }
            for record_type in record_types
        }
    else:
        queries = {
            record_type: _dns_detailed(
                host,
                record_type,
            )
            for record_type in record_types
        }

    txt_records = _normalize_txt(
        queries["TXT"]["records"]
    )

    email_security = _email_security(
        host,
        txt_records,
    )

    dns_data = {
        "lookup_performed": any(
            query["lookup_performed"]
            for query in queries.values()
        ),
        "a_records": queries["A"]["records"],
        "aaaa_records": queries["AAAA"]["records"],
        "ns_records": queries["NS"]["records"],
        "mx_records": queries["MX"]["records"],
        "txt_records": txt_records,
        "cname_records": queries["CNAME"]["records"],
        "caa_records": queries["CAA"]["records"],
        "query_status": {
            name: query["status"]
            for name, query in queries.items()
        },
        "queries": queries,
    }

    ips = (
        dns_data["a_records"]
        + dns_data["aaaa_records"]
    )

    socket_error = None

    if _is_ip(host):
        ips = [host]

    else:
        try:
            address_records = socket.getaddrinfo(
                host,
                None,
                type=socket.SOCK_STREAM,
            )

            for record in address_records:
                address = record[4][0]

                if address not in ips:
                    ips.append(address)

        except OSError as exc:
            socket_error = type(exc).__name__

    valid_ips = []

    for ip in ips:
        try:
            normalized = str(
                ipaddress.ip_address(ip)
            )

            if normalized not in valid_ips:
                valid_ips.append(normalized)

        except ValueError:
            continue

    ips = valid_ips[:MAX_IPS]

    ip_details = [
        _advanced_ip_info(ip)
        for ip in ips
    ]

    networks = []
    countries = []
    reverse_hosts = []

    for item in ip_details:
        network = item.get("network_name")
        country = item.get("country")
        reverse = item.get("reverse_dns")

        if network and network not in networks:
            networks.append(network)

        if country and country not in countries:
            countries.append(country)

        if reverse and reverse not in reverse_hosts:
            reverse_hosts.append(reverse)

    evidence = []

    if ips:
        evidence.append({
            "source": "DNS" if not _is_ip(host)
                      else "IP Input",
            "finding": (
                "Host resolved successfully"
                if not _is_ip(host)
                else "IP address supplied"
            ),
            "value": ips,
            "severity": "info",
        })

    elif dns_data["lookup_performed"]:
        evidence.append({
            "source": "DNS",
            "finding": (
                "No A/AAAA address was returned"
            ),
            "value": host,
            "severity": "info",
        })

    if dns_data["mx_records"]:
        evidence.append({
            "source": "DNS",
            "finding": "Mail infrastructure detected",
            "value": dns_data["mx_records"],
            "severity": "info",
        })

    if email_security["spf"]["present"]:
        evidence.append({
            "source": "Email Security",
            "finding": "SPF record detected",
            "value": email_security["spf"]["records"],
            "severity": "info",
        })

    if email_security["dmarc"]["present"]:
        evidence.append({
            "source": "Email Security",
            "finding": "DMARC record detected",
            "value": email_security["dmarc"]["policy"],
            "severity": "info",
        })

    non_public = [
        {
            "ip": item["ip"],
            "scope": item["scope"],
        }
        for item in ip_details
        if not item["is_global"]
    ]

    if non_public:
        evidence.append({
            "source": "IP Analysis",
            "finding": "Non-public IP scope observed",
            "value": non_public,
            "severity": "info",
        })

    if reverse_hosts:
        evidence.append({
            "source": "Reverse DNS",
            "finding": "PTR hostname observed",
            "value": reverse_hosts,
            "severity": "info",
        })

    successful_rdap = any(
        item["rdap"]["status"] == "Checked"
        for item in ip_details
    )

    coverage_checks = {
        "dns": (
            any(
                query["status"] == "Resolved"
                for query in queries.values()
            )
        ),
        "ip_resolution": bool(ips),
        "reverse_dns": bool(reverse_hosts),
        "ip_rdap": successful_rdap,
        "email_security_dns": (
            email_security["spf"]["present"]
            or email_security["dmarc"]["present"]
        ),
    }

    # Not all checks apply to every host.
    applicable = {
        "dns": not _is_ip(host),
        "ip_resolution": True,
        "reverse_dns": any(
            _is_public_ip(ip)
            for ip in ips
        ),
        "ip_rdap": any(
            _is_public_ip(ip)
            for ip in ips
        ),
        "email_security_dns": not _is_ip(host),
    }

    eligible = sum(applicable.values())

    completed = sum(
        bool(coverage_checks[name])
        for name in coverage_checks
        if applicable[name]
    )

    coverage_score = round(
        completed / eligible * 100
        if eligible
        else 0
    )

    completed_at = _utc_now()

    lookup_performed = (
        dns_data["lookup_performed"]
        or bool(ips)
    )

    return {
        "lookup_performed": lookup_performed,
        "status": (
            "Completed"
            if lookup_performed
            else "Unavailable"
        ),
        "source": (
            "Live DNS + reverse DNS + IP RDAP"
        ),
        "analysis_type": (
            "Advanced passive defensive OSINT"
        ),
        "engine_version": ENGINE_VERSION,
        "host": host,
        "target_url": url,
        "retrieved_at": completed_at.isoformat(),
        "processing_seconds": round(
            (
                completed_at - started_at
            ).total_seconds(),
            3,
        ),
        "dns_lookup_performed": (
            dns_data["lookup_performed"]
        ),
        "dns": dns_data,
        "a_records": dns_data["a_records"],
        "aaaa_records": dns_data["aaaa_records"],
        "ns_records": dns_data["ns_records"],
        "mx_records": dns_data["mx_records"],
        "txt_records": dns_data["txt_records"],
        "cname_records": dns_data["cname_records"],
        "caa_records": dns_data["caa_records"],
        "spf": email_security["spf"],
        "dmarc": email_security["dmarc"],
        "resolved_ips": ips,
        "ip_details": ip_details,
        "network_summary": {
            "registered_networks": networks,
            "countries": countries,
            "reverse_dns_hostnames": reverse_hosts,
        },
        "organization": (
            networks[0] if networks else None
        ),
        "country": (
            countries[0] if countries else None
        ),
        "asn": None,
        "asn_note": (
            "IP RDAP does not reliably provide "
            "an ASN. A dedicated BGP/ASN data "
            "source is required."
        ),
        "evidence": evidence,
        "coverage": {
            "score": coverage_score,
            "checks": coverage_checks,
            "applicable_checks": applicable,
            "completed": completed,
            "eligible": eligible,
            "meaning": (
                "Coverage measures applicable "
                "evidence availability, not "
                "phishing probability."
            ),
        },
        "delegated_analysis": {
            "domain_registration": (
                "backend/domain_analyzer.py"
            ),
            "ssl_tls": (
                "backend/ssl_analyzer.py"
            ),
            "threat_intelligence": (
                "backend/threat_intel.py"
            ),
        },
        "socket_resolution_error": socket_error,
        "safety": {
            "passive_only": True,
            "port_scan_performed": False,
            "service_scan_performed": False,
            "exploit_performed": False,
        },
    }


# ============================================================
# SOC CORRELATION INTERFACE
# ============================================================

def correlation_view(result):
    if result is None:
        result = {}

    if not isinstance(result, dict):
        raise ValueError(
            "OSINT correlation input must be a dictionary."
        )

    evidence = []

    for index, item in enumerate(
        result.get("evidence") or [],
        start=1,
    ):
        if not isinstance(item, dict):
            continue

        row = dict(item)

        row.setdefault(
            "evidence_id",
            f"OSINT-{index:03d}",
        )

        row.setdefault("available", True)
        evidence.append(row)

    return {
        "engine": "osint_analyzer",
        "engine_version": ENGINE_VERSION,
        "host": result.get("host"),
        "status": result.get("status"),
        "available": bool(
            result.get("lookup_performed")
        ),
        "resolved_ips": (
            result.get("resolved_ips") or []
        ),
        "network_summary": (
            result.get("network_summary") or {}
        ),
        "email_security": {
            "spf": result.get("spf") or {},
            "dmarc": result.get("dmarc") or {},
        },
        "evidence": evidence,
        "coverage": result.get("coverage") or {},
        "retrieved_at": result.get("retrieved_at"),
        "safety": result.get("safety") or {},
    }


# ============================================================
# CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine_version": ENGINE_VERSION,
        "passive_only": True,
        "dns": True,
        "reverse_dns": True,
        "ip_rdap": True,
        "spf": True,
        "dmarc": True,
        "correlation_ready": True,
        "live_external_lookups": True,
        "port_scanning": False,
        "exploitation": False,
    }
