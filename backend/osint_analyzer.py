# ============================================================
# File Name: osint_analyzer.py
# Project: AI-Powered Cybersecurity Simulator with
#          OSINT-Based Phishing Detection
# Description:
# Performs advanced real passive OSINT enrichment using DNS,
# IP classification, reverse DNS, IP RDAP/network registration,
# SPF/DMARC and evidence coverage. Domain RDAP, SSL/TLS and
# threat intelligence remain in their dedicated backend modules.
# No exploitation, scanning or active attack is performed.
# ============================================================

import base64
import ipaddress
import os
import socket
import ssl
from datetime import datetime, timezone
from urllib.parse import urlparse

import dns.resolver
import requests


# ------------------------------------------------------------
# DNS LOOKUP
# ------------------------------------------------------------

def _dns(name, rtype):

    try:

        resolver = dns.resolver.Resolver()

        resolver.lifetime = 3.0
        resolver.timeout = 2.0

        answers = resolver.resolve(
            name,
            rtype
        )

        results = []

        for answer in answers:

            value = str(answer).rstrip(".")

            results.append(value)

        return results[:20]

    except Exception:

        return []


# ------------------------------------------------------------
# IP ANALYSIS
# ------------------------------------------------------------

def _ip_info(ip):

    result = {
        "ip": ip,
        "scope": "unknown",
        "reverse_dns": None,
        "version": None,
        "is_private": False,
        "is_global": False
    }

    try:

        obj = ipaddress.ip_address(ip)

        result["version"] = obj.version
        result["is_private"] = obj.is_private
        result["is_global"] = obj.is_global

        if obj.is_loopback:
            result["scope"] = "loopback"

        elif obj.is_private:
            result["scope"] = "private"

        elif obj.is_reserved:
            result["scope"] = "reserved"

        elif obj.is_multicast:
            result["scope"] = "multicast"

        elif obj.is_global:
            result["scope"] = "public"

    except Exception:

        pass

    try:

        reverse = socket.gethostbyaddr(
            ip
        )[0]

        result["reverse_dns"] = reverse

    except Exception:

        pass

    return result


# ------------------------------------------------------------
# RDAP DOMAIN REGISTRATION LOOKUP
# ------------------------------------------------------------

def _rdap_domain(host):

    result = {
        "lookup_performed": False,
        "domain": host,
        "registrar": None,
        "registration_date": None,
        "expiration_date": None,
        "domain_age_days": None,
        "status": [],
        "nameservers": [],
        "error": None
    }

    try:

        url = (
            "https://rdap.org/domain/"
            + host
        )

        response = requests.get(
            url,
            timeout=6,
            headers={
                "User-Agent":
                    "Defensive-OSINT-Research/1.0"
            }
        )

        result["lookup_performed"] = True

        if response.status_code != 200:

            result["error"] = (
                f"RDAP HTTP "
                f"{response.status_code}"
            )

            return result

        data = response.json()

        result["status"] = (
            data.get("status", [])
        )

        ns = []

        for item in data.get(
            "nameservers",
            []
        ):

            name = item.get(
                "ldhName"
            )

            if name:
                ns.append(name)

        result["nameservers"] = ns

        events = data.get(
            "events",
            []
        )

        for event in events:

            action = (
                event.get(
                    "eventAction",
                    ""
                )
                .lower()
            )

            date_value = event.get(
                "eventDate"
            )

            if not date_value:
                continue

            if action in {
                "registration",
                "registered"
            }:

                result[
                    "registration_date"
                ] = date_value

                try:

                    dt = datetime.fromisoformat(
                        date_value.replace(
                            "Z",
                            "+00:00"
                        )
                    )

                    age = (
                        datetime.now(
                            timezone.utc
                        )
                        - dt
                    ).days

                    result[
                        "domain_age_days"
                    ] = age

                except Exception:
                    pass

            elif action in {
                "expiration",
                "expiry"
            }:

                result[
                    "expiration_date"
                ] = date_value

        entities = data.get(
            "entities",
            []
        )

        for entity in entities:

            roles = entity.get(
                "roles",
                []
            )

            if "registrar" not in roles:
                continue

            vcard = entity.get(
                "vcardArray"
            )

            if (
                isinstance(vcard, list)
                and len(vcard) > 1
            ):

                for field in vcard[1]:

                    if (
                        isinstance(field, list)
                        and field[0] == "fn"
                    ):

                        result["registrar"] = (
                            field[3]
                        )

                        break

    except Exception as e:

        result["error"] = str(e)[:160]

    return result


# ------------------------------------------------------------
# SSL CERTIFICATE METADATA
# ------------------------------------------------------------

def _ssl_info(host):

    result = {
        "checked": False,
        "valid": None,
        "issuer": None,
        "subject": None,
        "serial_number": None,
        "version": None,
        "not_before": None,
        "not_after": None,
        "days_remaining": None,
        "expired": None,
        "error": None
    }

    try:

        context = ssl.create_default_context()

        with socket.create_connection(
            (host, 443),
            timeout=5
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=host
            ) as secure_sock:

                cert = secure_sock.getpeercert()

                result["checked"] = True
                result["valid"] = True

                cipher = (
                    secure_sock.cipher()
                )

                result["tls_cipher"] = (
                    cipher[0]
                    if cipher
                    else None
                )

                result["version"] = (
                    secure_sock.version()
                )

                issuer = dict(
                    x[0]
                    for x
                    in cert.get(
                        "issuer",
                        []
                    )
                )

                subject = dict(
                    x[0]
                    for x
                    in cert.get(
                        "subject",
                        []
                    )
                )

                result["issuer"] = (
                    issuer.get(
                        "organizationName"
                    )
                    or issuer.get(
                        "commonName"
                    )
                )

                result["subject"] = (
                    subject.get(
                        "commonName"
                    )
                )

                result["serial_number"] = (
                    cert.get(
                        "serialNumber"
                    )
                )

                not_before = cert.get(
                    "notBefore"
                )

                not_after = cert.get(
                    "notAfter"
                )

                result["not_before"] = (
                    not_before
                )

                result["not_after"] = (
                    not_after
                )

                if not_after:

                    expiry_ts = (
                        ssl.cert_time_to_seconds(
                            not_after
                        )
                    )

                    now_ts = (
                        datetime.now(
                            timezone.utc
                        ).timestamp()
                    )

                    remaining = int(
                        (
                            expiry_ts
                            - now_ts
                        )
                        / 86400
                    )

                    result[
                        "days_remaining"
                    ] = remaining

                    result["expired"] = (
                        remaining < 0
                    )

    except Exception as e:

        result["checked"] = True
        result["valid"] = False
        result["error"] = str(e)[:160]

    return result


# ------------------------------------------------------------
# VIRUSTOTAL URL REPUTATION
# ------------------------------------------------------------

def _virustotal(url):

    key = os.getenv(
        "VT_API_KEY",
        ""
    ).strip()

    if not key:

        return {
            "lookup_performed": False,
            "configured": False,
            "status": "Not configured",
            "malicious_detections": None,
            "suspicious_detections": None,
            "harmless": None,
            "undetected": None
        }

    try:

        url_id = (
            base64
            .urlsafe_b64encode(
                url.encode()
            )
            .decode()
            .strip("=")
        )

        response = requests.get(
            (
                "https://www.virustotal.com"
                "/api/v3/urls/"
                + url_id
            ),
            headers={
                "x-apikey": key
            },
            timeout=7
        )

        if response.status_code == 200:

            attrs = (
                response.json()
                ["data"]
                ["attributes"]
            )

            stats = attrs.get(
                "last_analysis_stats",
                {}
            )

            return {
                "lookup_performed": True,
                "configured": True,
                "status": "Checked",
                "malicious_detections":
                    stats.get(
                        "malicious",
                        0
                    ),
                "suspicious_detections":
                    stats.get(
                        "suspicious",
                        0
                    ),
                "harmless":
                    stats.get(
                        "harmless",
                        0
                    ),
                "undetected":
                    stats.get(
                        "undetected",
                        0
                    ),
                "reputation":
                    attrs.get(
                        "reputation"
                    ),
                "categories":
                    attrs.get(
                        "categories",
                        {}
                    )
            }

        if response.status_code == 404:

            return {
                "lookup_performed": True,
                "configured": True,
                "status":
                    "No existing VirusTotal report",
                "malicious_detections": None,
                "suspicious_detections": None
            }

        return {
            "lookup_performed": True,
            "configured": True,
            "status": (
                "VirusTotal HTTP "
                + str(
                    response.status_code
                )
            ),
            "malicious_detections": None,
            "suspicious_detections": None
        }

    except Exception as e:

        return {
            "lookup_performed": False,
            "configured": True,
            "status": "Check failed",
            "error": str(e)[:160],
            "malicious_detections": None,
            "suspicious_detections": None
        }



# ------------------------------------------------------------
# ADVANCED DNS / EMAIL SECURITY HELPERS
# ------------------------------------------------------------

def _dns_detailed(name, rtype):
    result = {
        "query": name,
        "record_type": rtype,
        "lookup_performed": False,
        "status": "Unavailable",
        "records": [],
        "error": None
    }

    try:
        resolver = dns.resolver.Resolver()
        resolver.lifetime = 4.0
        resolver.timeout = 2.0

        answers = resolver.resolve(
            name,
            rtype,
            raise_on_no_answer=False
        )

        result["lookup_performed"] = True

        if answers.rrset is None:
            result["status"] = "No answer"
            return result

        values = []

        for answer in answers:
            value = str(answer).rstrip(".")

            if value not in values:
                values.append(value)

        result["records"] = values[:30]
        result["status"] = (
            "Resolved"
            if values
            else "No answer"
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

    except Exception as exc:
        result["status"] = "Lookup failed"
        result["error"] = str(exc)[:200]

    return result


def _normalize_txt(records):
    output = []

    for value in records:
        cleaned = (
            str(value)
            .replace('" "', "")
            .strip('"')
        )

        if cleaned not in output:
            output.append(cleaned)

    return output


def _email_security(host, txt_records):
    spf = [
        value
        for value in txt_records
        if value.lower().startswith("v=spf1")
    ]

    dmarc_query = _dns_detailed(
        "_dmarc." + host,
        "TXT"
    )

    dmarc_records = _normalize_txt(
        dmarc_query.get("records", [])
    )

    dmarc_records = [
        value
        for value in dmarc_records
        if value.lower().startswith("v=dmarc1")
    ]

    policy = None

    for record in dmarc_records:
        for part in record.split(";"):
            part = part.strip()

            if part.lower().startswith("p="):
                policy = part.split("=", 1)[1].strip()
                break

    return {
        "spf": {
            "present": bool(spf),
            "records": spf
        },
        "dmarc": {
            "lookup_performed":
                dmarc_query.get("lookup_performed", False),
            "status":
                dmarc_query.get("status"),
            "present":
                bool(dmarc_records),
            "policy":
                policy,
            "records":
                dmarc_records,
            "error":
                dmarc_query.get("error")
        }
    }


# ------------------------------------------------------------
# IP RDAP / NETWORK REGISTRATION
# ------------------------------------------------------------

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
        "error": None
    }

    try:
        obj = ipaddress.ip_address(ip)

        if not obj.is_global:
            result["status"] = "Skipped for non-public IP"
            return result

        response = requests.get(
            "https://rdap.org/ip/" + ip,
            timeout=7,
            headers={
                "User-Agent":
                    "CyberLab-AI-Passive-OSINT/2.0",
                "Accept":
                    "application/rdap+json, application/json"
            }
        )

        result["lookup_performed"] = True

        if response.status_code != 200:
            result["status"] = (
                f"RDAP HTTP {response.status_code}"
            )
            return result

        data = response.json()

        result.update({
            "status": "Checked",
            "handle": data.get("handle"),
            "network_name": data.get("name"),
            "network_type": data.get("type"),
            "start_address": data.get("startAddress"),
            "end_address": data.get("endAddress"),
            "country": data.get("country"),
            "parent_handle": data.get("parentHandle")
        })

        entities = []

        for entity in data.get("entities", [])[:15]:
            if not isinstance(entity, dict):
                continue

            entities.append({
                "handle": entity.get("handle"),
                "roles": entity.get("roles", [])
            })

        result["entities"] = entities

        result["events"] = [
            {
                "action": item.get("eventAction"),
                "date": item.get("eventDate")
            }
            for item in data.get("events", [])[:15]
            if isinstance(item, dict)
        ]

    except requests.Timeout:
        result["status"] = "Timeout"
        result["error"] = "IP RDAP request timed out"

    except Exception as exc:
        result["status"] = "Lookup failed"
        result["error"] = str(exc)[:200]

    return result


def _advanced_ip_info(ip):
    result = _ip_info(ip)

    try:
        obj = ipaddress.ip_address(ip)

        result["is_loopback"] = obj.is_loopback
        result["is_reserved"] = obj.is_reserved
        result["is_multicast"] = obj.is_multicast
        result["is_link_local"] = obj.is_link_local
        result["is_unspecified"] = obj.is_unspecified

    except Exception:
        result["is_loopback"] = False
        result["is_reserved"] = False
        result["is_multicast"] = False
        result["is_link_local"] = False
        result["is_unspecified"] = False

    rdap = _ip_rdap(ip)

    result["rdap"] = rdap
    result["network_handle"] = rdap.get("handle")
    result["network_name"] = rdap.get("network_name")
    result["network_type"] = rdap.get("network_type")
    result["network_start"] = rdap.get("start_address")
    result["network_end"] = rdap.get("end_address")
    result["country"] = rdap.get("country")

    return result


# ------------------------------------------------------------
# MAIN ADVANCED PASSIVE OSINT ANALYSIS
# ------------------------------------------------------------

def analyze_host(host, url=None):
    started_at = datetime.now(timezone.utc)

    host = str(host or "").strip().lower().rstrip(".")

    if not host:
        raise ValueError("Host is required.")

    if "://" in host:
        parsed = urlparse(host)
        host = (parsed.hostname or "").lower()

    if not host:
        raise ValueError("A valid host is required.")

    # DNS queries with real per-query status.
    queries = {
        "A": _dns_detailed(host, "A"),
        "AAAA": _dns_detailed(host, "AAAA"),
        "NS": _dns_detailed(host, "NS"),
        "MX": _dns_detailed(host, "MX"),
        "TXT": _dns_detailed(host, "TXT"),
        "CNAME": _dns_detailed(host, "CNAME"),
        "CAA": _dns_detailed(host, "CAA")
    }

    txt_records = _normalize_txt(
        queries["TXT"].get("records", [])
    )

    email_security = _email_security(
        host,
        txt_records
    )

    dns_data = {
        "lookup_performed": any(
            item.get("lookup_performed") is True
            for item in queries.values()
        ),
        "a_records":
            queries["A"].get("records", []),
        "aaaa_records":
            queries["AAAA"].get("records", []),
        "ns_records":
            queries["NS"].get("records", []),
        "mx_records":
            queries["MX"].get("records", []),
        "txt_records":
            txt_records,
        "cname_records":
            queries["CNAME"].get("records", []),
        "caa_records":
            queries["CAA"].get("records", []),
        "query_status": {
            key: value.get("status")
            for key, value in queries.items()
        },
        "queries": queries
    }

    # Resolve addresses from DNS and socket resolver.
    ips = (
        dns_data["a_records"]
        + dns_data["aaaa_records"]
    )

    socket_error = None

    try:
        records = socket.getaddrinfo(host, None)

        for record in records:
            address = record[4][0]

            if address not in ips:
                ips.append(address)

    except Exception as exc:
        socket_error = str(exc)[:200]

    valid_ips = []

    for ip in ips:
        try:
            ipaddress.ip_address(ip)

            if ip not in valid_ips:
                valid_ips.append(ip)

        except ValueError:
            pass

    ips = valid_ips[:12]

    ip_details = [
        _advanced_ip_info(ip)
        for ip in ips
    ]

    public_networks = []

    countries = []
    reverse_hosts = []

    for item in ip_details:
        network_name = item.get("network_name")
        country = item.get("country")
        reverse = item.get("reverse_dns")

        if network_name and network_name not in public_networks:
            public_networks.append(network_name)

        if country and country not in countries:
            countries.append(country)

        if reverse and reverse not in reverse_hosts:
            reverse_hosts.append(reverse)

    evidence = []

    if ips:
        evidence.append({
            "source": "DNS",
            "finding": "Host resolved successfully",
            "value": ips,
            "severity": "info"
        })

    elif dns_data["lookup_performed"]:
        evidence.append({
            "source": "DNS",
            "finding": "No A/AAAA address was returned",
            "value": host,
            "severity": "medium"
        })

    if dns_data["mx_records"]:
        evidence.append({
            "source": "DNS",
            "finding": "Mail infrastructure detected",
            "value": dns_data["mx_records"],
            "severity": "info"
        })

    if email_security["spf"]["present"]:
        evidence.append({
            "source": "Email Security",
            "finding": "SPF record detected",
            "value": email_security["spf"]["records"],
            "severity": "info"
        })

    if email_security["dmarc"]["present"]:
        evidence.append({
            "source": "Email Security",
            "finding": "DMARC record detected",
            "value": email_security["dmarc"]["policy"],
            "severity": "info"
        })

    non_public = [
        {
            "ip": item.get("ip"),
            "scope": item.get("scope")
        }
        for item in ip_details
        if item.get("scope") != "public"
    ]

    if non_public:
        evidence.append({
            "source": "IP Analysis",
            "finding": "Non-public IP scope observed",
            "value": non_public,
            "severity": "medium"
        })

    if reverse_hosts:
        evidence.append({
            "source": "Reverse DNS",
            "finding": "PTR/reverse DNS hostname observed",
            "value": reverse_hosts,
            "severity": "info"
        })

    coverage_checks = {
        "dns":
            dns_data["lookup_performed"],
        "ip_resolution":
            bool(ips),
        "reverse_dns":
            bool(reverse_hosts),
        "ip_rdap":
            any(
                item.get("rdap", {}).get(
                    "lookup_performed"
                ) is True
                for item in ip_details
            ),
        "email_security_dns":
            (
                email_security["spf"]["present"]
                or
                email_security["dmarc"]["present"]
            )
    }

    completed_checks = sum(
        1
        for value in coverage_checks.values()
        if value
    )

    coverage_score = round(
        completed_checks
        / len(coverage_checks)
        * 100
    )

    completed_at = datetime.now(timezone.utc)

    return {
        "lookup_performed": (
            dns_data["lookup_performed"]
            or bool(ips)
        ),
        "status": (
            "Completed"
            if (
                dns_data["lookup_performed"]
                or ips
            )
            else "Unavailable"
        ),
        "source":
            "Live DNS + reverse DNS + IP RDAP",
        "analysis_type":
            "Advanced passive defensive OSINT",
        "host": host,
        "target_url": url,
        "retrieved_at": completed_at.isoformat(),
        "processing_seconds": round(
            (
                completed_at
                - started_at
            ).total_seconds(),
            3
        ),

        "dns_lookup_performed":
            dns_data["lookup_performed"],
        "dns": dns_data,

        # Compatibility fields for existing frontend/AI.
        "a_records":
            dns_data["a_records"],
        "aaaa_records":
            dns_data["aaaa_records"],
        "ns_records":
            dns_data["ns_records"],
        "mx_records":
            dns_data["mx_records"],
        "txt_records":
            dns_data["txt_records"],
        "cname_records":
            dns_data["cname_records"],
        "caa_records":
            dns_data["caa_records"],

        "spf": email_security["spf"],
        "dmarc": email_security["dmarc"],

        "resolved_ips": ips,
        "ip_details": ip_details,

        "network_summary": {
            "registered_networks": public_networks,
            "countries": countries,
            "reverse_dns_hostnames": reverse_hosts
        },

        # These compatibility values use only real returned data.
        "organization": (
            public_networks[0]
            if public_networks
            else None
        ),
        "country": (
            countries[0]
            if countries
            else None
        ),

        # IP RDAP does not reliably provide an ASN number.
        "asn": None,
        "asn_note": (
            "ASN is not guessed from IP RDAP. "
            "A dedicated ASN/BGP data source is required "
            "for a verified ASN number."
        ),

        "evidence": evidence,

        "coverage": {
            "score": coverage_score,
            "checks": coverage_checks,
            "meaning": (
                "Coverage shows which passive evidence "
                "families returned usable data. It is not "
                "a phishing probability."
            )
        },

        "delegated_analysis": {
            "domain_registration":
                "backend/domain_analyzer.py",
            "ssl_tls":
                "backend/ssl_analyzer.py",
            "threat_intelligence":
                "backend/threat_intel.py"
        },

        "socket_resolution_error":
            socket_error,

        "safety": {
            "passive_only": True,
            "port_scan_performed": False,
            "service_scan_performed": False,
            "exploit_performed": False
        }
    }

# ============================================================
# ADVANCED CORRELATION INTERFACE - v3.0
# ============================================================
ENGINE_VERSION="3.0.0"
def correlation_view(result):
    """Return a stable, evidence-correlation-ready view without inventing data."""
    result=result or {}
    evidence=[]
    for index,item in enumerate(result.get("evidence") or [],1):
        if not isinstance(item,dict):continue
        row=dict(item)
        row.setdefault("evidence_id",f"OSINT-{index:03d}")
        row.setdefault("available",True)
        evidence.append(row)
    coverage=result.get("coverage") or {}
    return {"engine":"osint_analyzer","engine_version":ENGINE_VERSION,"host":result.get("host"),"status":result.get("status"),"available":bool(result.get("lookup_performed")),"resolved_ips":result.get("resolved_ips") or [],"network_summary":result.get("network_summary") or {},"email_security":{"spf":result.get("spf") or {},"dmarc":result.get("dmarc") or {}},"evidence":evidence,"coverage":coverage,"retrieved_at":result.get("retrieved_at"),"safety":result.get("safety") or {}}
def capabilities():
    return {"engine_version":ENGINE_VERSION,"passive_only":True,"dns":True,"reverse_dns":True,"ip_rdap":True,"spf":True,"dmarc":True,"correlation_ready":True}
