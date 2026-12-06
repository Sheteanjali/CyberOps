
"""
CyberLab AI - SSL/TLS Analyzer
=============================

File: backend/ssl_analyzer.py
Version: 3.2.0

Features:
- Real TLS connection
- Certificate chain and hostname verification
- Certificate validity and expiry
- Certificate SHA-256 fingerprint
- TLS protocol and cipher information
- Subject, issuer, SAN and certificate metadata
- Metadata-only fallback for verification failures
- Security indicators and evidence coverage

The analyzer connects to TCP port 443 only.
It does not scan ports or exploit services.

Important:
An unverified TLS connection is never considered
a trusted or valid certificate.
"""

from __future__ import annotations

import hashlib
import ipaddress
import logging
import math
import re
import socket
import ssl

from datetime import datetime, timezone
from urllib.parse import urlsplit


ENGINE_VERSION = "3.2.0"

SSL_PORT = 443
SOCKET_TIMEOUT = 8

MAX_HOST_LENGTH = 253

logger = logging.getLogger(__name__)


# ============================================================
# HOST VALIDATION
# ============================================================

def _clean_host(host):
    """
    Normalize a hostname or HTTPS URL.

    Raises ValueError for invalid inputs.
    """

    if not isinstance(host, str):
        raise ValueError("Host must be a string.")

    value = host.strip()

    if not value:
        raise ValueError("Host is empty.")

    if len(value) > 2048:
        raise ValueError("Host input is too long.")

    if "://" in value:
        parsed = urlsplit(value)

        if parsed.scheme.lower() not in ("http", "https"):
            raise ValueError(
                "Only HTTP/HTTPS URLs are supported."
            )

    else:
        parsed = urlsplit("//" + value)

    if parsed.username is not None:
        raise ValueError(
            "Credentials in URLs are not supported."
        )

    if parsed.password is not None:
        raise ValueError(
            "Credentials in URLs are not supported."
        )

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(
            "Invalid URL port."
        ) from exc

    if port not in (None, SSL_PORT):
        raise ValueError(
            "Only HTTPS port 443 is supported."
        )

    hostname = parsed.hostname

    if not hostname:
        raise ValueError(
            "A valid hostname is required."
        )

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
        hostname = (
            hostname.encode("idna")
            .decode("ascii")
            .lower()
        )
    except UnicodeError as exc:
        raise ValueError(
            "Invalid internationalized hostname."
        ) from exc

    if len(hostname) > MAX_HOST_LENGTH:
        raise ValueError(
            "Hostname exceeds the maximum length."
        )

    labels = hostname.split(".")

    pattern = re.compile(
        r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
    )

    if not all(
        pattern.fullmatch(label)
        for label in labels
    ):
        raise ValueError(
            "Hostname contains invalid characters."
        )

    return hostname


def _is_ip_address(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _utc_now():
    return datetime.now(timezone.utc).isoformat()


# ============================================================
# CERTIFICATE NAME HELPERS
# ============================================================

def _name_to_dict(name):
    result = {}

    for group in name or []:
        for key, value in group:
            key = str(key)
            value = str(value)

            if key in result:
                current = result[key]

                if not isinstance(current, list):
                    current = [current]

                current.append(value)
                result[key] = current

            else:
                result[key] = value

    return result


def _extract_sans(cert):
    dns_names = []
    ip_addresses = []

    for san_type, san_value in cert.get(
        "subjectAltName", []
    ):
        value = str(san_value)

        if san_type == "DNS":
            dns_names.append(value)

        elif san_type in ("IP Address", "IP"):
            ip_addresses.append(value)

    return {
        "dns_names": sorted(set(dns_names)),
        "ip_addresses": sorted(set(ip_addresses)),
    }


# ============================================================
# CERTIFICATE DATE HELPERS
# ============================================================

def _parse_cert_date(value):
    if not value:
        return None

    try:
        timestamp = ssl.cert_time_to_seconds(value)

        return datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc,
        )

    except (
        ValueError,
        TypeError,
        OverflowError,
        OSError,
    ):
        return None


def _iso_date(value):
    parsed = _parse_cert_date(value)

    return parsed.isoformat() if parsed else None


def _expiration_information(not_before, not_after):
    start = _parse_cert_date(not_before)
    expiry = _parse_cert_date(not_after)

    now = datetime.now(timezone.utc)

    result = {
        "not_yet_valid": None,
        "expired": None,
        "days_remaining": None,
        "validity_days": None,
    }

    if start is not None:
        result["not_yet_valid"] = now < start

    if expiry is not None:
        seconds = (expiry - now).total_seconds()

        result["expired"] = seconds < 0

        result["days_remaining"] = math.floor(
            seconds / 86400
        )

    if start is not None and expiry is not None:
        result["validity_days"] = (
            expiry - start
        ).days

    return result


# ============================================================
# CERTIFICATE HOSTNAME CHECK
# ============================================================

def _dns_name_matches(pattern, hostname):
    """
    Conservative DNS SAN matcher.

    Wildcards match one DNS label only.
    """

    pattern = str(pattern).lower().rstrip(".")
    hostname = str(hostname).lower().rstrip(".")

    if pattern == hostname:
        return True

    if not pattern.startswith("*."):
        return False

    suffix = pattern[2:]

    if not suffix or "*" in suffix:
        return False

    if not hostname.endswith("." + suffix):
        return False

    prefix = hostname[:-(len(suffix) + 1)]

    return bool(prefix) and "." not in prefix


def _hostname_matches(cert, host):
    """
    Best-effort certificate identity matching.

    This does not replace OpenSSL's verified
    TLS handshake.
    """

    if not cert:
        return None

    sans = _extract_sans(cert)

    if _is_ip_address(host):
        try:
            target = ipaddress.ip_address(host)

            for address in sans["ip_addresses"]:
                try:
                    if ipaddress.ip_address(address) == target:
                        return True
                except ValueError:
                    continue

            return False

        except ValueError:
            return None

    dns_names = sans["dns_names"]

    if dns_names:
        return any(
            _dns_name_matches(name, host)
            for name in dns_names
        )

    subject = _name_to_dict(
        cert.get("subject", [])
    )

    common_name = subject.get("commonName")

    if isinstance(common_name, list):
        common_names = common_name
    elif common_name:
        common_names = [common_name]
    else:
        common_names = []

    if not common_names:
        return None

    return any(
        _dns_name_matches(name, host)
        for name in common_names
    )


# ============================================================
# OPTIONAL DER CERTIFICATE PARSING
# ============================================================

def _parse_der_certificate(der_certificate):
    """
    Parse the peer certificate using cryptography
    when the dependency is installed.

    Useful because ssl.getpeercert() returns {}
    when verification is disabled.

    No certificate trust is inferred here.
    """

    if not der_certificate:
        return {}

    result = {
        "certificate_der_length": len(der_certificate),
        "sha256_fingerprint": hashlib.sha256(
            der_certificate
        ).hexdigest().upper(),
    }

    try:
        from cryptography import x509
        from cryptography.x509.oid import NameOID

        certificate = (
            x509.load_der_x509_certificate(
                der_certificate
            )
        )

        def _name_attributes(name):
            output = {}

            for attribute in name:
                key = attribute.oid._name or (
                    attribute.oid.dotted_string
                )

                value = str(attribute.value)

                if key in output:
                    existing = output[key]

                    if not isinstance(existing, list):
                        existing = [existing]

                    existing.append(value)
                    output[key] = existing
                else:
                    output[key] = value

            return output

        def _legacy_name(name):
            groups = []

            for attribute in name:
                key = attribute.oid._name or (
                    attribute.oid.dotted_string
                )

                groups.append(
                    ((key, str(attribute.value)),)
                )

            return tuple(groups)

        def _legacy_time(value):
            return value.strftime(
                "%b %d %H:%M:%S %Y GMT"
            )

        start = getattr(
            certificate,
            "not_valid_before_utc",
            None,
        )

        expiry = getattr(
            certificate,
            "not_valid_after_utc",
            None,
        )

        if start is None:
            start = certificate.not_valid_before

        if expiry is None:
            expiry = certificate.not_valid_after

        if start.tzinfo is None:
            start = start.replace(
                tzinfo=timezone.utc
            )

        if expiry.tzinfo is None:
            expiry = expiry.replace(
                tzinfo=timezone.utc
            )

        subject_alt_names = []

        try:
            extension = certificate.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            )

            for name in extension.value:
                if isinstance(name, x509.DNSName):
                    subject_alt_names.append(
                        ("DNS", name.value)
                    )

                elif isinstance(name, x509.IPAddress):
                    subject_alt_names.append(
                        ("IP Address", str(name.value))
                    )

        except x509.ExtensionNotFound:
            pass

        parsed = {
            "subject": _legacy_name(
                certificate.subject
            ),
            "issuer": _legacy_name(
                certificate.issuer
            ),
            "subjectAltName": subject_alt_names,
            "notBefore": _legacy_time(start),
            "notAfter": _legacy_time(expiry),
            "serialNumber": format(
                certificate.serial_number,
                "X",
            ),
            "version": (
                certificate.version.value + 1
            ),
        }

        result["parsed_certificate"] = parsed

        result["signature_algorithm"] = (
            certificate.signature_algorithm_oid.dotted_string
        )

        result["subject_details"] = (
            _name_attributes(certificate.subject)
        )

        result["issuer_details"] = (
            _name_attributes(certificate.issuer)
        )

        result["cryptography_parsed"] = True

    except ImportError:
        result["cryptography_parsed"] = False
        result["parse_note"] = (
            "Install cryptography to parse "
            "unverified certificate metadata."
        )

    except Exception as exc:
        logger.debug(
            "DER certificate parsing failed",
            exc_info=True,
        )

        result["cryptography_parsed"] = False
        result["parse_note"] = (
            "Certificate parsing failed: "
            + type(exc).__name__
        )

    return result


# ============================================================
# SECURITY INDICATORS
# ============================================================

def _security_indicators(
    certificate_verified,
    hostname_valid,
    not_yet_valid,
    expired,
    days_remaining,
    tls_version,
    cipher_bits,
):
    indicators = []

    if certificate_verified is False:
        indicators.append({
            "severity": "High",
            "indicator": (
                "The server certificate could not be "
                "verified against the trusted CA store."
            ),
        })

    if hostname_valid is False:
        indicators.append({
            "severity": "High",
            "indicator": (
                "Certificate hostname does not match "
                "the requested host."
            ),
        })

    if not_yet_valid is True:
        indicators.append({
            "severity": "High",
            "indicator": (
                "Certificate validity period "
                "has not started."
            ),
        })

    if expired is True:
        indicators.append({
            "severity": "High",
            "indicator": (
                "SSL/TLS certificate has expired."
            ),
        })

    elif days_remaining is not None:
        if days_remaining <= 7:
            indicators.append({
                "severity": "Medium",
                "indicator": (
                    "Certificate expires within 7 days."
                ),
            })

        elif days_remaining <= 30:
            indicators.append({
                "severity": "Low",
                "indicator": (
                    "Certificate expires within 30 days."
                ),
            })

    if tls_version in ("TLSv1", "TLSv1.1"):
        indicators.append({
            "severity": "Medium",
            "indicator": (
                "Legacy TLS protocol negotiated: "
                + str(tls_version)
            ),
        })

    if (
        isinstance(cipher_bits, int)
        and cipher_bits < 128
    ):
        indicators.append({
            "severity": "Medium",
            "indicator": (
                "Negotiated cipher strength is "
                f"{cipher_bits} bits."
            ),
        })

    return indicators


# ============================================================
# VERIFIED TLS HANDSHAKE
# ============================================================

def _verified_handshake(host):
    context = ssl.create_default_context()

    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    server_hostname = (
        None if _is_ip_address(host) else host
    )

    with socket.create_connection(
        (host, SSL_PORT),
        timeout=SOCKET_TIMEOUT,
    ) as raw_socket:

        raw_socket.settimeout(SOCKET_TIMEOUT)

        with context.wrap_socket(
            raw_socket,
            server_hostname=server_hostname or host,
        ) as tls_socket:

            der_certificate = (
                tls_socket.getpeercert(
                    binary_form=True
                )
            )

            return {
                "certificate_verified": True,
                "certificate": (
                    tls_socket.getpeercert()
                ),
                "certificate_der": der_certificate,
                "cipher": tls_socket.cipher(),
                "tls_version": tls_socket.version(),
                "peer": tls_socket.getpeername(),
                "compression": (
                    tls_socket.compression()
                ),
                "selected_alpn_protocol": (
                    tls_socket.selected_alpn_protocol()
                ),
            }


# ============================================================
# UNVERIFIED METADATA HANDSHAKE
# ============================================================

def _unverified_handshake(host):
    """
    A second TLS handshake to collect metadata.

    Verification is deliberately disabled only
    for this metadata collection step.

    The resulting certificate is NOT trusted.
    """

    context = ssl.SSLContext(
        ssl.PROTOCOL_TLS_CLIENT
    )

    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    with socket.create_connection(
        (host, SSL_PORT),
        timeout=SOCKET_TIMEOUT,
    ) as raw_socket:

        raw_socket.settimeout(SOCKET_TIMEOUT)

        with context.wrap_socket(
            raw_socket,
            server_hostname=host,
        ) as tls_socket:

            der_certificate = (
                tls_socket.getpeercert(
                    binary_form=True
                )
            )

            return {
                "certificate_verified": False,
                "certificate": (
                    tls_socket.getpeercert()
                ),
                "certificate_der": der_certificate,
                "cipher": tls_socket.cipher(),
                "tls_version": tls_socket.version(),
                "peer": tls_socket.getpeername(),
                "compression": (
                    tls_socket.compression()
                ),
                "selected_alpn_protocol": (
                    tls_socket.selected_alpn_protocol()
                ),
            }


# ============================================================
# RESULT BUILDER
# ============================================================

def _build_result(
    host,
    retrieved_at,
    connection,
    verification_error=None,
):
    cert = connection.get("certificate") or {}

    der_certificate = connection.get(
        "certificate_der"
    )

    der_metadata = _parse_der_certificate(
        der_certificate
    )

    if not cert:
        cert = der_metadata.get(
            "parsed_certificate", {}
        )

    cipher_info = connection.get("cipher")
    tls_version = connection.get("tls_version")
    peer = connection.get("peer")

    subject = _name_to_dict(
        cert.get("subject", [])
    )

    issuer = _name_to_dict(
        cert.get("issuer", [])
    )

    sans = _extract_sans(cert)

    not_before_raw = cert.get("notBefore")
    not_after_raw = cert.get("notAfter")

    expiration = _expiration_information(
        not_before_raw,
        not_after_raw,
    )

    certificate_verified = connection.get(
        "certificate_verified"
    )

    if certificate_verified is True:
        hostname_valid = True

    else:
        hostname_valid = _hostname_matches(
            cert, host
        )

    cipher_name = None
    cipher_protocol = None
    cipher_bits = None

    if cipher_info:
        if len(cipher_info) >= 1:
            cipher_name = cipher_info[0]

        if len(cipher_info) >= 2:
            cipher_protocol = cipher_info[1]

        if len(cipher_info) >= 3:
            cipher_bits = cipher_info[2]

    indicators = _security_indicators(
        certificate_verified,
        hostname_valid,
        expiration["not_yet_valid"],
        expiration["expired"],
        expiration["days_remaining"],
        tls_version,
        cipher_bits,
    )

    coverage_checks = {
        "tls_connection": bool(tls_version),
        "certificate_parsed": bool(cert),
        "certificate_verified": (
            certificate_verified is not None
        ),
        "identity": bool(
            subject
            or sans["dns_names"]
            or sans["ip_addresses"]
        ),
        "issuer": bool(issuer),
        "validity": bool(
            not_before_raw and not_after_raw
        ),
        "cipher": bool(cipher_name),
        "fingerprint": bool(
            der_metadata.get(
                "sha256_fingerprint"
            )
        ),
    }

    coverage_score = round(
        sum(coverage_checks.values())
        / len(coverage_checks)
        * 100
    )

    result = {
        "lookup_performed": True,
        "checked": True,
        "status": (
            "Verified"
            if certificate_verified
            else (
                "TLS connected; "
                "certificate verification failed"
            )
        ),
        "source": "Live SSL/TLS",
        "engine_version": ENGINE_VERSION,
        "retrieved_at": retrieved_at,
        "host": host,
        "port": SSL_PORT,

        # Existing compatibility fields
        "valid": certificate_verified,
        "certificate_valid": certificate_verified,
        "certificate_verified": certificate_verified,
        "hostname_valid": hostname_valid,
        "hostname_match": hostname_valid,
        "expired": expiration["expired"],
        "days_remaining": (
            expiration["days_remaining"]
        ),

        # Connection details
        "connected_ip": (
            peer[0] if peer else None
        ),
        "connected_port": (
            peer[1]
            if peer and len(peer) > 1
            else None
        ),
        "tls_version": tls_version,
        "cipher": cipher_name,
        "cipher_protocol": cipher_protocol,
        "cipher_bits": cipher_bits,
        "compression": (
            connection.get("compression")
        ),
        "selected_alpn_protocol": (
            connection.get(
                "selected_alpn_protocol"
            )
        ),

        # Certificate subject
        "subject": subject,
        "common_name": subject.get(
            "commonName"
        ),
        "organization": subject.get(
            "organizationName"
        ),

        # Certificate issuer
        "issuer": issuer,
        "issuer_common_name": issuer.get(
            "commonName"
        ),
        "issuer_organization": issuer.get(
            "organizationName"
        ),

        # Certificate dates
        "valid_from": _iso_date(
            not_before_raw
        ),
        "valid_until": _iso_date(
            not_after_raw
        ),
        "not_yet_valid": (
            expiration["not_yet_valid"]
        ),
        "validity_days": (
            expiration["validity_days"]
        ),

        # Certificate metadata
        "serial_number": cert.get(
            "serialNumber"
        ),
        "version": cert.get("version"),
        "subject_alt_names": (
            sans["dns_names"]
        ),
        "san_count": len(
            sans["dns_names"]
        ),
        "san_ip_addresses": (
            sans["ip_addresses"]
        ),

        # SHA-256 fingerprint
        "sha256_fingerprint": (
            der_metadata.get(
                "sha256_fingerprint"
            )
        ),
        "certificate_fingerprint_sha256": (
            der_metadata.get(
                "sha256_fingerprint"
            )
        ),
        "signature_algorithm": (
            der_metadata.get(
                "signature_algorithm"
            )
        ),

        # Certificate distribution metadata
        "ocsp": cert.get(
            "OCSP", []
        ),
        "ca_issuers": cert.get(
            "caIssuers", []
        ),
        "crl_distribution_points": (
            cert.get(
                "crlDistributionPoints",
                [],
            )
        ),

        # Verification details
        "verification_error": (
            verification_error
        ),
        "parsed_certificate_available": (
            bool(cert)
        ),
        "certificate_der_length": (
            der_metadata.get(
                "certificate_der_length"
            )
        ),
        "cryptography_parsed": (
            der_metadata.get(
                "cryptography_parsed",
                False,
            )
        ),

        # Security evidence
        "security_indicators": indicators,
        "indicator_count": len(
            indicators
        ),

        "coverage": {
            "score": coverage_score,
            "checks": coverage_checks,
            "meaning": (
                "Coverage measures available "
                "TLS evidence, not phishing probability."
            ),
        },

        "safety": {
            "passive_tls_handshake_only": True,
            "port_scan_performed": False,
            "service_scan_performed": False,
            "exploit_performed": False,
        },

        "error": (
            verification_error
            if certificate_verified is False
            else None
        ),
    }

    return result


# ============================================================
# FAILURE RESULT
# ============================================================

def _failure_result(
    host,
    retrieved_at,
    status,
    error,
    *,
    lookup_performed=False,
    certificate_verified=None,
    verification_error=None,
):
    return {
        "lookup_performed": lookup_performed,
        "checked": lookup_performed,
        "status": status,
        "source": "Live SSL/TLS",
        "engine_version": ENGINE_VERSION,
        "retrieved_at": retrieved_at,
        "host": host,
        "port": SSL_PORT,

        "valid": certificate_verified,
        "certificate_valid": certificate_verified,
        "certificate_verified": certificate_verified,
        "hostname_valid": None,
        "hostname_match": None,
        "expired": None,
        "days_remaining": None,

        "tls_version": None,
        "cipher": None,
        "sha256_fingerprint": None,

        "verification_error": verification_error,
        "security_indicators": [],
        "indicator_count": 0,

        "coverage": {
            "score": 0,
            "checks": {},
            "meaning": (
                "No complete TLS evidence was available."
            ),
        },

        "safety": {
            "passive_tls_handshake_only": True,
            "port_scan_performed": False,
            "service_scan_performed": False,
            "exploit_performed": False,
        },

        "error": str(error)[:400],
    }


# ============================================================
# MAIN ANALYSIS
# ============================================================

def analyze_ssl(host):
    """
    Perform real TLS analysis of one host.

    Returns a JSON-serializable dictionary.
    """

    retrieved_at = _utc_now()

    try:
        normalized_host = _clean_host(host)

    except (ValueError, TypeError) as exc:
        return _failure_result(
            str(host or "")[:253],
            retrieved_at,
            "Invalid host",
            str(exc),
        )

    try:
        connection = _verified_handshake(
            normalized_host
        )

        return _build_result(
            normalized_host,
            retrieved_at,
            connection,
        )

    except ssl.SSLCertVerificationError as exc:
        verification_error = str(exc)[:400]

        try:
            fallback = _unverified_handshake(
                normalized_host
            )

            return _build_result(
                normalized_host,
                retrieved_at,
                fallback,
                verification_error,
            )

        except Exception as fallback_exc:
            logger.debug(
                "Unverified TLS fallback failed",
                exc_info=True,
            )

            return _failure_result(
                normalized_host,
                retrieved_at,
                "Certificate verification failed",
                (
                    verification_error
                    + " | Metadata fallback failed: "
                    + type(fallback_exc).__name__
                ),
                lookup_performed=True,
                certificate_verified=False,
                verification_error=verification_error,
            )

    except ssl.SSLError as exc:
        return _failure_result(
            normalized_host,
            retrieved_at,
            "TLS error",
            str(exc),
            lookup_performed=True,
        )

    except socket.timeout:
        return _failure_result(
            normalized_host,
            retrieved_at,
            "Unavailable",
            "SSL/TLS connection timed out.",
        )

    except socket.gaierror as exc:
        return _failure_result(
            normalized_host,
            retrieved_at,
            "Unavailable",
            "Unable to resolve host: " + str(exc),
        )

    except ConnectionRefusedError:
        return _failure_result(
            normalized_host,
            retrieved_at,
            "Unavailable",
            "HTTPS/TLS connection was refused.",
        )

    except OSError as exc:
        return _failure_result(
            normalized_host,
            retrieved_at,
            "Unavailable",
            str(exc),
        )


# ============================================================
# CAPABILITIES
# ============================================================

def capabilities():
    try:
        import cryptography

        cryptography_available = True

    except ImportError:
        cryptography_available = False

    return {
        "engine": "CyberLab SSL/TLS Analyzer",
        "version": ENGINE_VERSION,
        "real_tls_handshake": True,
        "certificate_chain_validation": True,
        "hostname_validation": True,
        "certificate_expiry": True,
        "sha256_fingerprint": True,
        "tls_protocol_metadata": True,
        "cipher_metadata": True,
        "unverified_metadata_fallback": True,
        "cryptography_available": (
            cryptography_available
        ),
        "port_scanning": False,
        "exploitation": False,
    }


# ============================================================
# END OF SSL ANALYZER v3.2.0
# ============================================================
