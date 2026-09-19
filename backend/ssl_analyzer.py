# ============================================================
# File Name: ssl_analyzer.py
# Project: AI-Powered Cybersecurity Simulator with
#          OSINT-Based Phishing Detection
# Description:
# Performs advanced real passive SSL/TLS analysis. It validates
# the live certificate chain/hostname, extracts certificate and
# negotiated TLS metadata, and performs a second metadata-only
# handshake when verification fails so the analyst can still see
# the certificate presented by the server.
#
# No fake/static certificate information is generated.
# No port scan, exploitation or active attack is performed.
# ============================================================

from datetime import datetime, timezone
import socket
import ssl
from urllib.parse import urlparse


SSL_PORT = 443
SOCKET_TIMEOUT = 8


def _clean_host(host):
    value = str(host or "").strip()

    if "://" in value:
        value = (
            urlparse(value).hostname
            or ""
        )

    return value.strip("[]").lower().rstrip(".")


def _name_to_dict(name):
    result = {}

    for group in name or []:
        for key, value in group:
            key = str(key)
            value = str(value)

            # Preserve repeated RDN attributes instead of silently
            # overwriting them.
            if key in result:
                current = result[key]

                if not isinstance(current, list):
                    current = [current]

                current.append(value)
                result[key] = current
            else:
                result[key] = value

    return result


def _parse_cert_date(value):
    if not value:
        return None

    try:
        timestamp = ssl.cert_time_to_seconds(value)
        return datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc
        )
    except (ValueError, TypeError, OverflowError):
        return None


def _iso_date(value):
    parsed = _parse_cert_date(value)
    return parsed.isoformat() if parsed else None


def _extract_sans(cert):
    dns_names = []
    ip_addresses = []

    for san_type, san_value in cert.get(
        "subjectAltName",
        []
    ):
        value = str(san_value)

        if san_type == "DNS":
            dns_names.append(value)

        elif san_type in {
            "IP Address",
            "IP"
        }:
            ip_addresses.append(value)

    return {
        "dns_names": sorted(set(dns_names)),
        "ip_addresses": sorted(set(ip_addresses))
    }


def _hostname_matches(cert, host):
    """
    Compatibility hostname check.

    A verified default TLS handshake already validates hostname.
    This helper is useful for metadata obtained through the
    fallback unverified handshake.
    """
    try:
        ssl.match_hostname(cert, host)
        return True
    except Exception:
        return False


def _expiration_information(not_before, not_after):
    start = _parse_cert_date(not_before)
    expiry = _parse_cert_date(not_after)
    now = datetime.now(timezone.utc)

    result = {
        "not_yet_valid": None,
        "expired": None,
        "days_remaining": None,
        "validity_days": None
    }

    if start is not None:
        result["not_yet_valid"] = now < start

    if expiry is not None:
        seconds = (expiry - now).total_seconds()
        result["expired"] = seconds < 0
        result["days_remaining"] = int(seconds / 86400)

    if start is not None and expiry is not None:
        result["validity_days"] = int(
            (expiry - start).total_seconds()
            / 86400
        )

    return result


def _security_indicators(
    certificate_verified,
    hostname_valid,
    not_yet_valid,
    expired,
    days_remaining,
    tls_version,
    cipher_bits
):
    indicators = []

    if certificate_verified is False:
        indicators.append({
            "severity": "High",
            "indicator":
                "The server certificate could not be verified "
                "against the local trusted CA store."
        })

    if hostname_valid is False:
        indicators.append({
            "severity": "High",
            "indicator":
                "Certificate hostname does not match the target host."
        })

    if not_yet_valid is True:
        indicators.append({
            "severity": "High",
            "indicator":
                "Certificate validity period has not started yet."
        })

    if expired is True:
        indicators.append({
            "severity": "High",
            "indicator":
                "SSL/TLS certificate is expired."
        })

    elif (
        days_remaining is not None
        and days_remaining <= 7
    ):
        indicators.append({
            "severity": "Medium",
            "indicator":
                "SSL/TLS certificate expires within 7 days."
        })

    elif (
        days_remaining is not None
        and days_remaining <= 30
    ):
        indicators.append({
            "severity": "Low",
            "indicator":
                "SSL/TLS certificate expires within 30 days."
        })

    if tls_version in {
        "TLSv1",
        "TLSv1.1"
    }:
        indicators.append({
            "severity": "Medium",
            "indicator":
                f"Legacy TLS protocol negotiated: {tls_version}."
        })

    if (
        cipher_bits is not None
        and isinstance(cipher_bits, int)
        and cipher_bits < 128
    ):
        indicators.append({
            "severity": "Medium",
            "indicator":
                f"Negotiated cipher reports only {cipher_bits} bits."
        })

    return indicators


def _verified_handshake(host):
    """
    Normal TLS connection with CA-chain and hostname validation.
    """
    context = ssl.create_default_context()

    with socket.create_connection(
        (host, SSL_PORT),
        timeout=SOCKET_TIMEOUT
    ) as raw_socket:

        with context.wrap_socket(
            raw_socket,
            server_hostname=host
        ) as tls_socket:

            return {
                "certificate_verified": True,
                "certificate": tls_socket.getpeercert(),
                "cipher": tls_socket.cipher(),
                "tls_version": tls_socket.version(),
                "peer": tls_socket.getpeername(),
                "compression": tls_socket.compression(),
                "selected_alpn_protocol":
                    tls_socket.selected_alpn_protocol()
            }


def _unverified_handshake(host):
    """
    Metadata fallback only.

    This does NOT mark the certificate trusted. It allows the
    investigator to capture the certificate metadata presented by
    a host whose chain/hostname fails normal verification.
    """
    context = ssl.SSLContext(
        ssl.PROTOCOL_TLS_CLIENT
    )
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

    with socket.create_connection(
        (host, SSL_PORT),
        timeout=SOCKET_TIMEOUT
    ) as raw_socket:

        with context.wrap_socket(
            raw_socket,
            server_hostname=host
        ) as tls_socket:

            # getpeercert() returns an empty dict in CERT_NONE mode,
            # but the DER certificate is still available.
            der_certificate = tls_socket.getpeercert(
                binary_form=True
            )

            return {
                "certificate_verified": False,
                "certificate": tls_socket.getpeercert(),
                "certificate_der_length":
                    len(der_certificate)
                    if der_certificate
                    else None,
                "cipher": tls_socket.cipher(),
                "tls_version": tls_socket.version(),
                "peer": tls_socket.getpeername(),
                "compression": tls_socket.compression(),
                "selected_alpn_protocol":
                    tls_socket.selected_alpn_protocol()
            }


def _build_result(
    host,
    retrieved_at,
    connection,
    verification_error=None
):
    cert = connection.get(
        "certificate"
    ) or {}

    cipher_info = connection.get(
        "cipher"
    )

    tls_version = connection.get(
        "tls_version"
    )

    peer = connection.get(
        "peer"
    )

    subject = _name_to_dict(
        cert.get("subject", [])
    )

    issuer = _name_to_dict(
        cert.get("issuer", [])
    )

    sans = _extract_sans(cert)

    not_before_raw = cert.get(
        "notBefore"
    )

    not_after_raw = cert.get(
        "notAfter"
    )

    expiration = _expiration_information(
        not_before_raw,
        not_after_raw
    )

    certificate_verified = connection.get(
        "certificate_verified"
    )

    # A successful verified handshake already proves hostname
    # validation. Fallback metadata may not include parsed names.
    if certificate_verified is True:
        hostname_valid = True

    elif cert:
        hostname_valid = _hostname_matches(
            cert,
            host
        )

    else:
        hostname_valid = None

    cipher_name = None
    cipher_protocol = None
    cipher_bits = None

    if cipher_info:
        if len(cipher_info) > 0:
            cipher_name = cipher_info[0]

        if len(cipher_info) > 1:
            cipher_protocol = cipher_info[1]

        if len(cipher_info) > 2:
            cipher_bits = cipher_info[2]

    indicators = _security_indicators(
        certificate_verified,
        hostname_valid,
        expiration.get("not_yet_valid"),
        expiration.get("expired"),
        expiration.get("days_remaining"),
        tls_version,
        cipher_bits
    )

    parsed_certificate_available = bool(
        cert
    )

    coverage_checks = {
        "tls_connection": bool(tls_version),
        "certificate_parsed":
            parsed_certificate_available,
        "certificate_verified":
            certificate_verified is not None,
        "identity":
            bool(subject or sans["dns_names"]),
        "issuer":
            bool(issuer),
        "validity":
            bool(not_before_raw or not_after_raw),
        "cipher":
            bool(cipher_name)
    }

    coverage_score = round(
        sum(
            1
            for value in coverage_checks.values()
            if value
        )
        / len(coverage_checks)
        * 100
    )

    return {
        "lookup_performed": True,
        "checked": True,
        "status": (
            "Verified"
            if certificate_verified
            else "TLS connected; certificate verification failed"
        ),
        "source": "Live SSL/TLS",
        "retrieved_at": retrieved_at,
        "host": host,
        "port": SSL_PORT,

        # Compatibility fields used by risk/AI.
        "valid": certificate_verified,
        "certificate_valid":
            certificate_verified,
        "hostname_valid":
            hostname_valid,
        "hostname_match":
            hostname_valid,
        "expired":
            expiration.get("expired"),
        "days_remaining":
            expiration.get("days_remaining"),

        # Connection
        "connected_ip":
            peer[0] if peer else None,
        "connected_port":
            peer[1] if peer and len(peer) > 1 else None,
        "tls_version": tls_version,
        "cipher": cipher_name,
        "cipher_protocol": cipher_protocol,
        "cipher_bits": cipher_bits,
        "compression":
            connection.get("compression"),
        "selected_alpn_protocol":
            connection.get(
                "selected_alpn_protocol"
            ),

        # Certificate identity
        "subject": subject,
        "common_name":
            subject.get("commonName"),
        "organization":
            subject.get("organizationName"),
        "issuer": issuer,
        "issuer_common_name":
            issuer.get("commonName"),
        "issuer_organization":
            issuer.get("organizationName"),

        # Validity
        "valid_from":
            _iso_date(not_before_raw),
        "valid_until":
            _iso_date(not_after_raw),
        "not_yet_valid":
            expiration.get("not_yet_valid"),
        "validity_days":
            expiration.get("validity_days"),

        # Certificate details
        "serial_number":
            cert.get("serialNumber"),
        "version":
            cert.get("version"),
        "subject_alt_names":
            sans["dns_names"],
        "san_count":
            len(sans["dns_names"]),
        "san_ip_addresses":
            sans["ip_addresses"],

        # Revocation / issuer metadata exposed by Python/OpenSSL
        "ocsp":
            cert.get("OCSP", []),
        "ca_issuers":
            cert.get("caIssuers", []),
        "crl_distribution_points":
            cert.get(
                "crlDistributionPoints",
                []
            ),

        # Verification
        "certificate_verified":
            certificate_verified,
        "verification_error":
            verification_error,
        "parsed_certificate_available":
            parsed_certificate_available,
        "certificate_der_length":
            connection.get(
                "certificate_der_length"
            ),

        # Evidence interpretation
        "security_indicators": indicators,
        "indicator_count": len(indicators),

        "coverage": {
            "score": coverage_score,
            "checks": coverage_checks,
            "meaning": (
                "Coverage shows which SSL/TLS evidence families "
                "were available. It is not a phishing probability."
            )
        },

        "safety": {
            "passive_tls_handshake_only": True,
            "port_scan_performed": False,
            "service_scan_performed": False,
            "exploit_performed": False
        },

        "error": (
            verification_error
            if certificate_verified is False
            else None
        )
    }


def analyze_ssl(host):
    host = _clean_host(host)

    retrieved_at = datetime.now(
        timezone.utc
    ).isoformat()

    if not host:
        return {
            "lookup_performed": False,
            "checked": False,
            "status": "Unavailable",
            "source": "Live SSL/TLS",
            "host": host,
            "retrieved_at": retrieved_at,
            "error": "Host is empty."
        }

    try:
        connection = _verified_handshake(
            host
        )

        return _build_result(
            host,
            retrieved_at,
            connection
        )

    except ssl.SSLCertVerificationError as exc:
        verification_error = str(exc)[:400]

        # Important improvement: preserve real TLS connection
        # metadata even when trust validation fails.
        try:
            fallback = _unverified_handshake(
                host
            )

            return _build_result(
                host,
                retrieved_at,
                fallback,
                verification_error
            )

        except Exception as fallback_exc:
            return {
                "lookup_performed": True,
                "checked": True,
                "status":
                    "Certificate verification failed",
                "source": "Live SSL/TLS",
                "retrieved_at": retrieved_at,
                "host": host,
                "port": SSL_PORT,
                "valid": False,
                "certificate_valid": False,
                "verification_error":
                    verification_error,
                "error": (
                    verification_error
                    + " | Metadata fallback failed: "
                    + str(fallback_exc)[:200]
                )
            }

    except ssl.SSLError as exc:
        return {
            "lookup_performed": True,
            "checked": True,
            "status": "TLS error",
            "source": "Live SSL/TLS",
            "retrieved_at": retrieved_at,
            "host": host,
            "port": SSL_PORT,
            "valid": False,
            "certificate_valid": False,
            "error": str(exc)[:400]
        }

    except socket.timeout:
        return {
            "lookup_performed": False,
            "checked": False,
            "status": "Unavailable",
            "source": "Live SSL/TLS",
            "retrieved_at": retrieved_at,
            "host": host,
            "port": SSL_PORT,
            "error": "SSL/TLS connection timed out."
        }

    except socket.gaierror as exc:
        return {
            "lookup_performed": False,
            "checked": False,
            "status": "Unavailable",
            "source": "Live SSL/TLS",
            "retrieved_at": retrieved_at,
            "host": host,
            "port": SSL_PORT,
            "error":
                "Unable to resolve host: "
                + str(exc)[:300]
        }

    except ConnectionRefusedError:
        return {
            "lookup_performed": False,
            "checked": False,
            "status": "Unavailable",
            "source": "Live SSL/TLS",
            "retrieved_at": retrieved_at,
            "host": host,
            "port": SSL_PORT,
            "error":
                "HTTPS/TLS connection was refused."
        }

    except OSError as exc:
        return {
            "lookup_performed": False,
            "checked": False,
            "status": "Unavailable",
            "source": "Live SSL/TLS",
            "retrieved_at": retrieved_at,
            "host": host,
            "port": SSL_PORT,
            "error": str(exc)[:300]
        }
