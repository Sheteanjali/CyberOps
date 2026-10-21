
"""
============================================================
CyberLab AI - Advanced Email Forensics Engine
File: backend/email_analyzer.py
Version: 4.0.0

Defensive capabilities:
- RFC email and MIME parsing
- Multipart plain text and HTML extraction
- Attachment metadata and SHA-256
- SPF, DKIM, DMARC header-result parsing
- Authentication-Results provenance warnings
- Sender / Reply-To / Return-Path comparison
- Unicode and IDN hostname analysis
- URL, domain, email and IP IOC extraction
- HTML link text / destination mismatch
- Hidden link and form indicators
- BEC / invoice / payment diversion indicators
- Credential-harvesting language detection
- Urgency and social engineering indicators
- Received header chain extraction
- Message-ID and Date consistency indicators
- Explainable risk assessment
- SOC recommendations
- Evidence fingerprinting

No network requests.
No attachment execution.
No URL visiting.
No independent DKIM signature verification.

Standard library only.

Existing API:
    analyze_email(raw_email=None, headers=None, body=None)
============================================================
"""

from __future__ import annotations

import hashlib
import html
import ipaddress
import json
import re
import unicodedata

from datetime import datetime, timezone
from email import policy
from email.parser import Parser
from email.utils import (
    getaddresses,
    parsedate_to_datetime,
    parseaddr,
)
from html.parser import HTMLParser
from urllib.parse import urlsplit, unquote


VERSION = "4.0.0"

MAX_EMAIL_SIZE = 10 * 1024 * 1024
MAX_BODY_CHARS = 500_000
MAX_HEADERS = 500
MAX_URLS = 200
MAX_IOCS = 200
MAX_ATTACHMENTS = 100
MAX_ATTACHMENT_HASH_BYTES = 15 * 1024 * 1024
MAX_HTML_CHARS = 500_000

URL_RE = re.compile(
    r"""https?://[^\s<>"'`]+""",
    re.IGNORECASE
)

EMAIL_RE = re.compile(
    r"[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}",
    re.IGNORECASE
)

IP_RE = re.compile(
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])"
)

AUTH_RE = re.compile(
    r"\b(spf|dkim|dmarc)\s*=\s*"
    r"(pass|fail|softfail|neutral|none|temperror|permerror|"
    r"policy|bestguesspass)\b",
    re.IGNORECASE
)

URGENT = (
    "urgent",
    "immediately",
    "suspended",
    "expires today",
    "verify now",
    "action required",
    "confidential",
    "do not call",
    "payment",
    "invoice",
    "mfa",
)

SENSITIVE = (
    "password",
    "credential",
    "pan",
    "aadhaar",
    "card",
    "otp",
    "bank",
    "sign in",
    "login",
)

BEC_PATTERNS = {
    "payment_redirection": (
        "new bank details",
        "updated bank account",
        "change of bank account",
        "change payment details",
        "revised banking details",
        "send payment to",
        "wire transfer",
        "transfer the funds",
    ),
    "executive_impersonation": (
        "ceo request",
        "from the ceo",
        "on behalf of the ceo",
        "executive request",
        "director instructed",
    ),
    "secrecy_pressure": (
        "keep this confidential",
        "do not discuss",
        "do not call",
        "don't call",
        "keep it secret",
        "between us",
    ),
    "credential_request": (
        "enter your password",
        "confirm your password",
        "verify your account",
        "reset your password",
        "enter your otp",
        "share your otp",
        "verify your identity",
    ),
    "gift_card_fraud": (
        "buy gift cards",
        "purchase gift cards",
        "gift card codes",
        "send the codes",
    ),
}

EXECUTABLE_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd",
    ".ps1", ".vbs", ".js", ".jse",
    ".hta", ".msi", ".jar", ".com",
    ".pif", ".lnk",
}

MACRO_EXTENSIONS = {
    ".docm", ".xlsm", ".pptm",
    ".xlam", ".dotm",
}

ARCHIVE_EXTENSIONS = {
    ".zip", ".rar", ".7z",
    ".iso", ".img",
}

AUTH_STATES = {
    "pass", "fail", "softfail",
    "neutral", "none", "temperror",
    "permerror", "policy", "bestguesspass",
}

WEIGHTS = {
    "reply_to_mismatch": 20,
    "return_path_mismatch": 8,
    "spf_fail": 15,
    "dkim_fail": 15,
    "dmarc_fail": 25,
    "authentication_missing": 0,
    "html_link_mismatch": 20,
    "html_form": 10,
    "hidden_link": 10,
    "executable_attachment": 25,
    "macro_attachment": 18,
    "archive_attachment": 8,
    "payment_redirection": 20,
    "executive_impersonation": 15,
    "secrecy_pressure": 12,
    "credential_request": 18,
    "gift_card_fraud": 18,
    "urgency": 6,
    "sensitive_action": 6,
    "mixed_unicode": 15,
    "punycode": 5,
    "sender_display_mismatch": 12,
    "date_anomaly": 5,
    "multiple_from": 15,
}


# ============================================================
# UTILITIES
# ============================================================

def _utc_now():
    return datetime.now(
        timezone.utc
    ).isoformat()


def _sha256(value):
    if isinstance(value, str):
        value = value.encode(
            "utf-8",
            errors="replace"
        )

    return hashlib.sha256(
        value
    ).hexdigest()


def _fingerprint(value):
    encoded = json.dumps(
        value,
        sort_keys=True,
        ensure_ascii=False,
        default=str,
        separators=(",", ":")
    )

    return _sha256(encoded)


def _limit(value, length=2000):
    if value is None:
        return ""

    return str(value)[:length]


def _unique(values, limit=MAX_IOCS):
    return sorted({
        str(value).strip()
        for value in values
        if value is not None
        and str(value).strip()
    })[:limit]


def _domain(value):
    address = parseaddr(
        str(value or "")
    )[1].lower()

    if "@" not in address:
        return None

    host = address.rsplit(
        "@", 1
    )[-1].rstrip(".")

    try:
        return host.encode(
            "idna"
        ).decode("ascii").lower()
    except UnicodeError:
        return None


def _host_from_url(url):
    try:
        parsed = urlsplit(url)

        if parsed.scheme.lower() not in {
            "http", "https"
        }:
            return None

        host = parsed.hostname

        if not host:
            return None

        return host.encode(
            "idna"
        ).decode("ascii").lower()

    except (ValueError, UnicodeError):
        return None


def _is_public_ip(value):
    try:
        address = ipaddress.ip_address(
            value
        )
        return address.is_global
    except ValueError:
        return False


def _extract_ips(text):
    valid = []

    for candidate in IP_RE.findall(
        text or ""
    ):
        try:
            ipaddress.ip_address(candidate)
            valid.append(candidate)
        except ValueError:
            continue

    return _unique(valid)


def _clean_url(url):
    value = html.unescape(
        str(url or "")
    ).strip()

    value = value.rstrip(
        ".,;!?)>]}"
    )

    if not value:
        return None

    try:
        parsed = urlsplit(value)

        if parsed.scheme.lower() not in {
            "http", "https"
        }:
            return None

        if not parsed.hostname:
            return None

        if parsed.username or parsed.password:
            # Preserve the URL for IOC evidence,
            # but never visit it.
            pass

        return value

    except ValueError:
        return None


def _extract_urls(text):
    urls = []

    for match in URL_RE.findall(
        text or ""
    ):
        cleaned = _clean_url(match)

        if cleaned:
            urls.append(cleaned)

    return _unique(
        urls,
        MAX_URLS
    )


def _unicode_scripts(value):
    scripts = set()

    for character in value:
        if not character.isalpha():
            continue

        name = unicodedata.name(
            character,
            ""
        )

        for script in (
            "LATIN",
            "CYRILLIC",
            "GREEK",
            "ARABIC",
            "HEBREW",
            "DEVANAGARI",
        ):
            if script in name:
                scripts.add(
                    script.title()
                )
                break

    return sorted(scripts)


def _idn_analysis(host):
    if not host:
        return {
            "punycode": False,
            "mixed_scripts": False,
            "unicode_host": None,
            "scripts": [],
        }

    try:
        unicode_host = host.encode(
            "ascii"
        ).decode("idna")
    except UnicodeError:
        unicode_host = host

    scripts = _unicode_scripts(
        unicode_host
    )

    return {
        "punycode": "xn--" in host.lower(),
        "mixed_scripts": len(scripts) > 1,
        "unicode_host": unicode_host,
        "scripts": scripts,
    }


# ============================================================
# SAFE HTML PARSER
# ============================================================

class _EmailHTMLParser(HTMLParser):

    def __init__(self):
        super().__init__(
            convert_charrefs=True
        )

        self.links = []
        self.forms = []
        self.images = []
        self.text_parts = []

        self._anchor = None
        self._anchor_text = []

    def handle_starttag(
        self,
        tag,
        attrs
    ):
        attributes = dict(attrs)

        if tag == "a":
            self._anchor = {
                "href": attributes.get(
                    "href", ""
                ),
                "style": attributes.get(
                    "style", ""
                ),
                "hidden": (
                    "hidden" in attributes
                    or "display:none" in
                    attributes.get(
                        "style", ""
                    ).replace(" ", "").lower()
                ),
            }

            self._anchor_text = []

        elif tag == "form":
            self.forms.append({
                "action": attributes.get(
                    "action"
                ),
                "method": attributes.get(
                    "method"
                ),
            })

        elif tag == "img":
            self.images.append({
                "src": attributes.get(
                    "src"
                ),
                "width": attributes.get(
                    "width"
                ),
                "height": attributes.get(
                    "height"
                ),
            })

    def handle_data(self, data):
        self.text_parts.append(data)

        if self._anchor is not None:
            self._anchor_text.append(
                data
            )

    def handle_endtag(self, tag):
        if (
            tag == "a"
            and self._anchor is not None
        ):
            self.links.append({
                **self._anchor,
                "text": " ".join(
                    self._anchor_text
                ).strip()[:500]
            })

            self._anchor = None
            self._anchor_text = []

    def get_text(self):
        return " ".join(
            self.text_parts
        )


def _analyze_html(html_body):
    parser = _EmailHTMLParser()

    try:
        parser.feed(
            html_body[:MAX_HTML_CHARS]
        )
        parser.close()
    except Exception:
        return {
            "parsed": False,
            "links": [],
            "forms": [],
            "images": [],
            "visible_text": "",
            "link_mismatches": [],
            "hidden_links": [],
            "tracking_pixel_candidates": [],
        }

    mismatches = []
    hidden_links = []
    tracking_pixels = []

    for link in parser.links[:MAX_URLS]:
        href = link.get("href") or ""
        text = link.get("text") or ""

        destination = _host_from_url(
            href
        )

        displayed_urls = _extract_urls(
            text
        )

        if (
            destination
            and displayed_urls
        ):
            displayed_host = _host_from_url(
                displayed_urls[0]
            )

            if (
                displayed_host
                and displayed_host != destination
            ):
                mismatches.append({
                    "displayed_host": displayed_host,
                    "destination_host": destination,
                    "destination_url": href,
                })

        if link.get("hidden"):
            hidden_links.append(
                href
            )

    for image in parser.images[:MAX_IOCS]:
        width = str(
            image.get("width") or ""
        ).strip()

        height = str(
            image.get("height") or ""
        ).strip()

        if width in {"0", "1"} and height in {
            "0", "1"
        }:
            tracking_pixels.append(
                image.get("src")
            )

    return {
        "parsed": True,
        "links": parser.links[:MAX_URLS],
        "forms": parser.forms[:50],
        "images": parser.images[:100],
        "visible_text": parser.get_text()[:MAX_BODY_CHARS],
        "link_mismatches": mismatches[:50],
        "hidden_links": _unique(
            hidden_links
        ),
        "tracking_pixel_candidates": _unique(
            tracking_pixels
        ),
    }


# ============================================================
# AUTHENTICATION HEADER ANALYSIS
# ============================================================

def _auth(text):
    """
    Compatibility helper.

    Parses supplied Authentication-Results text.
    Does not independently verify SPF/DKIM/DMARC.
    """

    output = {
        "spf": "unavailable",
        "dkim": "unavailable",
        "dmarc": "unavailable",
    }

    for mechanism, result in AUTH_RE.findall(
        text or ""
    ):
        output[
            mechanism.lower()
        ] = result.lower()

    return output


def _authentication_details(headers):
    results = []

    for value in headers.get(
        "authentication-results", []
    ):
        entry = {
            "raw": _limit(value, 4000),
            "authserv_id": (
                value.split(";", 1)[0].strip()
                if ";" in value
                else None
            ),
            "results": _auth(value),
        }

        results.append(entry)

    received_spf = headers.get(
        "received-spf", []
    )

    primary = (
        results[0]["results"].copy()
        if results
        else _auth("")
    )

    if (
        primary["spf"] == "unavailable"
        and received_spf
    ):
        match = re.search(
            r"\b(pass|fail|softfail|neutral|none|"
            r"temperror|permerror)\b",
            received_spf[0],
            re.IGNORECASE
        )

        if match:
            primary["spf"] = (
                match.group(1).lower()
            )

    conflicts = {}

    for mechanism in (
        "spf", "dkim", "dmarc"
    ):
        observed = {
            entry["results"][mechanism]
            for entry in results
            if entry["results"][mechanism]
            != "unavailable"
        }

        if len(observed) > 1:
            conflicts[mechanism] = sorted(
                observed
            )

    return {
        "primary": primary,
        "authentication_results": results[:30],
        "received_spf": received_spf[:30],
        "conflicts": conflicts,
        "verified_independently": False,
        "trust_warning": (
            "Authentication-Results headers can be forged "
            "or inserted upstream. Trust them only when "
            "they originate from a known receiving "
            "mail infrastructure."
        ),
    }


# ============================================================
# MIME AND ATTACHMENT ANALYSIS
# ============================================================

def _safe_content(part):
    try:
        value = part.get_content()

        if isinstance(value, bytes):
            return value.decode(
                "utf-8",
                "replace"
            )

        return str(value)

    except Exception:
        try:
            raw = part.get_payload(
                decode=True
            ) or b""

            return raw.decode(
                "utf-8",
                "replace"
            )
        except Exception:
            return ""


def _attachment_info(part):
    filename = part.get_filename()
    content_type = part.get_content_type()

    try:
        payload = part.get_payload(
            decode=True
        )
    except Exception:
        payload = None

    if payload is None:
        payload = b""

    filename = _limit(
        filename or "unnamed",
        300
    )

    lower = filename.lower()

    flags = []

    if any(
        lower.endswith(ext)
        for ext in EXECUTABLE_EXTENSIONS
    ):
        flags.append(
            "executable_extension"
        )

    if any(
        lower.endswith(ext)
        for ext in MACRO_EXTENSIONS
    ):
        flags.append(
            "macro_enabled_extension"
        )

    if any(
        lower.endswith(ext)
        for ext in ARCHIVE_EXTENSIONS
    ):
        flags.append(
            "archive_extension"
        )

    if re.search(
        r"\.(pdf|docx?|xlsx?|jpg|png)\."
        r"(exe|scr|bat|cmd|js|vbs)$",
        lower
    ):
        flags.append(
            "double_extension"
        )

    return {
        "filename": filename,
        "content_type": content_type,
        "size_bytes": len(payload),
        "sha256": (
            _sha256(payload)
            if len(payload)
            <= MAX_ATTACHMENT_HASH_BYTES
            else None
        ),
        "hash_status": (
            "calculated"
            if len(payload)
            <= MAX_ATTACHMENT_HASH_BYTES
            else "skipped_size_limit"
        ),
        "disposition": part.get_content_disposition(),
        "flags": flags,
        "executed": False,
    }


def _parse_message(raw_email):
    if len(raw_email) > MAX_EMAIL_SIZE:
        raise ValueError(
            "Email exceeds maximum analysis size."
        )

    msg = Parser(
        policy=policy.default
    ).parsestr(raw_email)

    headers = {}

    for name, value in list(
        msg.raw_items()
    )[:MAX_HEADERS]:
        headers.setdefault(
            name.lower(), []
        ).append(
            _limit(value, 10000)
        )

    plain_parts = []
    html_parts = []
    attachments = []

    for part in msg.walk():
        if part.is_multipart():
            continue

        disposition = part.get_content_disposition()
        filename = part.get_filename()
        content_type = part.get_content_type()

        if disposition == "attachment" or filename:
            if len(attachments) < MAX_ATTACHMENTS:
                attachments.append(
                    _attachment_info(part)
                )
            continue

        if content_type == "text/plain":
            plain_parts.append(
                _safe_content(part)
            )

        elif content_type == "text/html":
            html_parts.append(
                _safe_content(part)
            )

    return {
        "headers": headers,
        "plain_body": "\n".join(
            plain_parts
        )[:MAX_BODY_CHARS],
        "html_body": "\n".join(
            html_parts
        )[:MAX_BODY_CHARS],
        "attachments": attachments,
        "mime_defects": [
            type(defect).__name__
            for defect in msg.defects
        ],
    }


# ============================================================
# HEADER UTILITIES
# ============================================================

def _normalize_headers(headers):
    normalized = {}

    for key, value in (
        headers or {}
    ).items():
        name = str(key).lower()

        if isinstance(value, (list, tuple)):
            values = [
                str(item)
                for item in value
            ]
        else:
            values = [str(value)]

        normalized.setdefault(
            name, []
        ).extend(values)

    return normalized


def _get(headers, name):
    values = headers.get(
        name.lower(), []
    )

    return values[0] if values else ""


def _parse_received(headers):
    chain = headers.get(
        "received", []
    )

    results = []

    for index, item in enumerate(
        chain[:50],
        start=1
    ):
        ips = _extract_ips(
            item
        )

        timestamp = None

        if ";" in item:
            date_part = item.rsplit(
                ";", 1
            )[-1].strip()

            try:
                timestamp = parsedate_to_datetime(
                    date_part
                ).isoformat()
            except (TypeError, ValueError, IndexError):
                pass

        results.append({
            "hop": index,
            "raw": _limit(
                item, 4000
            ),
            "ips": ips,
            "public_ips": [
                ip for ip in ips
                if _is_public_ip(ip)
            ],
            "timestamp": timestamp,
        })

    return results


# ============================================================
# EVIDENCE AND RISK
# ============================================================

def _make_evidence(
    code,
    finding,
    severity="medium",
    value=None
):
    return {
        "source": "Email Forensics",
        "code": code,
        "finding": finding,
        "severity": severity,
        "value": value,
        "weight": WEIGHTS.get(
            code, 0
        ),
    }


def _risk_assessment(evidence):
    score = min(
        100,
        sum(
            item.get("weight", 0)
            for item in evidence
        )
    )

    if score >= 70:
        level = "High"
    elif score >= 40:
        level = "Elevated"
    elif score >= 15:
        level = "Moderate"
    else:
        level = "Low observed"

    return {
        "score": score,
        "level": level,
        "method": "explainable_email_heuristics",
        "is_phishing_probability": False,
        "interpretation": (
            "This is a heuristic investigation priority, "
            "not a calibrated phishing probability."
        ),
    }


def _recommendations(evidence, auth):
    codes = {
        item["code"]
        for item in evidence
    }

    actions = [
        "Preserve the original email including full headers.",
        "Verify suspicious links without opening them "
        "in a normal browser session.",
    ]

    if "reply_to_mismatch" in codes:
        actions.append(
            "Verify the sender using a known independent "
            "communication channel."
        )

    if any(
        code in codes
        for code in (
            "payment_redirection",
            "executive_impersonation",
            "gift_card_fraud",
        )
    ):
        actions.append(
            "Independently confirm payment or executive "
            "requests before taking action."
        )

    if any(
        code in codes
        for code in (
            "executable_attachment",
            "macro_attachment",
        )
    ):
        actions.append(
            "Do not execute attachments; use an approved "
            "isolated malware-analysis environment."
        )

    if auth.get("dmarc") == "fail":
        actions.append(
            "Review trusted gateway authentication logs "
            "and DMARC alignment evidence."
        )

    actions.append(
        "Correlate extracted IOCs with trusted "
        "threat-intelligence and case records."
    )

    return _unique(
        actions, 20
    )


# ============================================================
# MAIN EMAIL ANALYZER
# ============================================================

def analyze_email(
    raw_email=None,
    headers=None,
    body=None
):
    """
    Analyze supplied email evidence without
    network activity.

    Backward-compatible arguments:
        raw_email
        headers
        body

    The returned result preserves the original
    keys and adds advanced forensic fields.
    """

    raw_email = raw_email or ""
    body = body or ""

    if isinstance(raw_email, bytes):
        raw_email = raw_email.decode(
            "utf-8",
            "replace"
        )

    if not isinstance(raw_email, str):
        raise TypeError(
            "raw_email must be str or bytes."
        )

    if not isinstance(body, str):
        body = str(body)

    if len(body) > MAX_BODY_CHARS:
        body = body[:MAX_BODY_CHARS]

    attachments = []
    mime_defects = []
    html_body = ""

    if raw_email:
        parsed = _parse_message(
            raw_email
        )

        normalized_headers = parsed[
            "headers"
        ]

        attachments = parsed[
            "attachments"
        ]

        mime_defects = parsed[
            "mime_defects"
        ]

        html_body = parsed[
            "html_body"
        ]

        if not body:
            body = parsed[
                "plain_body"
            ] or parsed[
                "html_body"
            ]

    else:
        normalized_headers = _normalize_headers(
            headers
        )

        if "<html" in body.lower() or "<a " in body.lower():
            html_body = body

    sender = _get(
        normalized_headers,
        "from"
    )

    reply = _get(
        normalized_headers,
        "reply-to"
    )

    return_path = _get(
        normalized_headers,
        "return-path"
    )

    subject = _get(
        normalized_headers,
        "subject"
    )

    sender_domain = _domain(
        sender
    )

    reply_domain = _domain(
        reply
    )

    return_domain = _domain(
        return_path
    )

    authentication_details = (
        _authentication_details(
            normalized_headers
        )
    )

    authentication = authentication_details[
        "primary"
    ]

    html_analysis = _analyze_html(
        html_body
    ) if html_body else {
        "parsed": False,
        "links": [],
        "forms": [],
        "images": [],
        "visible_text": "",
        "link_mismatches": [],
        "hidden_links": [],
        "tracking_pixel_candidates": [],
    }

    header_blob = "\n".join(
        value
        for values in normalized_headers.values()
        for value in values
    )

    analysis_text = "\n".join([
        subject,
        body,
        html_analysis["visible_text"],
    ])

    full_blob = (
        analysis_text
        + "\n"
        + header_blob
    )

    urls = _extract_urls(
        full_blob
    )

    for link in html_analysis["links"]:
        cleaned = _clean_url(
            link.get("href")
        )

        if cleaned:
            urls.append(cleaned)

    for form in html_analysis["forms"]:
        cleaned = _clean_url(
            form.get("action")
        )

        if cleaned:
            urls.append(cleaned)

    urls = _unique(
        urls, MAX_URLS
    )

    email_addresses = _unique(
        EMAIL_RE.findall(
            full_blob
        )
    )

    ips = _extract_ips(
        full_blob
    )

    domains = [
        sender_domain,
        reply_domain,
        return_domain,
    ]

    domains.extend(
        _host_from_url(url)
        for url in urls
    )

    domains.extend(
        _domain(address)
        for address in email_addresses
    )

    domains = _unique(
        domains
    )

    received_chain = normalized_headers.get(
        "received", []
    )

    received_analysis = _parse_received(
        normalized_headers
    )

    evidence = []

    def add(code, finding, severity="medium", value=None):
        evidence.append(
            _make_evidence(
                code,
                finding,
                severity,
                value
            )
        )

    # --------------------------------------------------------
    # SENDER ALIGNMENT
    # --------------------------------------------------------

    if (
        reply_domain
        and sender_domain
        and reply_domain != sender_domain
    ):
        add(
            "reply_to_mismatch",
            "Reply-To domain differs from From domain",
            "high",
            {
                "from": sender_domain,
                "reply_to": reply_domain,
            }
        )

    if (
        return_domain
        and sender_domain
        and return_domain != sender_domain
    ):
        add(
            "return_path_mismatch",
            "Return-Path domain differs from From domain",
            "medium",
            {
                "from": sender_domain,
                "return_path": return_domain,
            }
        )

    from_values = normalized_headers.get(
        "from", []
    )

    if len(from_values) > 1:
        add(
            "multiple_from",
            "Multiple From headers detected",
            "high",
            len(from_values)
        )

    # --------------------------------------------------------
    # AUTHENTICATION RESULTS
    # --------------------------------------------------------

    for mechanism, result in authentication.items():
        if result in {
            "fail", "softfail", "permerror"
        }:
            severity = (
                "high"
                if result == "fail"
                else "medium"
            )

            add(
                f"{mechanism}_fail",
                f"{mechanism.upper()} authentication did not pass",
                severity,
                result
            )

    # --------------------------------------------------------
    # LANGUAGE INDICATORS
    # --------------------------------------------------------

    lower = analysis_text.lower()

    urgency_hits = [
        phrase
        for phrase in URGENT
        if phrase in lower
    ]

    sensitive_hits = [
        phrase
        for phrase in SENSITIVE
        if phrase in lower
    ]

    if urgency_hits:
        add(
            "urgency",
            "Urgency / pressure language detected",
            "medium",
            urgency_hits
        )

    if sensitive_hits:
        add(
            "sensitive_action",
            "Sensitive-action language detected",
            "medium",
            sensitive_hits
        )

    bec_findings = {}

    for category, phrases in BEC_PATTERNS.items():
        hits = [
            phrase
            for phrase in phrases
            if phrase in lower
        ]

        if hits:
            bec_findings[category] = hits

            add(
                category,
                "Potential BEC pattern: "
                + category.replace("_", " "),
                "high" if category in {
                    "payment_redirection",
                    "credential_request",
                } else "medium",
                hits
            )

    # --------------------------------------------------------
    # HTML SECURITY
    # --------------------------------------------------------

    if html_analysis["link_mismatches"]:
        add(
            "html_link_mismatch",
            "Displayed link destination differs from actual URL",
            "high",
            html_analysis["link_mismatches"]
        )

    if html_analysis["forms"]:
        add(
            "html_form",
            "HTML email contains form elements",
            "medium",
            len(html_analysis["forms"])
        )

    if html_analysis["hidden_links"]:
        add(
            "hidden_link",
            "Hidden HTML links detected",
            "medium",
            html_analysis["hidden_links"]
        )

    # --------------------------------------------------------
    # ATTACHMENT SECURITY
    # --------------------------------------------------------

    attachment_flags = set()

    for attachment in attachments:
        attachment_flags.update(
            attachment["flags"]
        )

    if "executable_extension" in attachment_flags:
        add(
            "executable_attachment",
            "Executable attachment extension detected",
            "high"
        )

    if "macro_enabled_extension" in attachment_flags:
        add(
            "macro_attachment",
            "Macro-enabled document extension detected",
            "high"
        )

    if "archive_extension" in attachment_flags:
        add(
            "archive_attachment",
            "Archive attachment detected",
            "low"
        )

    if "double_extension" in attachment_flags:
        add(
            "executable_attachment",
            "Potentially deceptive double-extension filename",
            "high"
        )

    # --------------------------------------------------------
    # DOMAIN IDN INDICATORS
    # --------------------------------------------------------

    idn_findings = {}

    for domain in domains:
        analysis = _idn_analysis(
            domain
        )

        if (
            analysis["punycode"]
            or analysis["mixed_scripts"]
        ):
            idn_findings[domain] = analysis

    if any(
        item["mixed_scripts"]
        for item in idn_findings.values()
    ):
        add(
            "mixed_unicode",
            "Mixed-script Unicode hostname detected",
            "medium",
            idn_findings
        )

    if any(
        item["punycode"]
        for item in idn_findings.values()
    ):
        add(
            "punycode",
            "Internationalized domain encoding detected",
            "info",
            list(idn_findings)
        )

    # --------------------------------------------------------
    # DATE AND MESSAGE METADATA
    # --------------------------------------------------------

    date_header = _get(
        normalized_headers,
        "date"
    )

    parsed_date = None

    if date_header:
        try:
            dt = parsedate_to_datetime(
                date_header
            )

            if dt.tzinfo is None:
                dt = dt.replace(
                    tzinfo=timezone.utc
                )

            parsed_date = dt.astimezone(
                timezone.utc
            ).isoformat()

            future_seconds = (
                dt.astimezone(timezone.utc)
                - datetime.now(timezone.utc)
            ).total_seconds()

            if future_seconds > 86400:
                add(
                    "date_anomaly",
                    "Email Date header is more than 24 hours in the future",
                    "low",
                    parsed_date
                )

        except (ValueError, TypeError, IndexError):
            pass

    message_id = _get(
        normalized_headers,
        "message-id"
    )

    # --------------------------------------------------------
    # IOC EVIDENCE
    # --------------------------------------------------------

    if urls:
        add(
            "external_urls",
            "Message contains URL indicators",
            "info",
            urls
        )

    attachment_hashes = _unique([
        item["sha256"]
        for item in attachments
        if item.get("sha256")
    ])

    iocs = {
        "urls": urls,
        "domains": domains,
        "ips": ips,
        "emails": email_addresses,
        "sha256": attachment_hashes,
    }

    risk = _risk_assessment(
        evidence
    )

    recommendations = _recommendations(
        evidence,
        authentication
    )

    # --------------------------------------------------------
    # RESULT
    # --------------------------------------------------------

    result = {
        # Original compatibility
        "engine": "Email Forensics v4",
        "sender": sender,
        "sender_domain": sender_domain,
        "reply_to": reply,
        "reply_to_domain": reply_domain,
        "return_path": return_path,
        "return_path_domain": return_domain,
        "subject": subject,
        "authentication": authentication,
        "received_chain": received_chain,
        "iocs": iocs,
        "evidence": evidence,
        "evidence_count": len(evidence),

        # Advanced analysis
        "engine_version": VERSION,
        "analyzed_at": _utc_now(),
        "message_id": message_id,
        "date_header": date_header,
        "parsed_date": parsed_date,
        "authentication_details": authentication_details,
        "received_analysis": received_analysis,
        "html_analysis": html_analysis,
        "attachments": attachments,
        "attachment_count": len(attachments),
        "mime_defects": mime_defects,
        "bec_patterns": bec_findings,
        "idn_analysis": idn_findings,
        "risk_assessment": risk,
        "recommendations": recommendations,
        "analysis_mode": "offline_defensive",
        "network_requests_performed": False,
        "attachments_executed": False,
        "limitations": [
            "Authentication-Results are parsed from supplied "
            "headers and are not independently verified.",
            "A mismatch between From and Reply-To can be legitimate.",
            "Attachment extensions do not prove malicious content.",
            "HTML indicators do not establish phishing by themselves.",
            "No URLs were visited or redirects followed.",
            "No malware sandbox execution was performed.",
            "The heuristic risk score is not a calibrated "
            "phishing probability.",
        ],
    }

    fingerprint_data = {
        "sender": sender,
        "reply_to": reply,
        "return_path": return_path,
        "subject": subject,
        "message_id": message_id,
        "authentication": authentication,
        "iocs": iocs,
        "attachments": attachments,
        "evidence": evidence,
    }

    result["evidence_fingerprint"] = (
        _fingerprint(
            fingerprint_data
        )
    )

    return result


# ============================================================
# BATCH ANALYSIS
# ============================================================

def analyze_email_batch(
    emails,
    max_items=100
):
    results = []

    for index, item in enumerate(
        emails
    ):
        if index >= max_items:
            break

        try:
            if isinstance(item, dict):
                result = analyze_email(
                    raw_email=item.get(
                        "raw_email"
                    ),
                    headers=item.get(
                        "headers"
                    ),
                    body=item.get(
                        "body"
                    ),
                )
            else:
                result = analyze_email(
                    raw_email=item
                )

            results.append({
                "index": index,
                "success": True,
                "result": result,
            })

        except Exception as exc:
            results.append({
                "index": index,
                "success": False,
                "error": (
                    type(exc).__name__
                    + ": "
                    + str(exc)[:200]
                ),
            })

    return results


# ============================================================
# CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine": "CyberLab AI Email Forensics",
        "version": VERSION,
        "mime_parsing": True,
        "attachment_hashing": True,
        "authentication_header_analysis": True,
        "independent_dkim_verification": False,
        "bec_detection": True,
        "html_link_analysis": True,
        "unicode_domain_analysis": True,
        "ioc_extraction": True,
        "received_chain_analysis": True,
        "risk_assessment": True,
        "evidence_fingerprinting": True,
        "batch_analysis": True,
        "network_requests": False,
        "attachment_execution": False,
        "backward_compatible_entrypoint": True,
    }
