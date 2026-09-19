# ============================================================
# File Name: domain_analyzer.py
# Project: AI-Powered Cybersecurity Simulator with
#          OSINT-Based Phishing Detection
#
# Description:
# Performs deep passive domain intelligence using live public
# RDAP and DNS data. Extracts domain registration, registrar,
# timeline, nameservers, DNSSEC, registry status, registrar
# identifiers, public entity information and security signals.
#
# All returned intelligence is obtained dynamically from public data.
# Subdomains are normalized to the registrable domain before RDAP.
# Missing information is reported as unavailable and never fabricated.
# ============================================================


from datetime import datetime, timezone
import re

import requests
import dns.resolver
import tldextract


# ============================================================
# CONFIGURATION
# ============================================================

RDAP_BASE_URL = "https://rdap.org/domain/"

REQUEST_TIMEOUT = 10

USER_AGENT = (
    "CyberLab-AI/2.0 "
    "Passive-Domain-Intelligence"
)

# Use the packaged Public Suffix List snapshot only.
# This avoids an unnecessary network fetch during analysis.
TLD_EXTRACT = tldextract.TLDExtract(suffix_list_urls=())


# ============================================================
# DOMAIN NORMALIZATION
# ============================================================

def _normalize_domain(host):
    """
    Convert a hostname/subdomain to its registrable domain.

    Example:
        login.accounts.example.co.uk -> example.co.uk

    IP addresses are not valid domain-RDAP targets and are
    reported honestly instead of being queried as domains.
    """
    value = str(host or "").strip().lower().rstrip(".")

    if not value:
        return {
            "input_host": value,
            "registered_domain": None,
            "subdomain": None,
            "suffix": None,
            "is_ip": False,
            "error": "Domain is empty."
        }

    # Basic IP detection without adding another dependency.
    try:
        import ipaddress
        ipaddress.ip_address(value)

        return {
            "input_host": value,
            "registered_domain": None,
            "subdomain": None,
            "suffix": None,
            "is_ip": True,
            "error": (
                "The supplied host is an IP address. "
                "Domain RDAP is not applicable."
            )
        }

    except ValueError:
        pass

    extracted = TLD_EXTRACT(value)

    registered_domain = ".".join(
        part
        for part in (
            extracted.domain,
            extracted.suffix
        )
        if part
    )

    if not registered_domain:
        return {
            "input_host": value,
            "registered_domain": None,
            "subdomain": extracted.subdomain or None,
            "suffix": extracted.suffix or None,
            "is_ip": False,
            "error": "Unable to determine registrable domain."
        }

    return {
        "input_host": value,
        "registered_domain": registered_domain,
        "subdomain": extracted.subdomain or None,
        "suffix": extracted.suffix or None,
        "is_ip": False,
        "error": None
    }


# ============================================================
# RDAP REMARKS / CONFORMANCE
# ============================================================

def _extract_remarks(rdap_data):
    remarks = []

    for item in rdap_data.get("remarks", [])[:20]:
        if not isinstance(item, dict):
            continue

        remarks.append({
            "title": item.get("title"),
            "type": item.get("type"),
            "description": item.get("description", []),
            "links": [
                {
                    "rel": link.get("rel"),
                    "type": link.get("type"),
                    "href": link.get("href")
                }
                for link in item.get("links", [])[:10]
                if isinstance(link, dict)
            ]
        })

    return remarks


def _all_events(events):
    """
    Preserve the live RDAP timeline rather than returning only
    selected registration/expiration fields.
    """
    output = []

    for item in events or []:
        if not isinstance(item, dict):
            continue

        output.append({
            "action": item.get("eventAction"),
            "date": item.get("eventDate"),
            "actor": item.get("eventActor")
        })

    return output[:30]


def _coverage(data):
    """
    Evidence coverage is not a maliciousness score.
    """
    checks = {
        "registry_id": bool(data.get("registry_id")),
        "registrar": bool(data.get("registrar")),
        "registration_date": bool(data.get("registration_date")),
        "expiration_date": bool(data.get("expiration_date")),
        "registry_status": bool(data.get("status")),
        "nameservers": bool(data.get("nameservers")),
        "dnssec": bool(
            isinstance(data.get("dnssec"), dict)
            and data["dnssec"].get("available")
        ),
        "dns": bool(data.get("dns")),
        "entities": bool(data.get("entities"))
    }

    completed = sum(1 for value in checks.values() if value)

    return {
        "score": round(completed / len(checks) * 100),
        "checks": checks,
        "meaning": (
            "Coverage shows how many domain-intelligence evidence "
            "families returned usable public data. It is not a "
            "phishing or maliciousness probability."
        )
    }


# ============================================================
# DATE PARSER
# ============================================================

def _parse_datetime(value):

    if not value:
        return None

    try:

        return datetime.fromisoformat(
            str(value).replace(
                "Z",
                "+00:00"
            )
        )

    except (
        ValueError,
        TypeError
    ):

        return None


# ============================================================
# DOMAIN AGE
# ============================================================

def _calculate_domain_age(
    registration_date
):

    registered = _parse_datetime(
        registration_date
    )

    if registered is None:

        return {
            "days": None,
            "years": None,
            "human_readable": None
        }

    if registered.tzinfo is None:

        registered = registered.replace(
            tzinfo=timezone.utc
        )

    now = datetime.now(
        timezone.utc
    )

    days = max(
        0,
        (now - registered).days
    )

    years = round(
        days / 365.25,
        2
    )

    return {
        "days": days,
        "years": years,
        "human_readable":
            f"{years} years ({days} days)"
    }


# ============================================================
# EXPIRATION INFORMATION
# ============================================================

def _calculate_expiration(
    expiration_date
):

    expiration = _parse_datetime(
        expiration_date
    )

    if expiration is None:

        return {
            "days_remaining": None,
            "expired": None
        }

    if expiration.tzinfo is None:

        expiration = expiration.replace(
            tzinfo=timezone.utc
        )

    now = datetime.now(
        timezone.utc
    )

    difference = (
        expiration - now
    ).days

    return {
        "days_remaining":
            difference,

        "expired":
            difference < 0
    }


# ============================================================
# RDAP EVENT FINDER
# ============================================================

def _find_event(
    events,
    actions
):

    wanted = {
        str(action).lower()
        for action in actions
    }

    for event in events or []:

        action = str(
            event.get(
                "eventAction",
                ""
            )
        ).lower()

        if action in wanted:

            return event.get(
                "eventDate"
            )

    return None


# ============================================================
# VCARD PARSER
# ============================================================

def _parse_vcard(entity):

    result = {
        "name": None,
        "organization": None,
        "email": None,
        "phone": None,
        "address": None
    }

    vcard = entity.get(
        "vcardArray"
    )

    if (
        not isinstance(vcard, list)
        or len(vcard) < 2
        or not isinstance(
            vcard[1],
            list
        )
    ):

        return result

    for item in vcard[1]:

        if (
            not isinstance(item, list)
            or len(item) < 4
        ):

            continue

        field = str(
            item[0]
        ).lower()

        value = item[3]

        if field == "fn":

            result["name"] = str(
                value
            )

        elif field == "org":

            if isinstance(
                value,
                list
            ):

                result["organization"] = (
                    " ".join(
                        str(x)
                        for x in value
                    )
                )

            else:

                result["organization"] = str(
                    value
                )

        elif field == "email":

            result["email"] = str(
                value
            )

        elif field == "tel":

            result["phone"] = str(
                value
            )

        elif field == "adr":

            if isinstance(
                value,
                list
            ):

                parts = [
                    str(x)
                    for x in value
                    if x
                ]

                result["address"] = (
                    ", ".join(parts)
                    or None
                )

            else:

                result["address"] = str(
                    value
                )

    return result


# ============================================================
# RDAP ENTITY ANALYSIS
# ============================================================

def _analyze_entities(
    entities
):

    results = []

    registrar = None

    registrar_iana_id = None

    abuse_contacts = []


    for entity in entities or []:

        roles = [
            str(role).lower()
            for role in entity.get(
                "roles",
                []
            )
        ]

        card = _parse_vcard(
            entity
        )

        public_ids = []

        for public_id in entity.get(
            "publicIds",
            []
        ):

            identifier = (
                public_id.get(
                    "identifier"
                )
            )

            id_type = (
                public_id.get(
                    "type"
                )
            )

            if identifier:

                public_ids.append({
                    "type":
                        id_type,

                    "identifier":
                        identifier
                })

                if (
                    "registrar" in roles
                    and id_type
                    and "iana" in
                    str(id_type).lower()
                ):

                    registrar_iana_id = str(
                        identifier
                    )


        if "registrar" in roles:

            registrar = (
                card.get(
                    "organization"
                )
                or card.get(
                    "name"
                )
                or entity.get(
                    "handle"
                )
            )


        if "abuse" in roles:

            abuse_contacts.append({

                "name":
                    card.get(
                        "name"
                    ),

                "organization":
                    card.get(
                        "organization"
                    ),

                "email":
                    card.get(
                        "email"
                    ),

                "phone":
                    card.get(
                        "phone"
                    )
            })


        results.append({

            "handle":
                entity.get(
                    "handle"
                ),

            "roles":
                roles,

            "name":
                card.get(
                    "name"
                ),

            "organization":
                card.get(
                    "organization"
                ),

            "public_ids":
                public_ids
        })


    return {
        "registrar":
            registrar,

        "registrar_iana_id":
            registrar_iana_id,

        "entities":
            results,

        "abuse_contacts":
            abuse_contacts
    }


# ============================================================
# NAMESERVER ANALYSIS
# ============================================================

def _extract_nameservers(
    rdap_data
):

    nameservers = []

    for item in rdap_data.get(
        "nameservers",
        []
    ):

        name = (
            item.get(
                "ldhName"
            )
            or item.get(
                "unicodeName"
            )
        )

        if name:

            nameservers.append(
                str(name)
                .lower()
                .rstrip(".")
            )

    return sorted(
        set(nameservers)
    )


# ============================================================
# RDAP LINKS
# ============================================================

def _extract_links(
    rdap_data
):

    results = []

    for item in rdap_data.get(
        "links",
        []
    ):

        href = item.get(
            "href"
        )

        if not href:
            continue

        results.append({

            "rel":
                item.get(
                    "rel"
                ),

            "type":
                item.get(
                    "type"
                ),

            "href":
                href
        })

    return results


# ============================================================
# RDAP NOTICES
# ============================================================

def _extract_notices(
    rdap_data
):

    notices = []

    for notice in rdap_data.get(
        "notices",
        []
    ):

        notices.append({

            "title":
                notice.get(
                    "title"
                ),

            "description":
                notice.get(
                    "description",
                    []
                )
        })

    return notices


# ============================================================
# DNS LOOKUP
# ============================================================

def _dns_lookup(
    host,
    record_type
):

    try:

        resolver = dns.resolver.Resolver()

        resolver.timeout = 2

        resolver.lifetime = 4


        answers = resolver.resolve(
            host,
            record_type
        )


        results = []

        for answer in answers:

            value = str(
                answer
            ).rstrip(".")

            results.append(
                value
            )


        return sorted(
            set(results)
        )


    except Exception:

        return []


# ============================================================
# DNS INTELLIGENCE
# ============================================================

def _analyze_dns(
    host
):

    return {

        "a_records":
            _dns_lookup(
                host,
                "A"
            ),

        "aaaa_records":
            _dns_lookup(
                host,
                "AAAA"
            ),

        "mx_records":
            _dns_lookup(
                host,
                "MX"
            ),

        "ns_records":
            _dns_lookup(
                host,
                "NS"
            ),

        "txt_records":
            _dns_lookup(
                host,
                "TXT"
            ),

        "cname_records":
            _dns_lookup(
                host,
                "CNAME"
            )
    }


# ============================================================
# SPF ANALYSIS
# ============================================================

def _extract_spf(
    txt_records
):

    for record in txt_records:

        clean = str(
            record
        ).strip('"')

        if clean.lower().startswith(
            "v=spf1"
        ):

            return clean

    return None


# ============================================================
# DMARC ANALYSIS
# ============================================================

def _analyze_dmarc(
    host
):

    records = _dns_lookup(
        "_dmarc." + host,
        "TXT"
    )

    for record in records:

        clean = str(
            record
        ).strip('"')

        if clean.lower().startswith(
            "v=dmarc1"
        ):

            policy_match = re.search(
                r"(?:^|;)\s*p=([^;]+)",
                clean,
                re.I
            )

            return {

                "configured":
                    True,

                "record":
                    clean,

                "policy":
                    (
                        policy_match.group(1)
                        .strip()
                        if policy_match
                        else None
                    )
            }


    return {
        "configured":
            False,

        "record":
            None,

        "policy":
            None
    }


# ============================================================
# DNSSEC INFORMATION
# ============================================================

def _extract_dnssec(
    rdap_data
):

    secure_dns = rdap_data.get(
        "secureDNS"
    )

    if not isinstance(
        secure_dns,
        dict
    ):

        return {
            "available":
                False,

            "delegation_signed":
                None,

            "zone_signed":
                None
        }


    return {

        "available":
            True,

        "delegation_signed":
            secure_dns.get(
                "delegationSigned"
            ),

        "zone_signed":
            secure_dns.get(
                "zoneSigned"
            ),

        "max_signature_life":
            secure_dns.get(
                "maxSigLife"
            )
    }


# ============================================================
# SECURITY INDICATORS
# ============================================================

def _build_security_indicators(
    domain_age_days,
    expiration,
    dnssec,
    dmarc,
    dns_data
):

    indicators = []


    if domain_age_days is not None:

        if domain_age_days < 7:

            indicators.append({
                "severity":
                    "High",

                "indicator":
                    "Domain registered less than 7 days ago."
            })

        elif domain_age_days < 30:

            indicators.append({
                "severity":
                    "Medium",

                "indicator":
                    "Domain registered less than 30 days ago."
            })

        elif domain_age_days < 90:

            indicators.append({
                "severity":
                    "Low",

                "indicator":
                    "Domain is relatively new."
            })


    if (
        expiration.get(
            "days_remaining"
        ) is not None
        and
        0 <= expiration[
            "days_remaining"
        ] <= 30
    ):

        indicators.append({
            "severity":
                "Low",

            "indicator":
                "Domain registration expires within 30 days."
        })


    if expiration.get(
        "expired"
    ) is True:

        indicators.append({
            "severity":
                "High",

            "indicator":
                "RDAP expiration date indicates the registration has expired."
        })


    if (
        dnssec.get(
            "delegation_signed"
        ) is False
    ):

        indicators.append({
            "severity":
                "Info",

            "indicator":
                "DNSSEC delegation is not signed."
        })


    if (
        dmarc.get(
            "configured"
        ) is False
    ):

        indicators.append({
            "severity":
                "Info",

            "indicator":
                "No DMARC TXT policy was discovered."
        })


    if not dns_data.get(
        "a_records"
    ):

        indicators.append({
            "severity":
                "Info",

            "indicator":
                "No IPv4 A record was returned."
        })


    return indicators


# ============================================================
# DOMAIN SUMMARY
# ============================================================

def _build_summary(
    host,
    registrar,
    domain_age,
    registration_date,
    expiration_date,
    status
):

    parts = [
        f"Domain analyzed: {host}."
    ]


    if registrar:

        parts.append(
            f"Registrar: {registrar}."
        )


    if domain_age.get(
        "human_readable"
    ):

        parts.append(
            "Domain age: "
            + domain_age[
                "human_readable"
            ]
            + "."
        )


    if registration_date:

        parts.append(
            "Registered: "
            + str(
                registration_date
            )
            + "."
        )


    if expiration_date:

        parts.append(
            "Expiration: "
            + str(
                expiration_date
            )
            + "."
        )


    if status:

        parts.append(
            f"{len(status)} registry status value(s) returned."
        )


    return " ".join(parts)


# ============================================================
# MAIN DOMAIN ANALYZER
# ============================================================

def analyze_domain(host):
    """
    Perform deep passive domain intelligence using the registrable
    domain, not an arbitrary subdomain.

    All values are taken from live RDAP/DNS responses. Missing data
    remains None/empty and is never fabricated.
    """
    normalization = _normalize_domain(host)

    input_host = normalization.get("input_host")
    registered_domain = normalization.get("registered_domain")

    retrieved_at = datetime.now(
        timezone.utc
    ).isoformat()

    if normalization.get("error"):
        return {
            "lookup_performed": False,
            "rdap_found": False,
            "source": "Live RDAP + DNS",
            "retrieved_at": retrieved_at,
            "input_host": input_host,
            "domain": registered_domain or input_host,
            "registered_domain": registered_domain,
            "normalization": normalization,
            "error": normalization.get("error")
        }

    rdap_url = (
        RDAP_BASE_URL
        + registered_domain
    )

    try:
        response = requests.get(
            rdap_url,
            timeout=REQUEST_TIMEOUT,
            headers={
                "Accept": (
                    "application/rdap+json, "
                    "application/json"
                ),
                "User-Agent": USER_AGENT
            }
        )

        if response.status_code == 404:
            return {
                "lookup_performed": True,
                "rdap_found": False,
                "source": "Live RDAP + DNS",
                "retrieved_at": retrieved_at,
                "input_host": input_host,
                "domain": registered_domain,
                "registered_domain": registered_domain,
                "normalization": normalization,
                "rdap_url": rdap_url,
                "error": "No RDAP record found."
            }

        response.raise_for_status()
        data = response.json()

        registry_id = data.get("handle")
        unicode_name = data.get("unicodeName")
        ldh_name = data.get("ldhName")
        object_class = data.get("objectClassName")
        port43 = data.get("port43")

        events = data.get("events", [])

        registration_date = _find_event(
            events,
            {
                "registration",
                "registered"
            }
        )

        expiration_date = _find_event(
            events,
            {
                "expiration",
                "expiry"
            }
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
            {
                "transfer"
            }
        )

        domain_age = _calculate_domain_age(
            registration_date
        )

        expiration = _calculate_expiration(
            expiration_date
        )

        entity_data = _analyze_entities(
            data.get("entities", [])
        )

        status = [
            str(item)
            for item in data.get("status", [])
        ]

        nameservers = _extract_nameservers(
            data
        )

        dnssec = _extract_dnssec(
            data
        )

        # DNS is queried for the registrable domain so domain-level
        # MX/SPF/DMARC data is not accidentally requested only from
        # a phishing subdomain.
        dns_data = _analyze_dns(
            registered_domain
        )

        spf = _extract_spf(
            dns_data.get(
                "txt_records",
                []
            )
        )

        dmarc = _analyze_dmarc(
            registered_domain
        )

        indicators = _build_security_indicators(
            domain_age.get("days"),
            expiration,
            dnssec,
            dmarc,
            dns_data
        )

        summary = _build_summary(
            registered_domain,
            entity_data.get("registrar"),
            domain_age,
            registration_date,
            expiration_date,
            status
        )

        result = {
            "lookup_performed": True,
            "rdap_found": True,
            "source": "Live RDAP + DNS",
            "retrieved_at": retrieved_at,
            "rdap_url": rdap_url,

            # Target / normalization
            "input_host": input_host,
            "domain": registered_domain,
            "registered_domain": registered_domain,
            "subdomain": normalization.get("subdomain"),
            "public_suffix": normalization.get("suffix"),
            "normalization": normalization,

            # Registry identity
            "ldh_name": ldh_name,
            "unicode_name": unicode_name,
            "registry_id": registry_id,
            "object_class": object_class,
            "port43": port43,

            # Registrar
            "registrar": entity_data.get("registrar"),
            "registrar_iana_id":
                entity_data.get("registrar_iana_id"),

            # Timeline
            "registration_date": registration_date,
            "creation_date": registration_date,
            "last_changed": last_changed,
            "last_transfer": last_transfer,
            "expiration_date": expiration_date,
            "domain_age_days": domain_age.get("days"),
            "domain_age_years": domain_age.get("years"),
            "domain_age": domain_age.get("human_readable"),
            "days_until_expiration":
                expiration.get("days_remaining"),
            "expired": expiration.get("expired"),
            "events": _all_events(events),

            # Registry / DNS
            "status": status,
            "nameservers": nameservers,
            "dnssec": dnssec,
            "dns": dns_data,

            # Email-domain security
            "email_security": {
                "spf_configured": spf is not None,
                "spf_record": spf,
                "dmarc_configured":
                    dmarc.get("configured"),
                "dmarc_policy":
                    dmarc.get("policy"),
                "dmarc_record":
                    dmarc.get("record")
            },

            # Public RDAP entities only
            "entities": entity_data.get("entities"),
            "abuse_contacts":
                entity_data.get("abuse_contacts"),

            # Raw public RDAP metadata useful for analysts
            "rdap_conformance":
                data.get("rdapConformance", []),
            "rdap_links": _extract_links(data),
            "rdap_notices": _extract_notices(data),
            "rdap_remarks": _extract_remarks(data),

            # Security interpretation
            "security_indicators": indicators,
            "indicator_count": len(indicators),
            "summary": summary,
            "error": None
        }

        result["coverage"] = _coverage(
            result
        )

        return result

    except requests.Timeout:
        return {
            "lookup_performed": False,
            "rdap_found": False,
            "source": "Live RDAP + DNS",
            "retrieved_at": retrieved_at,
            "input_host": input_host,
            "domain": registered_domain,
            "registered_domain": registered_domain,
            "normalization": normalization,
            "error": "RDAP lookup timed out."
        }

    except requests.RequestException as exc:
        return {
            "lookup_performed": False,
            "rdap_found": False,
            "source": "Live RDAP + DNS",
            "retrieved_at": retrieved_at,
            "input_host": input_host,
            "domain": registered_domain,
            "registered_domain": registered_domain,
            "normalization": normalization,
            "error": str(exc)[:300]
        }

    except (
        ValueError,
        TypeError,
        KeyError
    ) as exc:
        return {
            "lookup_performed": False,
            "rdap_found": False,
            "source": "Live RDAP + DNS",
            "retrieved_at": retrieved_at,
            "input_host": input_host,
            "domain": registered_domain,
            "registered_domain": registered_domain,
            "normalization": normalization,
            "error": (
                "Unable to parse domain intelligence: "
                + str(exc)[:200]
            )
        }
