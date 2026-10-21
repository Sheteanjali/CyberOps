
"""
CyberLab AI - Advanced OSINT Intelligence Graph Engine

Evidence-grounded local security intelligence graph.

Features:
- SIEM investigation case integration
- IP address intelligence extraction
- IPv4 and IPv6 validation
- Public/private IP classification
- Domain extraction and validation
- URL analysis
- Email address indicators
- SHA-256 file hash indicators
- Hostname and username entities
- Event-to-indicator relationships
- Indicator-to-indicator relationships
- Duplicate prevention
- MITRE ATT&CK event annotations
- Evidence provenance
- Graph statistics
- Bounded graph generation
- Deterministic indicator prioritization

IMPORTANT:
This module uses locally ingested SIEM evidence.

It does NOT perform:
- Live DNS lookups
- WHOIS or RDAP queries
- Threat intelligence API requests
- Reputation lookups
- Internet scanning

Indicators are observations, not confirmed threats.
"""

import hashlib
import ipaddress
import re

from collections import Counter
from urllib.parse import urlsplit

from ..services.correlation import build_chain


# ============================================================
# CONFIGURATION
# ============================================================

MAX_GRAPH_NODES = 500
MAX_GRAPH_EDGES = 1000

MAX_VALUE_LENGTH = 2048
MAX_INDICATORS_PER_EVENT = 30

SUPPORTED_URL_SCHEMES = {
    "http",
    "https",
}

INDICATOR_TYPES = {
    "ip",
    "domain",
    "url",
    "email",
    "hash",
    "host",
    "user",
}


# ============================================================
# REGULAR EXPRESSIONS
# ============================================================

DOMAIN_PATTERN = re.compile(
    r"^(?=.{1,253}$)"
    r"(?:[a-zA-Z0-9]"
    r"(?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
    r"\.)+"
    r"[a-zA-Z]{2,63}$"
)

EMAIL_PATTERN = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+"
    r"@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}$"
)

SHA256_PATTERN = re.compile(
    r"^[a-fA-F0-9]{64}$"
)


# ============================================================
# STRING NORMALIZATION
# ============================================================

def clean_string(value, max_length=MAX_VALUE_LENGTH):
    """
    Normalize a string without fabricating evidence.
    """

    if not isinstance(value, str):
        return None

    value = value.strip()

    if not value:
        return None

    return value[:max_length]


# ============================================================
# IP ADDRESS ANALYSIS
# ============================================================

def analyze_ip(value):
    """
    Validate IPv4/IPv6 and return local classification.

    This classification is derived from the IP
    address itself, not an external lookup.
    """

    value = clean_string(value, 45)

    if not value:
        return None

    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None

    return {
        "value": str(address),
        "version": address.version,
        "is_private": address.is_private,
        "is_global": address.is_global,
        "is_loopback": address.is_loopback,
        "is_multicast": address.is_multicast,
        "is_reserved": address.is_reserved,
    }


# ============================================================
# DOMAIN VALIDATION
# ============================================================

def normalize_domain(value):
    """
    Validate a domain name without performing DNS.
    """

    value = clean_string(value, 253)

    if not value:
        return None

    value = value.rstrip(".").lower()

    if not DOMAIN_PATTERN.fullmatch(value):
        return None

    return value


# ============================================================
# URL ANALYSIS
# ============================================================

def analyze_url(value):
    """
    Parse HTTP/HTTPS URLs without making network requests.
    """

    value = clean_string(value)

    if not value:
        return None

    try:
        parsed = urlsplit(value)

        if parsed.scheme.lower() not in SUPPORTED_URL_SCHEMES:
            return None

        if not parsed.hostname:
            return None

        # Accessing .port also validates malformed port values.
        port = parsed.port

        hostname = parsed.hostname.lower()

        try:
            ip = ipaddress.ip_address(hostname)
            domain = None
            ip_value = str(ip)
        except ValueError:
            domain = normalize_domain(hostname)
            ip_value = None

            if domain is None:
                return None

        return {
            "value": value,
            "scheme": parsed.scheme.lower(),
            "hostname": hostname,
            "domain": domain,
            "ip": ip_value,
            "port": port,
            "path": parsed.path or "/",
            "has_query": bool(parsed.query),
        }

    except (ValueError, TypeError):
        return None


# ============================================================
# EMAIL VALIDATION
# ============================================================

def analyze_email(value):
    """
    Validate an email indicator and extract its domain.
    """

    value = clean_string(value, 254)

    if not value:
        return None

    if not EMAIL_PATTERN.fullmatch(value):
        return None

    local_part, domain_part = value.rsplit("@", 1)

    domain = normalize_domain(domain_part)

    if not domain:
        return None

    return {
        "value": f"{local_part}@{domain}",
        "domain": domain,
    }


# ============================================================
# FILE HASH VALIDATION
# ============================================================

def analyze_hash(value):
    """
    Accept SHA-256 hashes only.

    No malware reputation inference is performed.
    """

    value = clean_string(value, 64)

    if not value:
        return None

    if not SHA256_PATTERN.fullmatch(value):
        return None

    return {
        "value": value.lower(),
        "algorithm": "sha256",
    }


# ============================================================
# GRAPH BUILDER
# ============================================================

class IntelligenceGraphBuilder:
    """
    Construct a bounded, evidence-based graph.
    """

    def __init__(self):
        self.nodes = []
        self.edges = []

        self.node_ids = set()
        self.edge_ids = set()

        self.truncated_nodes = False
        self.truncated_edges = False

    def add_node(
        self,
        identifier,
        label,
        kind,
        attributes=None,
    ):
        """
        Add a unique graph node.
        """

        if identifier in self.node_ids:
            return True

        if len(self.nodes) >= MAX_GRAPH_NODES:
            self.truncated_nodes = True
            return False

        node = {
            "id": identifier,
            "label": str(label),
            "type": kind,
        }

        if attributes:
            node["attributes"] = attributes

        self.nodes.append(node)
        self.node_ids.add(identifier)

        return True

    def add_edge(
        self,
        source,
        target,
        relation,
        evidence_event_id=None,
    ):
        """
        Add a relationship only when both nodes exist.
        """

        if source not in self.node_ids:
            return False

        if target not in self.node_ids:
            return False

        edge_key = (
            source,
            target,
            relation,
            str(evidence_event_id or ""),
        )

        if edge_key in self.edge_ids:
            return True

        if len(self.edges) >= MAX_GRAPH_EDGES:
            self.truncated_edges = True
            return False

        edge = {
            "source": source,
            "target": target,
            "relation": relation,
            "source_type": "local_siem_event",
        }

        if evidence_event_id is not None:
            edge["evidence_event_id"] = (
                evidence_event_id
            )

        self.edges.append(edge)
        self.edge_ids.add(edge_key)

        return True

    def add_indicator(
        self,
        event_id,
        kind,
        value,
        attributes=None,
    ):
        """
        Connect an observed indicator to its source event.
        """

        if kind not in INDICATOR_TYPES:
            return None

        value = clean_string(value)

        if not value:
            return None

        identifier = f"{kind}:{value}"

        created = self.add_node(
            identifier,
            value,
            kind,
            attributes,
        )

        if not created:
            return None

        self.add_edge(
            event_id,
            identifier,
            "observed_in_event",
            evidence_event_id=event_id.removeprefix(
                "event:"
            ),
        )

        return identifier


# ============================================================
# INDICATOR EXTRACTION
# ============================================================

def extract_event_indicators(event):
    """
    Extract supported indicators from an event.

    Sources:
    - Structured SIEM event fields
    - Known raw_payload fields

    Does not automatically interpret arbitrary
    description text as verified indicators.
    """

    evidence = event.get("evidence") or {}

    raw = evidence.get("raw_payload") or {}

    if not isinstance(raw, dict):
        raw = {}

    indicators = []

    # --------------------------------------------------------
    # IP ADDRESSES
    # --------------------------------------------------------

    for field in (
        "source_ip",
        "destination_ip",
    ):
        value = (
            event.get(field)
            or evidence.get(field)
        )

        result = analyze_ip(value)

        if result:
            indicators.append(
                ("ip", result["value"], result)
            )

    # --------------------------------------------------------
    # HOSTNAME
    # --------------------------------------------------------

    hostname = clean_string(
        event.get("hostname")
        or evidence.get("hostname"),
        255,
    )

    if hostname:
        indicators.append(
            ("host", hostname.lower(), {
                "source_field": "hostname",
            })
        )

    # --------------------------------------------------------
    # USERNAME
    # --------------------------------------------------------

    username = clean_string(
        event.get("username")
        or evidence.get("username"),
        150,
    )

    if username:
        indicators.append(
            ("user", username, {
                "source_field": "username",
            })
        )

    # --------------------------------------------------------
    # RAW PAYLOAD IP ADDRESSES
    # --------------------------------------------------------

    for field in (
        "ip",
        "remote_ip",
        "client_ip",
        "server_ip",
    ):
        result = analyze_ip(
            raw.get(field)
        )

        if result:
            indicators.append(
                ("ip", result["value"], result)
            )

    # --------------------------------------------------------
    # DOMAINS
    # --------------------------------------------------------

    for field in (
        "domain",
        "dns_query",
        "fqdn",
    ):
        domain = normalize_domain(
            raw.get(field)
        )

        if domain:
            indicators.append(
                ("domain", domain, {
                    "source_field": field,
                })
            )

    # --------------------------------------------------------
    # URLS
    # --------------------------------------------------------

    for field in (
        "url",
        "request_url",
        "phishing_url",
    ):
        result = analyze_url(
            raw.get(field)
        )

        if result:
            indicators.append(
                ("url", result["value"], result)
            )

            if result["domain"]:
                indicators.append(
                    (
                        "domain",
                        result["domain"],
                        {
                            "source_field": field,
                            "derived_from": "url",
                        },
                    )
                )

            if result["ip"]:
                ip_result = analyze_ip(
                    result["ip"]
                )

                if ip_result:
                    indicators.append(
                        (
                            "ip",
                            ip_result["value"],
                            ip_result,
                        )
                    )

    # --------------------------------------------------------
    # EMAIL ADDRESSES
    # --------------------------------------------------------

    for field in (
        "email",
        "sender_email",
        "recipient_email",
    ):
        result = analyze_email(
            raw.get(field)
        )

        if result:
            indicators.append(
                ("email", result["value"], result)
            )

            indicators.append(
                (
                    "domain",
                    result["domain"],
                    {
                        "derived_from": "email",
                        "source_field": field,
                    },
                )
            )

    # --------------------------------------------------------
    # SHA-256 HASHES
    # --------------------------------------------------------

    for field in (
        "sha256",
        "file_hash",
    ):
        result = analyze_hash(
            raw.get(field)
        )

        if result:
            indicators.append(
                ("hash", result["value"], result)
            )

    # --------------------------------------------------------
    # DEDUPLICATION
    # --------------------------------------------------------

    unique = []
    seen = set()

    for kind, value, attributes in indicators:
        key = (kind, value)

        if key in seen:
            continue

        seen.add(key)

        unique.append(
            (kind, value, attributes)
        )

        if len(unique) >= MAX_INDICATORS_PER_EVENT:
            break

    return unique


# ============================================================
# INDICATOR PRIORITIZATION
# ============================================================

def indicator_priority(indicator_type, attributes):
    """
    Assign an investigative review priority.

    This is NOT a threat reputation score.

    The priority reflects the type of evidence
    available for analyst review.
    """

    if indicator_type == "hash":
        return "review"

    if indicator_type == "url":
        return "review"

    if indicator_type == "domain":
        return "review"

    if indicator_type == "ip":
        if attributes.get("is_global"):
            return "review"

        return "context"

    return "context"


# ============================================================
# GRAPH STATISTICS
# ============================================================

def calculate_statistics(nodes, edges):
    """
    Generate graph statistics from actual graph data.
    """

    counts = Counter(
        node["type"]
        for node in nodes
    )

    indicator_count = sum(
        count
        for kind, count in counts.items()
        if kind != "event"
    )

    return {
        "total_nodes": len(nodes),
        "total_edges": len(edges),
        "event_nodes": counts.get("event", 0),
        "indicator_nodes": indicator_count,
        "entity_types": dict(counts),
    }


# ============================================================
# MAIN INTELLIGENCE GRAPH FUNCTION
# ============================================================

def graph(case_id: str):
    """
    Generate a locally grounded intelligence graph.

    Compatible endpoint:
        GET /api/intelligence/{case_id}/graph

    Returns None if the SIEM case does not exist.
    """

    chain = build_chain(case_id)

    if chain is None:
        return None

    builder = IntelligenceGraphBuilder()

    observed_indicators = {}

    # --------------------------------------------------------
    # 1. PROCESS SIEM EVENTS
    # --------------------------------------------------------

    for event in chain.get("nodes", []):

        raw_event_id = str(
            event.get("id", "")
        )

        if not raw_event_id:
            continue

        event_id = (
            "event:" + raw_event_id
        )

        event_attributes = {
            "timestamp": event.get("timestamp"),
            "mitre_tactic": event.get(
                "mitre_tactic"
            ),
            "mitre_technique": event.get(
                "mitre_technique"
            ),
            "severity": event.get("severity"),
            "is_seed": event.get(
                "is_seed", False
            ),
        }

        created = builder.add_node(
            event_id,
            event.get("label", "unknown"),
            "event",
            event_attributes,
        )

        if not created:
            continue

        # ----------------------------------------------------
        # 2. EXTRACT OBSERVED INDICATORS
        # ----------------------------------------------------

        indicators = extract_event_indicators(
            event
        )

        for kind, value, attributes in indicators:

            attributes = dict(attributes)

            attributes["review_priority"] = (
                indicator_priority(
                    kind,
                    attributes,
                )
            )

            identifier = builder.add_indicator(
                event_id,
                kind,
                value,
                attributes,
            )

            if identifier:
                observed_indicators.setdefault(
                    identifier,
                    set(),
                ).add(raw_event_id)

    # --------------------------------------------------------
    # 3. ADD EVENT CORRELATION RELATIONSHIPS
    # --------------------------------------------------------

    for edge in chain.get("edges", []):

        source = (
            "event:" + str(edge.get("source"))
        )

        target = (
            "event:" + str(edge.get("target"))
        )

        builder.add_edge(
            source,
            target,
            "temporal_attribute_association",
        )

    # --------------------------------------------------------
    # 4. CONNECT URLS TO OBSERVED DOMAINS
    # --------------------------------------------------------

    for node in list(builder.nodes):

        if node["type"] != "url":
            continue

        url_data = analyze_url(
            node["label"]
        )

        if not url_data:
            continue

        domain = url_data.get("domain")

        if domain:
            builder.add_edge(
                node["id"],
                f"domain:{domain}",
                "url_contains_domain",
            )

        ip_value = url_data.get("ip")

        if ip_value:
            builder.add_edge(
                node["id"],
                f"ip:{ip_value}",
                "url_contains_ip",
            )

    # --------------------------------------------------------
    # 5. CONNECT EMAILS TO OBSERVED DOMAINS
    # --------------------------------------------------------

    for node in list(builder.nodes):

        if node["type"] != "email":
            continue

        email_data = analyze_email(
            node["label"]
        )

        if not email_data:
            continue

        builder.add_edge(
            node["id"],
            f"domain:{email_data['domain']}",
            "email_contains_domain",
        )

    # --------------------------------------------------------
    # 6. GENERATE STATISTICS
    # --------------------------------------------------------

    statistics = calculate_statistics(
        builder.nodes,
        builder.edges,
    )

    # --------------------------------------------------------
    # 7. RETURN GRAPH
    # --------------------------------------------------------

    return {
        "case_id": case_id,
        "nodes": builder.nodes,
        "edges": builder.edges,
        "statistics": statistics,
        "indicators": [
            {
                "id": identifier,
                "observed_in_event_ids": sorted(
                    event_ids
                ),
                "observation_count": len(
                    event_ids
                ),
            }
            for identifier, event_ids
            in sorted(observed_indicators.items())
        ],
        "limits": {
            "max_nodes": MAX_GRAPH_NODES,
            "max_edges": MAX_GRAPH_EDGES,
            "max_indicators_per_event": (
                MAX_INDICATORS_PER_EVENT
            ),
        },
        "truncated": {
            "nodes": builder.truncated_nodes,
            "edges": builder.truncated_edges,
        },
        "provenance": (
            "Locally ingested SIEM event evidence only"
        ),
        "external_lookup_performed": False,
        "notice": (
            "This graph contains observed indicators "
            "and inferred relationships. It is not "
            "a live DNS, RDAP, certificate, malware "
            "reputation or threat intelligence lookup. "
            "Indicators are not automatically malicious."
        ),
    }
