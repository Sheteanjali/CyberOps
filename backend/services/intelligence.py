
"""
CyberLab AI - Advanced OSINT Intelligence Graph Engine
=======================================================
File: backend/services/intelligence.py
Version: 2.2.0

Evidence-grounded local security intelligence graph.

Features:
- SIEM investigation case integration
- IPv4 and IPv6 indicator analysis
- Domain and hostname validation
- HTTP/HTTPS URL parsing
- Email indicator extraction
- SHA-256 file hash extraction
- Structured SIEM evidence extraction
- Event-to-indicator relationships
- URL-to-domain/IP relationships
- Email-to-domain relationships
- Event correlation relationships
- Duplicate prevention
- Evidence provenance
- Synthetic training event labeling
- MITRE ATT&CK event annotations
- Graph statistics
- Bounded graph generation
- Deterministic indicator review priority

IMPORTANT:
- No external DNS, WHOIS, RDAP or reputation lookup.
- No active network scanning.
- No artificial investigation evidence.
- Indicators are observations, not confirmed threats.
- Graph relationships do not establish attack causality.
"""

from __future__ import annotations

import ipaddress
import re

from collections import Counter
from typing import Any
from urllib.parse import urlsplit

from ..services.correlation import build_chain


# ============================================================
# CONFIGURATION
# ============================================================

ENGINE_VERSION = "2.2.0"

MAX_GRAPH_NODES = 500
MAX_GRAPH_EDGES = 1000

MAX_VALUE_LENGTH = 2048
MAX_INDICATORS_PER_EVENT = 30

MAX_NODE_ID_LENGTH = 512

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

RAW_IP_FIELDS = (
    "ip",
    "remote_ip",
    "client_ip",
    "server_ip",
)

RAW_DOMAIN_FIELDS = (
    "domain",
    "dns_query",
    "fqdn",
)

RAW_URL_FIELDS = (
    "url",
    "request_url",
    "phishing_url",
)

RAW_EMAIL_FIELDS = (
    "email",
    "sender_email",
    "recipient_email",
)

RAW_HASH_FIELDS = (
    "sha256",
    "file_hash",
)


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

def clean_string(
    value: Any,
    max_length: int = MAX_VALUE_LENGTH,
):
    """
    Normalize a string without fabricating evidence.

    Overlong values are rejected rather than truncated,
    preventing partial URLs, hashes or identifiers
    from being interpreted as valid evidence.
    """

    if not isinstance(value, str):
        return None

    value = value.strip()

    if not value:
        return None

    if len(value) > max_length:
        return None

    if any(
        ord(character) < 32
        or ord(character) == 127
        for character in value
    ):
        return None

    return value


# ============================================================
# IP ADDRESS ANALYSIS
# ============================================================

def analyze_ip(value):
    """
    Validate IPv4/IPv6 and classify the address
    locally without performing a network lookup.
    """

    value = clean_string(
        value,
        45,
    )

    if not value:
        return None

    try:
        address = ipaddress.ip_address(
            value
        )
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
    Validate a domain name without DNS requests.

    Supports ordinary ASCII domains and valid
    internationalized domain names through IDNA.
    """

    value = clean_string(
        value,
        253,
    )

    if not value:
        return None

    value = value.rstrip(".").lower()

    try:
        ascii_domain = value.encode(
            "idna"
        ).decode("ascii")
    except UnicodeError:
        return None

    if not DOMAIN_PATTERN.fullmatch(
        ascii_domain
    ):
        return None

    return ascii_domain


# ============================================================
# URL ANALYSIS
# ============================================================

def analyze_url(value):
    """
    Parse HTTP/HTTPS URLs without making requests.

    Returns locally derived URL components only.
    """

    value = clean_string(
        value,
        MAX_VALUE_LENGTH,
    )

    if not value:
        return None

    try:
        parsed = urlsplit(value)

        scheme = parsed.scheme.lower()

        if scheme not in SUPPORTED_URL_SCHEMES:
            return None

        if not parsed.netloc:
            return None

        if parsed.hostname is None:
            return None

        hostname = parsed.hostname.lower()

        port = parsed.port

        try:
            address = ipaddress.ip_address(
                hostname
            )

            domain = None
            ip_value = str(address)
            hostname = ip_value

        except ValueError:
            domain = normalize_domain(
                hostname
            )

            if domain is None:
                return None

            ip_value = None
            hostname = domain

        return {
            "value": value,
            "scheme": scheme,
            "hostname": hostname,
            "domain": domain,
            "ip": ip_value,
            "port": port,
            "path": parsed.path or "/",
            "has_query": bool(
                parsed.query
            ),
        }

    except (
        ValueError,
        TypeError,
        UnicodeError,
    ):
        return None


# ============================================================
# EMAIL VALIDATION
# ============================================================

def analyze_email(value):
    """
    Validate an email indicator and extract
    its domain without a network lookup.
    """

    value = clean_string(
        value,
        254,
    )

    if not value:
        return None

    if not EMAIL_PATTERN.fullmatch(value):
        return None

    local_part, domain_part = value.rsplit(
        "@",
        1,
    )

    domain = normalize_domain(
        domain_part
    )

    if not domain:
        return None

    return {
        "value": f"{local_part}@{domain}",
        "domain": domain,
    }


# ============================================================
# SHA-256 HASH VALIDATION
# ============================================================

def analyze_hash(value):
    """
    Accept SHA-256 hashes only.

    No malware reputation inference is performed.
    """

    value = clean_string(
        value,
        64,
    )

    if not value:
        return None

    if not SHA256_PATTERN.fullmatch(value):
        return None

    return {
        "value": value.lower(),
        "algorithm": "sha256",
    }


# ============================================================
# EVIDENCE HELPERS
# ============================================================

def _event_evidence(event):
    evidence = event.get(
        "evidence"
    )

    return (
        evidence
        if isinstance(evidence, dict)
        else {}
    )


def _raw_payload(event):
    evidence = _event_evidence(
        event
    )

    raw = evidence.get(
        "raw_payload"
    )

    return (
        raw
        if isinstance(raw, dict)
        else {}
    )


def is_synthetic_event(event):
    """
    Identify explicitly labeled synthetic evidence.

    Unlabeled evidence is not independently verified
    as authentic.
    """

    if event.get("synthetic") is True:
        return True

    if (
        event.get("evidence_origin")
        == "synthetic_training"
    ):
        return True

    raw = _raw_payload(event)

    return bool(
        raw.get("simulation") is True
        or raw.get("demo") is True
        or raw.get("evidence_origin")
        == "synthetic_training"
    )


def _event_origin(event):
    if is_synthetic_event(event):
        return "synthetic_training"

    origin = clean_string(
        event.get("evidence_origin"),
        100,
    )

    return origin or "ingested_event_unverified"


def _first_value(
    event,
    evidence,
    field,
):
    """
    Read a structured field without treating
    valid false-like values as missing.
    """

    value = event.get(field)

    if value is not None and value != "":
        return value

    return evidence.get(field)


# ============================================================
# GRAPH BUILDER
# ============================================================

class IntelligenceGraphBuilder:
    """
    Construct a bounded, evidence-based graph.

    Existing public methods:
        add_node()
        add_edge()
        add_indicator()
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

        identifier = clean_string(
            identifier,
            MAX_NODE_ID_LENGTH,
        )

        if identifier is None:
            return False

        if identifier in self.node_ids:
            return True

        if len(self.nodes) >= MAX_GRAPH_NODES:
            self.truncated_nodes = True
            return False

        node = {
            "id": identifier,
            "label": str(label),
            "type": str(kind),
        }

        if isinstance(attributes, dict):
            node["attributes"] = dict(
                attributes
            )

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
        Add a relationship only when both
        referenced nodes exist.

        All relationships remain non-causal.
        """

        if source not in self.node_ids:
            return False

        if target not in self.node_ids:
            return False

        if source == target:
            return False

        edge_key = (
            source,
            target,
            relation,
            str(
                evidence_event_id
                if evidence_event_id is not None
                else ""
            ),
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
            "causal": False,
            "inferred": True,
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
        Connect an observed indicator to its
        source SIEM event.
        """

        if kind not in INDICATOR_TYPES:
            return None

        value = clean_string(
            value,
            MAX_VALUE_LENGTH,
        )

        if not value:
            return None

        identifier = f"{kind}:{value}"

        if len(identifier) > MAX_NODE_ID_LENGTH:
            return None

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
            evidence_event_id=(
                event_id.removeprefix("event:")
                if isinstance(event_id, str)
                else event_id
            ),
        )

        return identifier


# ============================================================
# INDICATOR EXTRACTION
# ============================================================

def extract_event_indicators(event):
    """
    Extract supported indicators from structured
    SIEM event fields and known raw payload fields.

    Does not scan arbitrary descriptions or
    generate inferred malicious indicators.
    """

    if not isinstance(event, dict):
        return []

    evidence = _event_evidence(
        event
    )

    raw = _raw_payload(
        event
    )

    indicators = []

    # --------------------------------------------------------
    # 1. SOURCE AND DESTINATION IP
    # --------------------------------------------------------

    for field in (
        "source_ip",
        "destination_ip",
    ):
        value = _first_value(
            event,
            evidence,
            field,
        )

        result = analyze_ip(
            value
        )

        if result:
            attributes = dict(
                result
            )

            attributes["source_field"] = field

            indicators.append((
                "ip",
                result["value"],
                attributes,
            ))

    # --------------------------------------------------------
    # 2. HOSTNAME
    # --------------------------------------------------------

    hostname = clean_string(
        _first_value(
            event,
            evidence,
            "hostname",
        ),
        255,
    )

    if hostname:
        indicators.append((
            "host",
            hostname.lower(),
            {
                "source_field": "hostname",
            },
        ))

    # --------------------------------------------------------
    # 3. USERNAME
    # --------------------------------------------------------

    username = clean_string(
        _first_value(
            event,
            evidence,
            "username",
        ),
        150,
    )

    if username:
        indicators.append((
            "user",
            username,
            {
                "source_field": "username",
            },
        ))

    # --------------------------------------------------------
    # 4. RAW PAYLOAD IP ADDRESSES
    # --------------------------------------------------------

    for field in RAW_IP_FIELDS:
        result = analyze_ip(
            raw.get(field)
        )

        if result:
            attributes = dict(
                result
            )

            attributes["source_field"] = field

            indicators.append((
                "ip",
                result["value"],
                attributes,
            ))

    # --------------------------------------------------------
    # 5. DOMAINS
    # --------------------------------------------------------

    for field in RAW_DOMAIN_FIELDS:
        domain = normalize_domain(
            raw.get(field)
        )

        if domain:
            indicators.append((
                "domain",
                domain,
                {
                    "source_field": field,
                },
            ))

    # --------------------------------------------------------
    # 6. URLS
    # --------------------------------------------------------

    for field in RAW_URL_FIELDS:
        result = analyze_url(
            raw.get(field)
        )

        if not result:
            continue

        indicators.append((
            "url",
            result["value"],
            {
                **result,
                "source_field": field,
            },
        ))

        if result["domain"]:
            indicators.append((
                "domain",
                result["domain"],
                {
                    "source_field": field,
                    "derived_from": "url",
                },
            ))

        if result["ip"]:
            ip_result = analyze_ip(
                result["ip"]
            )

            if ip_result:
                indicators.append((
                    "ip",
                    ip_result["value"],
                    {
                        **ip_result,
                        "source_field": field,
                        "derived_from": "url",
                    },
                ))

    # --------------------------------------------------------
    # 7. EMAIL ADDRESSES
    # --------------------------------------------------------

    for field in RAW_EMAIL_FIELDS:
        result = analyze_email(
            raw.get(field)
        )

        if not result:
            continue

        indicators.append((
            "email",
            result["value"],
            {
                **result,
                "source_field": field,
            },
        ))

        indicators.append((
            "domain",
            result["domain"],
            {
                "derived_from": "email",
                "source_field": field,
            },
        ))

    # --------------------------------------------------------
    # 8. SHA-256 HASHES
    # --------------------------------------------------------

    for field in RAW_HASH_FIELDS:
        result = analyze_hash(
            raw.get(field)
        )

        if result:
            indicators.append((
                "hash",
                result["value"],
                {
                    **result,
                    "source_field": field,
                },
            ))

    # --------------------------------------------------------
    # 9. DEDUPLICATION
    # --------------------------------------------------------

    unique = []
    seen = set()

    for kind, value, attributes in indicators:
        key = (
            kind,
            value,
        )

        if key in seen:
            continue

        seen.add(key)

        unique.append((
            kind,
            value,
            attributes,
        ))

        if len(unique) >= MAX_INDICATORS_PER_EVENT:
            break

    return unique


# ============================================================
# INDICATOR PRIORITIZATION
# ============================================================

def indicator_priority(
    indicator_type,
    attributes,
):
    """
    Assign an investigative review priority.

    This is not a reputation score or
    probability of malicious activity.
    """

    if indicator_type in {
        "hash",
        "url",
        "domain",
    }:
        return "review"

    if indicator_type == "ip":
        if (
            isinstance(attributes, dict)
            and attributes.get("is_global") is True
        ):
            return "review"

        return "context"

    return "context"


# ============================================================
# GRAPH STATISTICS
# ============================================================

def calculate_statistics(
    nodes,
    edges,
):
    """
    Generate statistics from actual graph data.
    """

    counts = Counter(
        node.get("type", "unknown")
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
    Generate an evidence-grounded intelligence graph.

    Compatible endpoint:
        GET /api/intelligence/{case_id}/graph

    Returns None if the SIEM investigation
    case does not exist.
    """

    chain = build_chain(
        case_id
    )

    if chain is None:
        return None

    if not isinstance(chain, dict):
        raise ValueError(
            "Correlation engine returned "
            "an invalid investigation response."
        )

    chain_nodes = chain.get(
        "nodes"
    )

    chain_edges = chain.get(
        "edges"
    )

    if not isinstance(chain_nodes, list):
        raise ValueError(
            "Correlation engine returned "
            "invalid event nodes."
        )

    if not isinstance(chain_edges, list):
        raise ValueError(
            "Correlation engine returned "
            "invalid event relationships."
        )

    builder = IntelligenceGraphBuilder()

    observed_indicators = {}

    # --------------------------------------------------------
    # 1. PROCESS SIEM EVENTS
    # --------------------------------------------------------

    for event in chain_nodes:
        if not isinstance(event, dict):
            continue

        raw_event_id = event.get(
            "id"
        )

        if (
            raw_event_id is None
            or isinstance(raw_event_id, bool)
            or not isinstance(
                raw_event_id,
                (str, int),
            )
        ):
            continue

        raw_event_id = str(
            raw_event_id
        )

        if not raw_event_id.strip():
            continue

        event_id = (
            "event:" + raw_event_id
        )

        synthetic = is_synthetic_event(
            event
        )

        event_attributes = {
            "timestamp": event.get(
                "timestamp"
            ),
            "mitre_tactic": event.get(
                "mitre_tactic"
            ),
            "mitre_technique": event.get(
                "mitre_technique"
            ),
            "severity": event.get(
                "severity"
            ),
            "risk_score": event.get(
                "risk_score"
            ),
            "is_seed": event.get(
                "is_seed", False
            ),
            "synthetic": synthetic,
            "evidence_origin": _event_origin(
                event
            ),
            "scenario_id": event.get(
                "scenario_id"
            ),
        }

        created = builder.add_node(
            event_id,
            event.get(
                "label",
                "unknown",
            ),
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
            attributes = dict(
                attributes
            )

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

    for edge in chain_edges:
        if not isinstance(edge, dict):
            continue

        source_id = edge.get(
            "source"
        )

        target_id = edge.get(
            "target"
        )

        if source_id is None or target_id is None:
            continue

        source = (
            "event:" + str(source_id)
        )

        target = (
            "event:" + str(target_id)
        )

        builder.add_edge(
            source,
            target,
            "temporal_attribute_association",
        )

    # --------------------------------------------------------
    # 4. CONNECT URLS TO OBSERVED DOMAINS / IPS
    # --------------------------------------------------------

    for node in list(builder.nodes):
        if node["type"] != "url":
            continue

        url_data = analyze_url(
            node["label"]
        )

        if not url_data:
            continue

        domain = url_data.get(
            "domain"
        )

        if domain:
            builder.add_edge(
                node["id"],
                f"domain:{domain}",
                "url_contains_domain",
            )

        ip_value = url_data.get(
            "ip"
        )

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
    # 6. GRAPH STATISTICS
    # --------------------------------------------------------

    statistics = calculate_statistics(
        builder.nodes,
        builder.edges,
    )

    # --------------------------------------------------------
    # 7. INDICATOR OBSERVATION SUMMARY
    # --------------------------------------------------------

    indicator_summary = []

    for identifier, event_ids in sorted(
        observed_indicators.items()
    ):
        indicator_summary.append({
            "id": identifier,
            "observed_in_event_ids": sorted(
                event_ids
            ),
            "observation_count": len(
                event_ids
            ),
        })

    # --------------------------------------------------------
    # 8. RETURN FRONTEND-COMPATIBLE GRAPH
    # --------------------------------------------------------

    return {
        "case_id": case_id,
        "nodes": builder.nodes,
        "edges": builder.edges,
        "statistics": statistics,
        "indicators": indicator_summary,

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
            "and inferred investigative relationships. "
            "It is not a live DNS, RDAP, certificate, "
            "malware reputation, or threat intelligence "
            "lookup. Indicators are not automatically "
            "malicious, and relationships do not prove "
            "attack causality."
        ),

        "engine_version": ENGINE_VERSION,

        "evidence_summary": {
            "total_source_events": len(
                chain_nodes
            ),
            "represented_event_nodes": (
                statistics["event_nodes"]
            ),
            "represented_indicators": (
                statistics["indicator_nodes"]
            ),
            "synthetic_events": sum(
                1
                for event in chain_nodes
                if isinstance(event, dict)
                and is_synthetic_event(event)
            ),
            "source_logs_verified": False,
            "correlation_method": chain.get(
                "method"
            ),
        },
    }


# ============================================================
# CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine": "osint_intelligence_graph",
        "version": ENGINE_VERSION,
        "mode": "local_evidence_analysis",

        "features": [
            "SIEM case integration",
            "IPv4 and IPv6 indicators",
            "Domain validation",
            "URL parsing",
            "Email indicator extraction",
            "SHA-256 hash indicators",
            "Hostname and username entities",
            "Event-to-indicator relationships",
            "URL-to-domain relationships",
            "Email-to-domain relationships",
            "Event correlation relationships",
            "Evidence provenance",
            "Synthetic evidence labeling",
            "MITRE ATT&CK annotations",
            "Graph statistics",
            "Bounded graph generation",
            "Indicator review prioritization",
        ],

        "limits": {
            "max_graph_nodes": MAX_GRAPH_NODES,
            "max_graph_edges": MAX_GRAPH_EDGES,
            "max_indicators_per_event": (
                MAX_INDICATORS_PER_EVENT
            ),
        },

        "external_osint_collection": False,
        "active_scanning": False,
        "reputation_lookup": False,
        "synthetic_evidence_generation": False,
        "causal_inference": False,
    }


# ============================================================
# END OF FILE
# ============================================================
