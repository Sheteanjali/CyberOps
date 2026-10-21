
"""
CyberLab AI - Attack Chain Correlation Engine

Evidence-based, deterministic attack chain reconstruction.

Features:
- Investigation case validation
- Evidence-preserving correlation
- MITRE ATT&CK technique mapping
- Temporal event ordering
- Shared attribute analysis
- Seed event identification
- Confidence explanations
- Duplicate event prevention
- Bounded graph generation
- Safe handling of missing evidence

IMPORTANT:
Shared IP addresses, usernames or hostnames are
investigation leads, not proof of attack causality.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from ..database import db_session, init_db
from ..models.event import SecurityEvent
from ..models.incident import (
    InvestigationCase,
    SecurityAlert,
)


# ============================================================
# CONFIGURATION
# ============================================================

MAX_CANDIDATES = 500
MAX_GRAPH_NODES = 100
MAX_GRAPH_EDGES = 150

CORRELATION_WINDOW_HOURS = 24

SHARED_ATTRIBUTES = (
    "source_ip",
    "hostname",
    "username",
)


# ============================================================
# MITRE ATT&CK MAPPING
# ============================================================

TACTICS = {
    "phishing_email": (
        "Initial Access",
        "T1566",
    ),
    "phishing_click": (
        "Initial Access",
        "T1566",
    ),
    "phishing_detected": (
        "Initial Access",
        "T1566",
    ),
    "login_failed": (
        "Credential Access",
        "T1110",
    ),
    "auth_failure": (
        "Credential Access",
        "T1110",
    ),
    "suspicious_login": (
        "Defense Evasion",
        "T1078",
    ),
    "impossible_travel": (
        "Defense Evasion",
        "T1078",
    ),
    "suspicious_process": (
        "Execution",
        "T1059",
    ),
    "malicious_script": (
        "Execution",
        "T1059",
    ),
    "large_outbound_transfer": (
        "Exfiltration",
        "T1041",
    ),
    "data_exfiltration": (
        "Exfiltration",
        "T1041",
    ),
}


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def utc_datetime(value):
    """
    Normalize timestamps for safe UTC comparisons.

    Naive timestamps are interpreted as UTC.
    """

    if value is None:
        return None

    if value.tzinfo is None:
        return value.replace(
            tzinfo=timezone.utc
        )

    return value.astimezone(
        timezone.utc
    )


def event_timestamp(event):
    """
    Return normalized event timestamp.
    """

    return utc_datetime(
        event.timestamp
    )


def shared_attributes(event_a, event_b):
    """
    Identify matching non-empty attributes.
    """

    shared = []

    for attribute in SHARED_ATTRIBUTES:
        value_a = getattr(
            event_a,
            attribute,
            None
        )

        value_b = getattr(
            event_b,
            attribute,
            None
        )

        if (
            value_a
            and value_b
            and value_a == value_b
        ):
            shared.append(attribute)

    return shared


def mitre_mapping(event_type):
    """
    Retrieve a known MITRE ATT&CK mapping.

    Unknown event types remain unmapped.
    """

    return TACTICS.get(
        event_type,
        (None, None)
    )


def correlation_confidence(shared):
    """
    Produce a heuristic confidence label.

    This is not a probability or validated
    machine-learning confidence score.
    """

    count = len(shared)

    if count >= 3:
        return "medium"

    return "low"


def serialize_event(event, seed_ids):
    """
    Convert an event into a graph node.

    Preserve the underlying evidence.
    """

    tactic, technique = mitre_mapping(
        event.event_type
    )

    timestamp = event_timestamp(
        event
    )

    return {
        "id": event.id,
        "label": event.event_type,
        "timestamp": (
            timestamp.isoformat()
            if timestamp
            else None
        ),
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "username": event.username,
        "hostname": event.hostname,
        "severity": event.severity,
        "risk_score": event.risk_score,
        "mitre_tactic": tactic,
        "mitre_technique": technique,
        "is_seed": event.id in seed_ids,
        "evidence": event.to_dict(),
    }


# ============================================================
# CASE EVIDENCE RETRIEVAL
# ============================================================

def get_case_evidence(db, case_id):
    """
    Retrieve alerts directly associated with a case.

    These alerts provide the seed events
    for correlation.
    """

    alerts = db.scalars(
        select(SecurityAlert).where(
            SecurityAlert.case_id == case_id
        )
    ).all()

    seed_events = {}

    for alert in alerts:
        if not alert.event_id:
            continue

        event = db.get(
            SecurityEvent,
            alert.event_id
        )

        if event is not None:
            seed_events[event.id] = event

    return alerts, seed_events


# ============================================================
# TEMPORAL CORRELATION
# ============================================================

def within_correlation_window(
    event,
    seed_events,
):
    """
    Check whether an event occurred within the
    configured time window of any seed event.
    """

    timestamp = event_timestamp(event)

    if timestamp is None:
        return False

    window = timedelta(
        hours=CORRELATION_WINDOW_HOURS
    )

    for seed in seed_events:
        seed_time = event_timestamp(seed)

        if seed_time is None:
            continue

        if abs(
            timestamp - seed_time
        ) <= window:
            return True

    return False


def is_related_event(event, seed_events):
    """
    A candidate is associated only when:

    1. It shares a non-empty identifier with
       at least one seed event.

    2. It falls within the correlation window.

    This indicates an investigative association,
    not confirmed attack causality.
    """

    if not within_correlation_window(
        event,
        seed_events
    ):
        return False

    return any(
        shared_attributes(
            event,
            seed
        )
        for seed in seed_events
    )


# ============================================================
# EVENT COLLECTION
# ============================================================

def collect_related_events(
    db,
    seed_events,
):
    """
    Collect seed events and related candidates.

    Seed events are always retained, subject to
    the configured maximum node count.
    """

    if not seed_events:
        return []

    selected = dict(seed_events)

    candidates = db.scalars(
        select(SecurityEvent)
        .order_by(
            SecurityEvent.timestamp.desc()
        )
        .limit(MAX_CANDIDATES)
    ).all()

    seeds = list(
        seed_events.values()
    )

    for event in candidates:

        if event.id in selected:
            continue

        if is_related_event(
            event,
            seeds
        ):
            selected[event.id] = event

    ordered = sorted(
        selected.values(),
        key=lambda event: (
            event_timestamp(event)
            or datetime.min.replace(
                tzinfo=timezone.utc
            ),
            str(event.id),
        )
    )

    if len(ordered) > MAX_GRAPH_NODES:
        # Preserve seed evidence first.
        seeds_in_order = [
            event
            for event in ordered
            if event.id in seed_events
        ]

        related_in_order = [
            event
            for event in ordered
            if event.id not in seed_events
        ]

        remaining = max(
            0,
            MAX_GRAPH_NODES - len(seeds_in_order)
        )

        ordered = (
            seeds_in_order[:MAX_GRAPH_NODES]
            + related_in_order[:remaining]
        )

        ordered.sort(
            key=lambda event: (
                event_timestamp(event)
                or datetime.min.replace(
                    tzinfo=timezone.utc
                ),
                str(event.id),
            )
        )

    return ordered


# ============================================================
# GRAPH EDGE GENERATION
# ============================================================

def build_edges(events):
    """
    Build temporal associations between events.

    Every edge records the shared attributes
    responsible for the association.
    """

    edges = []

    for index, event_a in enumerate(events):

        for event_b in events[index + 1:]:

            shared = shared_attributes(
                event_a,
                event_b
            )

            if not shared:
                continue

            confidence = correlation_confidence(
                shared
            )

            edges.append({
                "source": event_a.id,
                "target": event_b.id,
                "reason": (
                    "Shared "
                    + ", ".join(shared)
                ),
                "shared_attributes": shared,
                "confidence": confidence,
                "inferred": True,
                "causal": False,
            })

            if len(edges) >= MAX_GRAPH_EDGES:
                return edges

    return edges


# ============================================================
# ATTACK CHAIN RECONSTRUCTION
# ============================================================

def build_chain(case_id: str):
    """
    Reconstruct an explainable attack chain.

    Returns None when the investigation case
    does not exist.

    The result is compatible with:
        GET /api/cases/{case_id}/chain
    """

    init_db()

    case_id = str(
        case_id
    ).strip()

    if not case_id:
        raise ValueError(
            "A valid investigation case ID is required."
        )

    with db_session() as db:

        # ----------------------------------------------------
        # 1. LOAD INVESTIGATION CASE
        # ----------------------------------------------------

        case = db.get(
            InvestigationCase,
            case_id
        )

        if case is None:
            return None

        # ----------------------------------------------------
        # 2. LOAD DIRECT CASE EVIDENCE
        # ----------------------------------------------------

        alerts, seed_events = get_case_evidence(
            db,
            case_id
        )

        seed_ids = set(
            seed_events.keys()
        )

        # ----------------------------------------------------
        # 3. COLLECT RELATED EVENTS
        # ----------------------------------------------------

        ordered_events = collect_related_events(
            db,
            seed_events
        )

        # ----------------------------------------------------
        # 4. BUILD GRAPH NODES
        # ----------------------------------------------------

        nodes = [
            serialize_event(
                event,
                seed_ids
            )
            for event in ordered_events
        ]

        # ----------------------------------------------------
        # 5. BUILD GRAPH EDGES
        # ----------------------------------------------------

        edges = build_edges(
            ordered_events
        )

        # ----------------------------------------------------
        # 6. SUMMARIZE MITRE TECHNIQUES
        # ----------------------------------------------------

        techniques = []

        seen_techniques = set()

        for node in nodes:

            technique = node[
                "mitre_technique"
            ]

            if (
                technique
                and technique not in seen_techniques
            ):
                seen_techniques.add(
                    technique
                )

                techniques.append({
                    "technique": technique,
                    "tactic": node[
                        "mitre_tactic"
                    ],
                })

        # ----------------------------------------------------
        # 7. RETURN EVIDENCE-BASED RESULT
        # ----------------------------------------------------

        return {
            "case_id": case_id,
            "case": case.to_dict(),
            "summary": {
                "seed_events": len(seed_ids),
                "related_events": (
                    len(nodes) - len(seed_ids)
                    if len(nodes) >= len(seed_ids)
                    else 0
                ),
                "total_events": len(nodes),
                "total_edges": len(edges),
                "associated_alerts": len(alerts),
                "mitre_techniques": len(
                    techniques
                ),
            },
            "nodes": nodes,
            "edges": edges,
            "techniques": techniques,
            "method": (
                "Attribute-based temporal association"
            ),
            "correlation_window_hours": (
                CORRELATION_WINDOW_HOURS
            ),
            "limits": {
                "max_candidates": MAX_CANDIDATES,
                "max_nodes": MAX_GRAPH_NODES,
                "max_edges": MAX_GRAPH_EDGES,
            },
            "caution": (
                "Connections are investigative hypotheses "
                "based on shared attributes and temporal "
                "proximity. They are not proof of attack "
                "causality."
            ),
        }
