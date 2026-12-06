
"""
CyberLab AI - Attack Chain Correlation Engine
=============================================
File: backend/services/correlation.py
Version: 2.2.0

Evidence-based, deterministic attack chain reconstruction.

Features:
- Investigation case validation
- Direct case evidence retrieval
- Temporal event correlation
- Shared identifier matching
- Synthetic/real evidence separation
- MITRE ATT&CK hypothesis mapping
- Bounded graph generation
- Seed event prioritization
- Duplicate event prevention
- Evidence-based graph edges
- Correlation confidence explanations
- Safe handling of missing evidence

IMPORTANT:
Shared IP addresses, usernames, or hostnames indicate
possible investigative relationships, not attack causality.
"""

from __future__ import annotations

import ipaddress
from datetime import datetime, timedelta, timezone
from sqlalchemy import select, or_

from ..database import db_session, init_db
from ..models.event import SecurityEvent
from ..models.incident import (
    CaseEvidenceRecord,
    InvestigationCase,
    SecurityAlert,
)


ENGINE_VERSION = "2.2.0"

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
        "Initial Access",
        "T1078",
    ),
    "impossible_travel": (
        "Initial Access",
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
# TIME HELPERS
# ============================================================

def utc_datetime(value):
    """
    Normalize a datetime value to UTC.

    Naive datetimes are interpreted as UTC,
    matching the existing database convention.
    """

    if value is None:
        return None

    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )
        except ValueError:
            return None

    if not isinstance(value, datetime):
        return None

    if value.tzinfo is None:
        return value.replace(
            tzinfo=timezone.utc
        )

    return value.astimezone(
        timezone.utc
    )


def event_timestamp(event):
    return utc_datetime(
        getattr(event, "source_timestamp", None)
        or getattr(event, "timestamp", None)
    )


def _db_timestamp(value):
    """
    Convert an aware UTC timestamp into the
    naive UTC representation commonly used
    by SQLAlchemy DateTime columns.

    If the application's database stores
    timezone-aware timestamps, adjust this
    helper to match that column configuration.
    """

    timestamp = utc_datetime(value)

    if timestamp is None:
        return None

    return timestamp.replace(tzinfo=None)


def _event_sort_key(event):
    return (
        event_timestamp(event)
        or datetime.min.replace(
            tzinfo=timezone.utc
        ),
        str(getattr(event, "id", "")),
    )


# ============================================================
# EVIDENCE ORIGIN
# ============================================================

def _raw_payload(event):
    payload = getattr(
        event, "raw_payload", None
    )

    return (
        payload
        if isinstance(payload, dict)
        else {}
    )


def is_synthetic(event):
    """
    Identify explicitly labeled training events.

    Unlabeled events are treated as non-synthetic.
    This does not independently verify authenticity.
    """

    payload = _raw_payload(event)

    return bool(
        payload.get("simulation") is True
        or payload.get("demo") is True
        or payload.get("evidence_origin")
        == "synthetic_training"
    )


def _scenario_id(event):
    payload = _raw_payload(event)

    value = payload.get("scenario_id")

    return str(value) if value else None


def compatible_evidence_origin(event_a, event_b):
    """
    Prevent accidental correlation of synthetic
    training events with ordinary ingested events.

    For synthetic events, different explicitly
    identified scenarios must not be mixed.
    """

    synthetic_a = is_synthetic(event_a)
    synthetic_b = is_synthetic(event_b)

    if synthetic_a != synthetic_b:
        return False

    if synthetic_a:
        scenario_a = _scenario_id(event_a)
        scenario_b = _scenario_id(event_b)

        if scenario_a or scenario_b:
            return (
                scenario_a is not None
                and scenario_a == scenario_b
            )

    return True


# ============================================================
# SHARED IDENTIFIER ANALYSIS
# ============================================================

def _normalize_identifier(attribute, value):
    if value is None:
        return None

    value = str(value).strip()

    if not value:
        return None

    if attribute == "source_ip":
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            return None

    if attribute == "hostname":
        return value.rstrip(".").lower()

    if attribute == "username":
        return value.lower()

    return value


def shared_attributes(event_a, event_b):
    """
    Return matching non-empty identifiers.

    Source IPs, hostnames and usernames are
    normalized before comparison.
    """

    shared = []

    for attribute in SHARED_ATTRIBUTES:
        value_a = _normalize_identifier(
            attribute,
            getattr(event_a, attribute, None),
        )

        value_b = _normalize_identifier(
            attribute,
            getattr(event_b, attribute, None),
        )

        if (
            value_a is not None
            and value_b is not None
            and value_a == value_b
        ):
            shared.append(attribute)

    return shared


def correlation_confidence(shared):
    """
    Heuristic association strength.

    Not a calibrated probability of attack
    causality or malicious activity.
    """

    count = len(set(shared))

    if count >= 3:
        return "medium"

    return "low"


def mitre_mapping(event_type):
    """
    Return a known ATT&CK mapping.

    Unknown event types remain unmapped.
    """

    return TACTICS.get(
        str(event_type or "").strip().lower(),
        (None, None),
    )


# ============================================================
# EVENT SERIALIZATION
# ============================================================

def serialize_event(event, seed_ids):
    tactic, technique = mitre_mapping(
        event.event_type
    )

    timestamp = event_timestamp(event)

    payload = _raw_payload(event)

    return {
        "id": event.id,
        "label": event.event_type,
        "event_type": event.event_type,
        "source": event.source,
        "description": event.description,
        "timestamp": (
            timestamp.isoformat()
            if timestamp is not None
            else None
        ),
        "source_timestamp": (
            utc_datetime(
                getattr(event, "source_timestamp", None)
            ).isoformat()
            if utc_datetime(
                getattr(event, "source_timestamp", None)
            ) is not None
            else None
        ),
        "ingested_at": (
            utc_datetime(
                getattr(event, "ingested_at", None)
            ).isoformat()
            if utc_datetime(
                getattr(event, "ingested_at", None)
            ) is not None
            else None
        ),
        "source": getattr(event, "source", None),
        "source_ip": event.source_ip,
        "destination_ip": event.destination_ip,
        "username": event.username,
        "hostname": event.hostname,
        "severity": event.severity,
        "risk_score": event.risk_score,
        "raw_payload": payload,
        "source_metadata": (
            event.source_metadata
            if isinstance(event.source_metadata, dict)
            else {}
        ),
        "mitre_tactic": tactic,
        "mitre_technique": technique,
        "mitre_mapping_status": (
            "investigation_hypothesis"
            if technique
            else "unmapped"
        ),
        "is_seed": event.id in seed_ids,
        "synthetic": is_synthetic(event),
        "scenario_id": payload.get("scenario_id"),
        "evidence_origin": payload.get(
            "evidence_origin",
            (
                "synthetic_training"
                if is_synthetic(event)
                else "ingested_event"
            ),
        ),
        "evidence": event.to_dict(),
    }


# ============================================================
# CASE EVIDENCE
# ============================================================

def get_case_evidence(db, case_id):
    """
    Retrieve case-linked alerts and seed events.

    Alert event IDs preserve associations for older records; the direct
    event case ID also covers records that did not generate an alert.
    """

    alerts = db.scalars(
        select(SecurityAlert).where(
            SecurityAlert.case_id == case_id
        )
    ).all()

    seed_events = {}

    for alert in alerts:
        if alert.event_id is None:
            continue

        event = db.get(
            SecurityEvent,
            alert.event_id,
        )

        if event is not None:
            seed_events[event.id] = event

    directly_linked_events = db.scalars(
        select(SecurityEvent).where(
            SecurityEvent.case_id == case_id
        )
    ).all()
    for event in directly_linked_events:
        seed_events[event.id] = event

    return alerts, seed_events


# ============================================================
# TEMPORAL CORRELATION
# ============================================================

def _within_pair_window(event_a, event_b):
    timestamp_a = event_timestamp(event_a)
    timestamp_b = event_timestamp(event_b)

    if timestamp_a is None or timestamp_b is None:
        return False

    window = timedelta(
        hours=CORRELATION_WINDOW_HOURS
    )

    return abs(
        timestamp_a - timestamp_b
    ) <= window


def within_correlation_window(event, seed_events):
    """
    Check if the candidate is within the
    configured window of any seed event.
    """

    timestamp = event_timestamp(event)

    if timestamp is None:
        return False

    return any(
        _within_pair_window(event, seed)
        for seed in seed_events
    )


def is_related_event(event, seed_events):
    """
    A candidate is related only if at least
    one seed event shares identifiers and
    is temporally close.

    Evidence origin must also be compatible.
    """

    for seed in seed_events:
        if not compatible_evidence_origin(
            event, seed
        ):
            continue

        if not _within_pair_window(
            event, seed
        ):
            continue

        if shared_attributes(event, seed):
            return True

    return False


# ============================================================
# CANDIDATE EVENT RETRIEVAL
# ============================================================

def _candidate_time_bounds(seed_events):
    timestamps = [
        event_timestamp(event)
        for event in seed_events
    ]

    timestamps = [
        value
        for value in timestamps
        if value is not None
    ]

    if not timestamps:
        return None, None

    window = timedelta(
        hours=CORRELATION_WINDOW_HOURS
    )

    return (
        min(timestamps) - window,
        max(timestamps) + window,
    )


def _candidate_identifiers(seed_events):
    """
    Collect normalized identifiers from seeds.

    Only candidates sharing one of these
    identifiers need to be retrieved.
    """

    values = {
        "source_ip": set(),
        "hostname": set(),
        "username": set(),
    }

    for event in seed_events:
        for attribute in SHARED_ATTRIBUTES:
            value = _normalize_identifier(
                attribute,
                getattr(event, attribute, None),
            )

            if value:
                values[attribute].add(value)

    return values


def collect_related_events(db, seed_events):
    """
    Collect direct case events plus associated
    events within the temporal search window.

    Seed events are preserved first when the
    graph exceeds the node limit.
    """

    if not seed_events:
        return []

    selected = dict(seed_events)

    seeds = list(seed_events.values())

    start, end = _candidate_time_bounds(seeds)

    if start is None or end is None:
        return sorted(
            seeds[:MAX_GRAPH_NODES],
            key=_event_sort_key,
        )

    identifiers = _candidate_identifiers(seeds)

    # Query candidate identifiers directly.
    # Lowercase comparisons support common
    # hostname/username normalization.
    from sqlalchemy import func

    conditions = []

    if identifiers["source_ip"]:
        conditions.append(
            SecurityEvent.source_ip.in_(
                sorted(identifiers["source_ip"])
            )
        )

    if identifiers["hostname"]:
        conditions.append(
            func.lower(
                SecurityEvent.hostname
            ).in_(
                sorted(identifiers["hostname"])
            )
        )

    if identifiers["username"]:
        conditions.append(
            func.lower(
                SecurityEvent.username
            ).in_(
                sorted(identifiers["username"])
            )
        )

    if not conditions:
        return sorted(
            seeds[:MAX_GRAPH_NODES],
            key=_event_sort_key,
        )

    stmt = (
        select(SecurityEvent)
        .where(
            SecurityEvent.timestamp
            >= _db_timestamp(start),
            SecurityEvent.timestamp
            <= _db_timestamp(end),
            or_(*conditions),
        )
        .order_by(
            SecurityEvent.timestamp.desc(),
            SecurityEvent.id.desc(),
        )
        .limit(MAX_CANDIDATES)
    )

    candidates = db.scalars(stmt).all()

    for event in candidates:
        if event.id in selected:
            continue

        if is_related_event(event, seeds):
            selected[event.id] = event

    ordered = sorted(
        selected.values(),
        key=_event_sort_key,
    )

    if len(ordered) <= MAX_GRAPH_NODES:
        return ordered

    seed_ordered = [
        event
        for event in ordered
        if event.id in seed_events
    ]

    related_ordered = [
        event
        for event in ordered
        if event.id not in seed_events
    ]

    remaining = max(
        0,
        MAX_GRAPH_NODES - len(seed_ordered)
    )

    limited = (
        seed_ordered[:MAX_GRAPH_NODES]
        + related_ordered[:remaining]
    )

    return sorted(
        limited,
        key=_event_sort_key,
    )


# ============================================================
# GRAPH EDGE GENERATION
# ============================================================

def build_edges(events):
    """
    Generate time-respecting associations.

    Edges:
    - Require shared identifiers
    - Require temporal proximity
    - Require compatible evidence origin
    - Are never labeled causal
    """

    ordered = sorted(
        events,
        key=_event_sort_key,
    )

    edges = []
    seen = set()

    for index, event_a in enumerate(ordered):
        for event_b in ordered[index + 1:]:
            if not compatible_evidence_origin(
                event_a, event_b
            ):
                continue

            if not _within_pair_window(
                event_a, event_b
            ):
                continue

            shared = shared_attributes(
                event_a, event_b
            )

            if not shared:
                continue

            edge_key = (
                event_a.id,
                event_b.id,
            )

            if edge_key in seen:
                continue

            seen.add(edge_key)

            timestamp_a = event_timestamp(event_a)
            timestamp_b = event_timestamp(event_b)

            gap_minutes = round(
                abs(
                    (
                        timestamp_b - timestamp_a
                    ).total_seconds()
                ) / 60,
                2,
            )

            edges.append({
                "source": event_a.id,
                "target": event_b.id,
                "reason": (
                    "Shared "
                    + ", ".join(shared)
                    + " within correlation window"
                ),
                "shared_attributes": shared,
                "confidence": correlation_confidence(
                    shared
                ),
                "time_gap_minutes": gap_minutes,
                "inferred": True,
                "causal": False,
                "relationship": (
                    "temporal_identifier_association"
                ),
            })

            if len(edges) >= MAX_GRAPH_EDGES:
                return edges

    return edges


# ============================================================
# ATTACK CHAIN RECONSTRUCTION
# ============================================================

def build_chain(case_id: str):
    """
    Reconstruct an evidence-grounded
    investigation graph.

    Returns None when the case does not exist.

    Compatible with:
        GET /api/cases/{case_id}/chain
    """

    case_id = str(case_id or "").strip()

    if not case_id:
        raise ValueError(
            "A valid investigation case ID is required."
        )

    init_db()

    with db_session() as db:
        case = db.get(
            InvestigationCase,
            case_id,
        )

        if case is None:
            return None

        alerts, seed_events = get_case_evidence(
            db,
            case_id,
        )

        seed_ids = set(seed_events.keys())

        ordered_events = collect_related_events(
            db,
            seed_events,
        )

        nodes = [
            serialize_event(
                event, seed_ids
            )
            for event in ordered_events
        ]

        edges = build_edges(
            ordered_events
        )

        case_evidence_records = db.scalars(
            select(CaseEvidenceRecord)
            .where(CaseEvidenceRecord.case_id == case_id)
            .order_by(
                CaseEvidenceRecord.observed_at.asc(),
                CaseEvidenceRecord.id.asc(),
            )
            .limit(500)
        ).all()
        case_evidence = [
            record.to_dict()
            for record in case_evidence_records
        ]
        alert_records = [
            alert.to_dict()
            for alert in alerts
        ]
        case_data = case.to_dict()
        case_metadata = (
            case.case_metadata
            if isinstance(case.case_metadata, dict)
            else {}
        )
        legacy_case = case_metadata.get("_case_engine", {})
        legacy_fields = (
            legacy_case.get("fields", {})
            if isinstance(legacy_case, dict)
            else {}
        )
        stored_relationship_graph = (
            legacy_fields.get("relationship_graph")
            or case_metadata.get("relationship_graph")
        )

        timeline = []
        legacy_timeline = legacy_fields.get("timeline", [])
        if isinstance(legacy_timeline, list):
            for item in legacy_timeline:
                if isinstance(item, dict):
                    timeline.append({
                        "id": item.get("event_id"),
                        "timestamp": item.get("timestamp"),
                        "record_type": "case_timeline",
                        "source": "case_engine",
                        "event_type": item.get("event"),
                        "details": item,
                        "timestamp_basis": "recorded",
                    })

        for node in nodes:
            event = node.get("evidence")
            if not isinstance(event, dict):
                continue
            timeline.append({
                "id": event.get("id"),
                "timestamp": node.get("timestamp"),
                "record_type": "security_event",
                "source": event.get("source"),
                "event_type": event.get("event_type"),
                "details": event,
                "is_seed": node.get("is_seed", False),
                "timestamp_basis": (
                    "source"
                    if event.get("source_timestamp")
                    else "recorded"
                ),
            })

        for alert in alert_records:
            timeline.append({
                "id": alert.get("id"),
                "timestamp": alert.get("created_at"),
                "record_type": "security_alert",
                "source": alert.get("rule_id"),
                "event_type": alert.get("title"),
                "details": alert,
                "timestamp_basis": "recorded",
            })

        osint_results = []
        for record in case_evidence:
            value = record.get("value")
            if not isinstance(value, dict):
                continue
            finding = {
                key: value[key]
                for key in (
                    "osint",
                    "domain",
                    "ssl",
                    "threat_intelligence",
                )
                if key in value
            }
            if finding:
                osint_results.append({
                    "evidence_id": record.get("id"),
                    "source": record.get("source"),
                    "results": finding,
                })

            timeline.append({
                "id": record.get("id"),
                "timestamp": (
                    record.get("original_timestamp")
                    or record.get("observed_at")
                ),
                "record_type": "case_evidence",
                "source": record.get("source"),
                "event_type": record.get("evidence_type"),
                "details": record,
                "timestamp_basis": (
                    "source"
                    if record.get("original_timestamp")
                    else "observed"
                ),
            })

        timeline.sort(
            key=lambda item: (
                utc_datetime(item.get("timestamp"))
                or datetime.max.replace(tzinfo=timezone.utc),
                str(item.get("id") or ""),
            )
        )

        techniques = []
        seen_techniques = set()

        for node in nodes:
            technique = node.get(
                "mitre_technique"
            )

            if (
                technique
                and technique not in seen_techniques
            ):
                seen_techniques.add(technique)

                techniques.append({
                    "technique": technique,
                    "tactic": node.get(
                        "mitre_tactic"
                    ),
                    "status": (
                        "investigation_hypothesis"
                    ),
                    "source_record_id": node.get("id"),
                })

        for alert in alert_records:
            technique = alert.get("mitre_technique")
            if technique and technique not in seen_techniques:
                seen_techniques.add(technique)
                techniques.append({
                    "technique": technique,
                    "tactic": alert.get("mitre_tactic"),
                    "status": "detection_rule_mapping",
                    "source_record_id": alert.get("id"),
                })

        visible_seed_count = sum(
            1
            for node in nodes
            if node["is_seed"]
        )

        related_count = (
            len(nodes) - visible_seed_count
        )

        synthetic_count = sum(
            1
            for node in nodes
            if node["synthetic"]
        )
        missing_context = []
        if not alert_records:
            missing_context.append(
                "No security alerts are associated with this case."
            )
        if not nodes:
            missing_context.append(
                "No associated or correlated security events are available."
            )
        if not case_evidence:
            missing_context.append(
                "No case evidence records are persisted."
            )
        if not osint_results:
            missing_context.append(
                "No persisted OSINT results are available."
            )

        return {
            "case_id": case_id,
            "case": case_data,
            "alerts": alert_records,
            "case_evidence": case_evidence,
            "timeline": timeline[:1000],
            "osint_results": osint_results,
            "mitre_mappings": techniques,
            "relationships": {
                "event_correlations": edges,
                "stored_relationship_graph": stored_relationship_graph,
            },
            "evidence_references": (
                [node["id"] for node in nodes if node.get("id")]
                + [alert["id"] for alert in alert_records if alert.get("id")]
                + [
                    record["id"]
                    for record in case_evidence
                    if record.get("id")
                ]
            ),
            "missing_context": missing_context,

            "summary": {
                "seed_events": visible_seed_count,
                "related_events": related_count,
                "total_events": len(nodes),
                "total_edges": len(edges),
                "associated_alerts": len(alerts),
                "case_evidence_records": len(case_evidence),
                "mitre_techniques": len(techniques),
                "synthetic_events": synthetic_count,
                "truncated": (
                    len(seed_events)
                    > MAX_GRAPH_NODES
                ),
            },

            "nodes": nodes,
            "edges": edges,
            "techniques": techniques,

            "method": (
                "Attribute-based temporal association"
            ),

            "engine_version": ENGINE_VERSION,

            "correlation_window_hours": (
                CORRELATION_WINDOW_HOURS
            ),

            "limits": {
                "max_candidates": MAX_CANDIDATES,
                "max_nodes": MAX_GRAPH_NODES,
                "max_edges": MAX_GRAPH_EDGES,
            },

            "caution": (
                "Graph connections are investigative "
                "hypotheses based on shared identifiers "
                "and temporal proximity. They do not "
                "establish attacker identity, incident "
                "membership or causal attack chains."
            ),
        }


# ============================================================
# CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine": "attack_chain_correlation",
        "version": ENGINE_VERSION,
        "features": [
            "Direct case evidence retrieval",
            "Temporal correlation",
            "Shared identifier analysis",
            "Synthetic evidence separation",
            "Seed event prioritization",
            "Bounded graph generation",
            "ATT&CK hypothesis mapping",
            "Evidence-based edge explanations",
            "Duplicate prevention",
            "Correlation confidence labels",
        ],
        "limits": {
            "max_candidates": MAX_CANDIDATES,
            "max_graph_nodes": MAX_GRAPH_NODES,
            "max_graph_edges": MAX_GRAPH_EDGES,
            "correlation_window_hours": (
                CORRELATION_WINDOW_HOURS
            ),
        },
        "causal_inference": False,
        "trained_ml_used": False,
        "external_scanning": False,
    }


# ============================================================
# END OF FILE
# ============================================================
