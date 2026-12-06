
"""
CyberLab AI - Mini-SIEM Engine
Version 2.2.0

File: backend/services/siem_engine.py

Evidence-preserving defensive security monitoring.

Features:
- Security event ingestion
- Event normalization and validation
- Rule-based detection
- MITRE ATT&CK mapping
- Repeated authentication failure correlation
- Correlation alert deduplication
- Alert and investigation case generation
- Exact case IDs returned from ingestion
- Event hunting and filtering
- Dashboard statistics
- Synthetic demonstration events
- Evidence-preserving investigation records

All demo data is synthetic.

No real host, network or system actions
are performed by this service.
"""

from __future__ import annotations

import logging
import json

from contextlib import nullcontext
from datetime import datetime, timedelta, timezone

from sqlalchemy import (
    select,
    func,
    or_,
)

from ..database import db_session, init_db
from ..models.event import SecurityEvent
from ..models.incident import (
    CaseTimelineEntry,
    SecurityAlert,
    InvestigationCase,
    case_timeline_record_id,
)
from ..models.advanced import AuditEntry
from .phishing_alert_policy import POLICY_ID, decide_phishing_alert


logger = logging.getLogger(__name__)

ENGINE_VERSION = "2.2.0"


# ============================================================
# CONSTANTS
# ============================================================

ALLOWED_SEVERITIES = {
    "info",
    "low",
    "medium",
    "high",
    "critical",
}

AUTH_EVENT_TYPES = {
    "login_failed",
    "auth_failure",
}

CORRELATION_WINDOW_MINUTES = 10

AUTH_FAILURE_THRESHOLD = 5


# ============================================================
# DETECTION RULES
# ============================================================

RULES = [
    {
        "id": "AUTH-001",
        "name": "Repeated failed logins",
        "technique": "T1110",
        "tactic": "Credential Access",
    },
    {
        "id": "AUTH-002",
        "name": "Suspicious login",
        "technique": "T1078",
        "tactic": "Defense Evasion",
    },
    {
        "id": "PHISH-001",
        "name": "Phishing indicator",
        "technique": "T1566",
        "tactic": "Initial Access",
    },
    {
        "id": POLICY_ID,
        "name": "Corroborated phishing analysis",
        "technique": "T1566",
        "tactic": "Initial Access",
    },
    {
        "id": "ENDPOINT-001",
        "name": "Suspicious endpoint activity",
        "technique": "T1059",
        "tactic": "Execution",
    },
    {
        "id": "DATA-001",
        "name": "Possible data exfiltration",
        "technique": "T1041",
        "tactic": "Exfiltration",
    },
]


# ============================================================
# EVENT NORMALIZATION
# ============================================================

def normalize_event(data: dict) -> dict:
    """
    Validate and normalize incoming event data.

    Does not fabricate evidence.
    """

    if not isinstance(data, dict):
        raise ValueError(
            "Security event must be a dictionary."
        )

    source = str(
        data.get("source") or ""
    ).strip()

    event_type = str(
        data.get("event_type") or ""
    ).strip().lower()

    if not 2 <= len(source) <= 100:
        raise ValueError(
            "Event source must contain 2-100 characters."
        )

    if not 2 <= len(event_type) <= 100:
        raise ValueError(
            "Event type must contain 2-100 characters."
        )

    severity = str(
        data.get("severity") or "info"
    ).strip().lower()

    if severity not in ALLOWED_SEVERITIES:
        raise ValueError(
            "Invalid event severity."
        )

    raw_score = data.get(
        "risk_score",
        0,
    )

    if isinstance(raw_score, bool):
        raise ValueError(
            "Risk score must be an integer."
        )

    try:
        risk_score = int(raw_score)

    except (
        ValueError,
        TypeError,
        OverflowError,
    ):

        raise ValueError(
            "Risk score must be an integer."
        )

    if not 0 <= risk_score <= 100:
        raise ValueError(
            "Risk score must be between 0 and 100."
        )

    payload = data.get(
        "raw_payload"
    )

    if payload is None:
        payload = {}

    if not isinstance(payload, dict):
        raise ValueError(
            "raw_payload must be a dictionary."
        )

    source_metadata = data.get("source_metadata")
    if source_metadata is None:
        source_metadata = {}
    if not isinstance(source_metadata, dict):
        raise ValueError(
            "source_metadata must be a dictionary."
        )

    source_timestamp = data.get("timestamp")
    if source_timestamp is not None:
        if isinstance(source_timestamp, datetime):
            parsed_timestamp = source_timestamp
        else:
            try:
                parsed_timestamp = datetime.fromisoformat(
                    str(source_timestamp).replace("Z", "+00:00")
                )
            except (TypeError, ValueError, OverflowError) as exc:
                raise ValueError(
                    "timestamp must be a valid ISO-8601 datetime."
                ) from exc
        if parsed_timestamp.tzinfo is None:
            parsed_timestamp = parsed_timestamp.replace(
                tzinfo=timezone.utc
            )
        else:
            parsed_timestamp = parsed_timestamp.astimezone(
                timezone.utc
            )
    else:
        parsed_timestamp = None

    linked_case_id = data.get("case_id")
    if linked_case_id is not None:
        if (
            not isinstance(linked_case_id, str)
            or not linked_case_id.strip()
            or len(linked_case_id.strip()) > 36
        ):
            raise ValueError(
                "case_id must be a non-empty case identifier."
            )
        linked_case_id = linked_case_id.strip()

    def optional_text(
        name: str,
        maximum: int,
    ):

        value = data.get(name)

        if value is None:
            return None

        value = str(value).strip()

        if len(value) > maximum:
            raise ValueError(
                f"{name} exceeds {maximum} characters."
            )

        return value or None

    return {
        "source": source,
        "event_type": event_type,
        "timestamp": parsed_timestamp,
        "case_id": linked_case_id,
        "severity": severity,
        "source_ip": optional_text(
            "source_ip",
            45,
        ),
        "destination_ip": optional_text(
            "destination_ip",
            45,
        ),
        "username": optional_text(
            "username",
            150,
        ),
        "hostname": optional_text(
            "hostname",
            255,
        ),
        "description": optional_text(
            "description",
            2000,
        ),
        "raw_payload": payload,
        "source_metadata": source_metadata,
        "risk_score": risk_score,
    }


# ============================================================
# DETECTION MAPPING
# ============================================================

DETECTION_MAPPING = {

    "suspicious_login": (
        "AUTH-002",
        "Suspicious login",
        "high",
        80,
        "Defense Evasion",
        "T1078",
    ),

    "impossible_travel": (
        "AUTH-002",
        "Suspicious login",
        "high",
        80,
        "Defense Evasion",
        "T1078",
    ),

    "phishing_click": (
        "PHISH-001",
        "Phishing indicator",
        "high",
        85,
        "Initial Access",
        "T1566",
    ),

    "phishing_email": (
        "PHISH-001",
        "Phishing indicator",
        "high",
        85,
        "Initial Access",
        "T1566",
    ),

    "suspicious_process": (
        "ENDPOINT-001",
        "Suspicious endpoint activity",
        "high",
        75,
        "Execution",
        "T1059",
    ),

    "malicious_script": (
        "ENDPOINT-001",
        "Suspicious endpoint activity",
        "high",
        75,
        "Execution",
        "T1059",
    ),

    "data_exfiltration": (
        "DATA-001",
        "Possible data exfiltration",
        "critical",
        85,
        "Exfiltration",
        "T1041",
    ),

    "large_outbound_transfer": (
        "DATA-001",
        "Possible data exfiltration",
        "critical",
        85,
        "Exfiltration",
        "T1041",
    ),
}


# ============================================================
# RULE MATCHING
# ============================================================

def match_rules(event_type: str) -> list:
    """
    Return configured detection rules
    matching the event type.
    """

    detection = DETECTION_MAPPING.get(
        str(event_type).strip().lower()
    )

    return (
        [detection]
        if detection
        else []
    )


# ============================================================
# AUTHENTICATION CORRELATION
# ============================================================

def check_failed_logins(
    db,
    event,
):
    """
    Detect repeated authentication failures.

    Detection condition:
        - At least five failures
        - Within ten minutes
        - Matching source IP and/or username

    Avoids repeatedly generating the same
    correlation alert within the window.

    Evidence remains stored in the database.
    """

    if event.event_type not in AUTH_EVENT_TYPES:
        return None

    if not event.source_ip and not event.username:
        return None

    cutoff = (
        datetime.now(timezone.utc)
        - timedelta(
            minutes=CORRELATION_WINDOW_MINUTES
        )
    )

    conditions = [
        SecurityEvent.event_type.in_(
            list(AUTH_EVENT_TYPES)
        ),
        SecurityEvent.timestamp >= cutoff,
    ]

    # Match source IP when available.
    if event.source_ip:

        conditions.append(
            SecurityEvent.source_ip
            == event.source_ip
        )

    else:

        conditions.append(
            SecurityEvent.source_ip.is_(None)
        )

    # Match username when available.
    if event.username:

        conditions.append(
            SecurityEvent.username
            == event.username
        )

    else:

        conditions.append(
            SecurityEvent.username.is_(None)
        )

    count = db.scalar(
        select(func.count())
        .select_from(SecurityEvent)
        .where(*conditions)
    ) or 0

    # Detection threshold.
    if count < AUTH_FAILURE_THRESHOLD:
        return None

    # --------------------------------------------------------
    # Correlation alert deduplication
    # --------------------------------------------------------

    recent_alerts = db.scalars(
        select(SecurityAlert)
        .where(
            SecurityAlert.rule_id == "AUTH-001",
            SecurityAlert.created_at >= cutoff,
        )
        .order_by(
            SecurityAlert.created_at.desc()
        )
    ).all()

    for existing_alert in recent_alerts:

        evidence = (
            existing_alert.evidence
            or {}
        )

        if not isinstance(evidence, dict):
            continue

        same_ip = (
            evidence.get("source_ip")
            == event.source_ip
        )

        same_username = (
            evidence.get("username")
            == event.username
        )

        if same_ip and same_username:

            # Existing matching correlation alert
            # already exists within the window.
            return None

    return (
        "AUTH-001",
        "Repeated failed logins",
        "high",
        90,
        "Credential Access",
        "T1110",
    )


# ============================================================
# ALERT AND CASE CREATION
# ============================================================

def create_alert_and_case(
    db,
    event,
    detection,
    case_id=None,
):
    """
    Persist a detection alert and investigation case.

    Returns exact persisted case and alert IDs.
    """

    (
        rule_id,
        title,
        severity,
        confidence,
        tactic,
        technique,
    ) = detection[:6]
    detection_details = (
        detection[6]
        if len(detection) > 6 and isinstance(detection[6], dict)
        else {}
    )

    analysis_reference = (
        detection_details.get("analysis_reference")
        or event.raw_payload.get("analysis_evidence_id")
        or event.raw_payload.get("analysis_reference")
        or (event.source_metadata or {}).get("analysis_reference")
    )
    candidates = db.scalars(
        select(SecurityAlert).where(
            SecurityAlert.rule_id == rule_id,
            or_(
                SecurityAlert.event_id == event.id,
                SecurityAlert.case_id == case_id
                if case_id
                else SecurityAlert.event_id == event.id,
            ),
        )
    ).all()
    for existing in candidates:
        existing_evidence = (
            existing.evidence
            if isinstance(existing.evidence, dict)
            else {}
        )
        same_event = existing.event_id == event.id
        same_analysis = (
            analysis_reference
            and existing_evidence.get("analysis_reference")
            == analysis_reference
        )
        if same_event or same_analysis:
            existing_result = existing.to_dict()
            existing_result["case_id"] = existing.case_id
            existing_result["event_id"] = existing.event_id
            existing_result["deduplicated"] = True
            return existing_result

    case = (
        db.get(InvestigationCase, case_id)
        if case_id
        else None
    )
    if case is None:
        case = InvestigationCase(
            title=title,
            severity=severity,
            case_type="SIEM Alert",
            description=(
                f"Detection rule {rule_id}"
            ),
            case_metadata={
                "source_event_id": event.id,
                "detection_rule": rule_id,
                "evidence_origin": (
                    "synthetic_training"
                    if (
                        event.raw_payload
                        and event.raw_payload.get(
                            "simulation"
                        )
                    )
                    else "ingested_event"
                ),
            },
        )

        db.add(case)

        db.flush()

    payload = event.raw_payload if isinstance(event.raw_payload, dict) else {}
    synthetic = (
        payload.get("simulation") is True
        or payload.get("demo") is True
        or payload.get("evidence_origin") == "synthetic_training"
    )
    source_category = (
        "synthetic_simulation"
        if synthetic
        else "analysis_derived"
        if payload.get("evidence_origin") == "derived_phishing_analysis"
        else "ingested_event"
    )
    detection_reason = detection_details.get("detection_reason") or (
        f"Event type {event.event_type} matched detection rule {rule_id}."
    )
    detection_provenance = {
        "source_category": source_category,
        "is_synthetic": synthetic,
        "is_simulated": payload.get("simulation") is True,
        "is_analysis_derived": source_category == "analysis_derived",
        "event_source": event.source,
        "detection_reason": detection_reason,
        "rule_reference": rule_id,
        "analysis_reference": analysis_reference,
        "alert_decision": detection_details.get("alert_decision"),
        "original_event_timestamp": (
            event.source_timestamp.isoformat()
            if event.source_timestamp is not None
            else None
        ),
        "recorded_at": (
            event.ingested_at.isoformat()
            if event.ingested_at is not None
            else None
        ),
        "risk_score_semantics": (
            "Hybrid investigation score; not model probability or alert severity."
        ),
        "confidence_semantics": (
            "Not scored by this policy; the compatibility confidence field is zero."
            if rule_id == POLICY_ID
            else None
        ),
    }

    alert = SecurityAlert(
        event_id=event.id,
        case_id=case.id,
        rule_id=rule_id,
        title=title,
        description=event.description,
        severity=severity,
        confidence=confidence,
        mitre_tactic=tactic,
        mitre_technique=technique,
        detection_source=(
            str(event.source).strip().lower()
            if event.source
            else "rule"
        ),
        evidence={
            "event_id": event.id,
            "event_type": event.event_type,
            "rule_id": rule_id,
            "source_ip": event.source_ip,
            "username": event.username,
            "hostname": event.hostname,
            "description": event.description,
            "risk_score": event.risk_score,
            "analysis_reference": analysis_reference,
            "detection_reason": detection_reason,
            "detection_provenance": detection_provenance,
        },
    )

    db.add(alert)

    db.flush()

    result = alert.to_dict()

    result["case_id"] = case.id

    result["event_id"] = event.id

    return result


def _record_case_timeline(
    db,
    *,
    case_id,
    source_type,
    source_id,
    original_timestamp,
    recorded_at,
    activity_type,
    description,
    event_id=None,
    alert_id=None,
    provenance=None,
):
    if not case_id or db.get(InvestigationCase, case_id) is None:
        return

    record_id = case_timeline_record_id(
        case_id,
        f"{source_type}:{source_id}",
    )
    if db.get(CaseTimelineEntry, record_id) is not None:
        return

    db.add(
        CaseTimelineEntry(
            id=record_id,
            case_id=case_id,
            event_id=event_id,
            alert_id=alert_id,
            source_record_id=str(source_id)[:200],
            original_timestamp=(
                original_timestamp.isoformat()
                if original_timestamp is not None
                else None
            ),
            recorded_at=recorded_at,
            activity_type=activity_type,
            description=description,
            provenance=provenance or {},
        )
    )


# ============================================================
# 1. INGEST SECURITY EVENT
# ============================================================

def ingest(data: dict, db=None) -> dict:
    """
    Store an event, run detections,
    and return exact investigation IDs.

    Response:
        event
        alerts
        alert_count
        event_id
        case_id
        case_ids
        case_count
    """

    init_db()

    normalized = normalize_event(data)
    alert_decision = None
    if normalized["event_type"] == "phishing_detected":
        alert_decision = decide_phishing_alert(
            event_source=normalized["source"],
            raw_payload=normalized["raw_payload"],
        )
        normalized["raw_payload"] = {
            **normalized["raw_payload"],
            "alert_decision": alert_decision,
        }

    transaction = db_session() if db is None else nullcontext(db)
    with transaction as db:

        if normalized["case_id"] and db.get(
            InvestigationCase,
            normalized["case_id"],
        ) is None:
            raise ValueError(
                "The requested case_id does not exist."
            )

        received_at = datetime.now(timezone.utc)
        event = SecurityEvent(
            timestamp=normalized["timestamp"] or received_at,
            source_timestamp=normalized["timestamp"],
            ingested_at=received_at,
            case_id=normalized["case_id"],
            source=normalized["source"],
            source_metadata=normalized["source_metadata"],
            event_type=normalized["event_type"],
            severity=normalized["severity"],
            source_ip=normalized["source_ip"],
            destination_ip=normalized["destination_ip"],
            username=normalized["username"],
            hostname=normalized["hostname"],
            description=normalized["description"],
            raw_payload=normalized["raw_payload"],
            risk_score=normalized["risk_score"],
        )

        db.add(event)

        db.flush()

        # ----------------------------------------------------
        # Static detection rules
        # ----------------------------------------------------

        detections = match_rules(
            event.event_type
        )
        if alert_decision and alert_decision["should_alert"]:
            detections.append((
                POLICY_ID,
                "Phishing analysis requires analyst review",
                alert_decision["severity"],
                0,
                "Initial Access",
                "T1566",
                {
                    "analysis_reference": (
                        event.raw_payload.get("analysis_evidence_id")
                    ),
                    "detection_reason": alert_decision["reason"],
                    "alert_decision": alert_decision,
                },
            ))

        # ----------------------------------------------------
        # Authentication correlation
        # ----------------------------------------------------

        auth_detection = check_failed_logins(
            db,
            event,
        )

        if auth_detection:
            detections.append(
                auth_detection
            )

        # ----------------------------------------------------
        # Create alerts and investigation cases
        # ----------------------------------------------------

        generated_alerts = []

        generated_case_ids = []

        for detection in detections:

            alert = create_alert_and_case(
                db,
                event,
                detection,
                case_id=normalized["case_id"],
            )

            generated_alerts.append(
                alert
            )

            if alert.get("case_id") and alert["case_id"] not in generated_case_ids:

                generated_case_ids.append(
                    alert["case_id"]
                )

        if len(generated_case_ids) == 1:
            event.case_id = generated_case_ids[0]

        if event.case_id:
            _record_case_timeline(
                db,
                case_id=event.case_id,
                source_type="security_event",
                source_id=event.id,
                original_timestamp=event.source_timestamp,
                recorded_at=event.ingested_at,
                activity_type="security_event",
                description=event.description or event.event_type,
                event_id=event.id,
                provenance={
                    "origin": "security_event",
                    "source": event.source,
                    "source_metadata": event.source_metadata or {},
                    "source_timestamp_available": (
                        event.source_timestamp is not None
                    ),
                },
            )

        for alert_data in generated_alerts:
            alert = db.get(SecurityAlert, alert_data["id"])
            if alert is None:
                continue
            _record_case_timeline(
                db,
                case_id=alert.case_id,
                source_type="security_alert",
                source_id=alert.id,
                original_timestamp=alert.created_at,
                recorded_at=alert.created_at,
                activity_type="security_alert",
                description=alert.title,
                event_id=alert.event_id,
                alert_id=alert.id,
                provenance={
                    "origin": "security_alert",
                    "rule_id": alert.rule_id,
                    "severity": alert.severity,
                },
            )

        event_data = event.to_dict()

        alerts_created = sum(
            1
            for alert in generated_alerts
            if not alert.get("deduplicated")
        )
        result = {
            "event": event_data,
            "alerts": generated_alerts,
            "alert_count": alerts_created,
            "alerts_created_count": alerts_created,
            "alerts_returned_count": len(generated_alerts),
            "event_id": event.id,
            "case_id": (
                generated_case_ids[0]
                if generated_case_ids
                else event.case_id
            ),
            "case_ids": generated_case_ids,
            "case_count": len(
                generated_case_ids
            ),
            "alert_decision": alert_decision,
        }

        logger.info(
            "SIEM event %s processed: "
            "%s alert(s), %s case(s)",
            event.id,
            len(generated_alerts),
            len(generated_case_ids),
        )

        return result


# ============================================================
# 2. LIST AND SEARCH SECURITY EVENTS
# ============================================================

def events(
    limit=100,
    event_type=None,
    source_ip=None,
    q=None,
):
    """
    Search stored events by:

    - Description
    - Event type
    - Source
    - Source IP
    - Destination IP
    - Username
    - Hostname
    """

    init_db()

    limit = max(
        1,
        min(
            500,
            int(limit),
        ),
    )

    with db_session() as db:

        stmt = select(
            SecurityEvent
        )

        if event_type:

            stmt = stmt.where(
                SecurityEvent.event_type
                == event_type
            )

        if source_ip:

            stmt = stmt.where(
                SecurityEvent.source_ip
                == source_ip
            )

        if q and str(q).strip():

            search = (
                f"%{str(q).strip()}%"
            )

            stmt = stmt.where(
                or_(
                    SecurityEvent.description.ilike(search),
                    SecurityEvent.event_type.ilike(search),
                    SecurityEvent.source.ilike(search),
                    SecurityEvent.source_ip.ilike(search),
                    SecurityEvent.destination_ip.ilike(search),
                    SecurityEvent.username.ilike(search),
                    SecurityEvent.hostname.ilike(search),
                )
            )

        stmt = (
            stmt
            .order_by(
                SecurityEvent.timestamp.desc()
            )
            .limit(limit)
        )

        records = db.scalars(
            stmt
        ).all()

        return [
            record.to_dict()
            for record in records
        ]


# ============================================================
# 3. SECURITY ALERTS
# ============================================================

def alerts(limit=100):
    """
    Return latest persisted alerts.
    """

    init_db()

    limit = max(
        1,
        min(
            500,
            int(limit),
        ),
    )

    with db_session() as db:

        stmt = (
            select(SecurityAlert)
            .order_by(
                SecurityAlert.created_at.desc()
            )
            .limit(limit)
        )

        records = db.scalars(
            stmt
        ).all()

        return [
            alert.to_dict()
            for alert in records
        ]


ALERT_STATUSES = {
    "new",
    "acknowledged",
    "under_investigation",
    "escalated",
    "resolved",
}


def _normalize_alert_status(value):
    status = str(value or "").strip().lower().replace(" ", "_").replace("-", "_")
    aliases = {
        "open": "new",
        "investigating": "under_investigation",
        "under investigation": "under_investigation",
        "closed": "resolved",
    }
    status = aliases.get(status, status)
    if status not in ALERT_STATUSES:
        raise ValueError(
            "Invalid alert status. Allowed statuses: "
            "new, acknowledged, under_investigation, escalated, resolved."
        )
    return status


def _alert_detail(db, alert):
    data = alert.to_dict()
    event = db.get(SecurityEvent, alert.event_id) if alert.event_id else None
    case = db.get(InvestigationCase, alert.case_id) if alert.case_id else None
    data.update({
        "event": event.to_dict() if event else None,
        "case": {
            "id": case.id,
            "title": case.title,
            "status": case.status,
            "severity": case.severity,
        } if case else None,
        "triage_history": (
            alert.triage_history
            if isinstance(alert.triage_history, list)
            else []
        ),
    })
    return data


def list_alerts(
    *,
    limit=100,
    status=None,
    severity=None,
    detection_source=None,
    case_id=None,
    event_id=None,
    created_from=None,
    created_to=None,
):
    init_db()
    limit = max(1, min(500, int(limit)))
    with db_session() as db:
        stmt = select(SecurityAlert)
        if status:
            stmt = stmt.where(
                SecurityAlert.status == _normalize_alert_status(status)
            )
        if severity:
            normalized_severity = str(severity).strip().lower()
            if not normalized_severity:
                raise ValueError("Severity is required.")
            stmt = stmt.where(SecurityAlert.severity == normalized_severity)
        if detection_source:
            stmt = stmt.where(
                SecurityAlert.detection_source
                == str(detection_source).strip().lower()
            )
        if case_id:
            stmt = stmt.where(SecurityAlert.case_id == str(case_id).strip())
        if event_id:
            stmt = stmt.where(SecurityAlert.event_id == str(event_id).strip())
        if created_from:
            stmt = stmt.where(
                SecurityAlert.created_at
                >= datetime.fromisoformat(str(created_from).replace("Z", "+00:00"))
            )
        if created_to:
            stmt = stmt.where(
                SecurityAlert.created_at
                <= datetime.fromisoformat(str(created_to).replace("Z", "+00:00"))
            )
        stmt = stmt.order_by(SecurityAlert.created_at.desc()).limit(limit)
        records = db.scalars(stmt).all()
        return [_alert_detail(db, record) for record in records]


def get_alert(alert_id):
    init_db()
    with db_session() as db:
        alert = db.get(SecurityAlert, str(alert_id).strip())
        return _alert_detail(db, alert) if alert else None


def find_phishing_analysis_by_idempotency_key(key):
    key = str(key or "").strip()
    if not key:
        return None

    init_db()
    with db_session() as db:
        stmt = (
            select(SecurityEvent)
            .where(
                SecurityEvent.source == "phishing_analysis",
                SecurityEvent.event_type == "phishing_detected",
                SecurityEvent.source_metadata[
                    "idempotency_key"
                ].as_string() == key,
            )
            .order_by(SecurityEvent.ingested_at.desc())
            .limit(1)
        )
        event = db.scalars(stmt).first()
        return event.to_dict() if event is not None else None


def _append_alert_history(db, alert, action, actor, details=None):
    history = alert.triage_history if isinstance(alert.triage_history, list) else []
    timestamp = datetime.now(timezone.utc)
    history = history + [{
        "action": action,
        "timestamp": timestamp.isoformat(),
        "actor": actor,
        "details": details or {},
    }]
    alert.triage_history = history
    alert.updated_at = timestamp
    db.add(AuditEntry(
        actor=actor[:100],
        action=f"alert_{action}",
        details={
            "alert_id": alert.id,
            "event_id": alert.event_id,
            "case_id": alert.case_id,
            **(details or {}),
        },
    ))


def acknowledge_alert(alert_id, actor="system-unverified"):
    init_db()
    with db_session() as db:
        alert = db.get(SecurityAlert, str(alert_id).strip())
        if alert is None:
            raise LookupError("Alert not found.")
        if alert.status == "resolved":
            raise ValueError("A resolved alert cannot be acknowledged.")
        if alert.status == "acknowledged":
            raise ValueError("Alert is already acknowledged.")
        alert.status = "acknowledged"
        alert.acknowledged_at = datetime.now(timezone.utc)
        _append_alert_history(db, alert, "acknowledged", actor)
        return _alert_detail(db, alert)


def assign_alert(alert_id, assignee, actor="system-unverified"):
    init_db()
    assignee = str(assignee or "").strip()
    if not assignee:
        raise ValueError("A non-empty assignment label is required.")
    if len(assignee) > 150:
        raise ValueError("Assignment label exceeds 150 characters.")
    with db_session() as db:
        alert = db.get(SecurityAlert, str(alert_id).strip())
        if alert is None:
            raise LookupError("Alert not found.")
        if alert.status == "resolved":
            raise ValueError("A resolved alert cannot be reassigned.")
        previous = alert.assigned_to
        alert.assigned_to = assignee
        alert.status = "under_investigation"
        _append_alert_history(db, alert, "assigned", actor, {
            "previous_assignee": previous,
            "assignee": assignee,
            "authenticated": False,
        })
        return _alert_detail(db, alert)


def escalate_alert(alert_id, reason=None, actor="system-unverified"):
    init_db()
    with db_session() as db:
        alert = db.get(SecurityAlert, str(alert_id).strip())
        if alert is None:
            raise LookupError("Alert not found.")
        if alert.status == "resolved":
            raise ValueError("A resolved alert cannot be escalated.")
        alert.status = "escalated"
        alert.escalated_at = datetime.now(timezone.utc)
        _append_alert_history(db, alert, "escalated", actor, {
            "reason": str(reason or "").strip()[:2000],
        })
        return _alert_detail(db, alert)


def resolve_alert(alert_id, reason, actor="system-unverified"):
    init_db()
    reason = str(reason or "").strip()
    if len(reason) < 3:
        raise ValueError("Resolution reason must contain at least 3 characters.")
    if len(reason) > 2000:
        raise ValueError("Resolution reason exceeds 2000 characters.")
    with db_session() as db:
        alert = db.get(SecurityAlert, str(alert_id).strip())
        if alert is None:
            raise LookupError("Alert not found.")
        if alert.status == "resolved":
            raise ValueError("Alert is already resolved.")
        alert.status = "resolved"
        alert.resolved_at = datetime.now(timezone.utc)
        alert.resolution_reason = reason
        _append_alert_history(db, alert, "resolved", actor, {
            "reason": reason,
        })
        return _alert_detail(db, alert)


def link_alert_to_case(alert_id, case_id, actor="system-unverified"):
    init_db()
    case_id = str(case_id or "").strip()
    if not case_id:
        raise ValueError("case_id is required.")
    with db_session() as db:
        alert = db.get(SecurityAlert, str(alert_id).strip())
        if alert is None:
            raise LookupError("Alert not found.")
        case = db.get(InvestigationCase, case_id)
        if case is None:
            raise LookupError("Case not found.")
        if alert.status == "resolved":
            raise ValueError("A resolved alert cannot be linked to a case.")
        previous = alert.case_id
        if previous == case_id:
            return _alert_detail(db, alert)
        alert.case_id = case_id
        if alert.event_id:
            event = db.get(SecurityEvent, alert.event_id)
            if event is not None:
                event.case_id = case_id
        _append_alert_history(db, alert, "case_linked", actor, {
            "previous_case_id": previous,
            "case_id": case_id,
        })
        _record_case_timeline(
            db,
            case_id=case_id,
            source_type="security_alert",
            source_id=alert.id,
            original_timestamp=alert.created_at,
            recorded_at=datetime.now(timezone.utc),
            activity_type="alert_case_association",
            description=f"Alert {alert.id} linked to case {case_id}",
            event_id=alert.event_id,
            alert_id=alert.id,
            provenance={
                "origin": "analyst_action",
                "actor": actor,
                "authenticated": False,
                "previous_case_id": previous,
            },
        )
        return _alert_detail(db, alert)


def unlink_alert_from_case(alert_id, actor="system-unverified", case_id=None):
    init_db()
    with db_session() as db:
        alert = db.get(SecurityAlert, str(alert_id).strip())
        if alert is None:
            raise LookupError("Alert not found.")
        previous = alert.case_id
        if previous is None:
            return _alert_detail(db, alert)
        if case_id and previous != str(case_id).strip():
            raise ValueError("Alert is not linked to the requested case.")
        alert.case_id = None
        if alert.event_id:
            event = db.get(SecurityEvent, alert.event_id)
            if event is not None and event.case_id == previous:
                event.case_id = None
        _append_alert_history(db, alert, "case_unlinked", actor, {
            "previous_case_id": previous,
        })
        _record_case_timeline(
            db,
            case_id=previous,
            source_type="security_alert",
            source_id=alert.id,
            original_timestamp=alert.created_at,
            recorded_at=datetime.now(timezone.utc),
            activity_type="alert_case_unlinked",
            description=f"Alert {alert.id} unlinked from case {previous}",
            event_id=alert.event_id,
            alert_id=alert.id,
            provenance={
                "origin": "analyst_action",
                "actor": actor,
                "authenticated": False,
            },
        )
        return _alert_detail(db, alert)


def link_event_to_case(event_id, case_id, actor="system-unverified"):
    init_db()
    case_id = str(case_id or "").strip()
    if not case_id:
        raise ValueError("case_id is required.")
    with db_session() as db:
        event = db.get(SecurityEvent, str(event_id).strip())
        if event is None:
            raise LookupError("Event not found.")
        case = db.get(InvestigationCase, case_id)
        if case is None:
            raise LookupError("Case not found.")
        previous = event.case_id
        if previous == case_id:
            return event.to_dict()
        event.case_id = case_id
        _record_case_timeline(
            db,
            case_id=case_id,
            source_type="security_event",
            source_id=event.id,
            original_timestamp=event.source_timestamp,
            recorded_at=datetime.now(timezone.utc),
            activity_type="event_case_association",
            description=f"Event {event.id} linked to case {case_id}",
            event_id=event.id,
            provenance={
                "origin": "analyst_action",
                "actor": actor,
                "authenticated": False,
                "previous_case_id": previous,
            },
        )
        db.flush()
        return event.to_dict()


def unlink_event_from_case(event_id, actor="system-unverified", case_id=None):
    init_db()
    with db_session() as db:
        event = db.get(SecurityEvent, str(event_id).strip())
        if event is None:
            raise LookupError("Event not found.")
        previous = event.case_id
        if previous is None:
            return event.to_dict()
        if case_id and previous != str(case_id).strip():
            raise ValueError("Event is not linked to the requested case.")
        event.case_id = None
        _record_case_timeline(
            db,
            case_id=previous,
            source_type="security_event",
            source_id=event.id,
            original_timestamp=event.source_timestamp,
            recorded_at=datetime.now(timezone.utc),
            activity_type="event_case_unlinked",
            description=f"Event {event.id} unlinked from case {previous}",
            event_id=event.id,
            provenance={
                "origin": "analyst_action",
                "actor": actor,
                "authenticated": False,
            },
        )
        db.flush()
        return event.to_dict()


def create_case_from_alert(alert_id, actor="system-unverified", title=None):
    init_db()
    with db_session() as db:
        alert = db.get(SecurityAlert, str(alert_id).strip())
        if alert is None:
            raise LookupError("Alert not found.")
        if alert.case_id:
            case = db.get(InvestigationCase, alert.case_id)
            if case is not None:
                return _alert_detail(db, alert)
        case_title = str(title or "").strip()[:255]
        if not case_title:
            case_title = f"{alert.title} - {alert.id}"
        case = InvestigationCase(
            title=case_title,
            description=f"Created from security alert {alert.id}",
            severity=alert.severity,
            status="open",
            source="security_alert",
            case_type="security_alert",
            assigned_to=None,
            case_metadata={
                "source_alert_id": alert.id,
                "source_event_id": alert.event_id,
                "created_by": actor,
                "authenticated": False,
            },
            evidence={},
        )
        db.add(case)
        db.flush()
        alert.case_id = case.id
        if alert.event_id:
            event = db.get(SecurityEvent, alert.event_id)
            if event is not None:
                event.case_id = case.id
        _append_alert_history(db, alert, "case_created", actor, {
            "case_id": case.id,
        })
        _record_case_timeline(
            db,
            case_id=case.id,
            source_type="security_alert",
            source_id=alert.id,
            original_timestamp=alert.created_at,
            recorded_at=datetime.now(timezone.utc),
            activity_type="case_created_from_alert",
            description=f"Case created from alert {alert.id}",
            event_id=alert.event_id,
            alert_id=alert.id,
            provenance={
                "origin": "analyst_action",
                "actor": actor,
                "authenticated": False,
            },
        )
        return _alert_detail(db, alert)


# ============================================================
# 4. INVESTIGATION CASES
# ============================================================

def cases(limit=100, status=None, severity=None, assigned_to=None, query=None):
    """
    Return actual persisted investigation cases.
    """

    init_db()

    limit = max(
        1,
        min(
            500,
            int(limit),
        ),
    )

    with db_session() as db:

        stmt = (
            select(InvestigationCase)
            .order_by(
                InvestigationCase.created_at.desc()
            )
            .limit(limit)
        )
        if status:
            stmt = stmt.where(
                InvestigationCase.status
                == str(status).strip().lower()
            )
        if severity:
            stmt = stmt.where(
                InvestigationCase.severity
                == str(severity).strip().lower()
            )
        if assigned_to:
            stmt = stmt.where(
                InvestigationCase.assigned_to
                == str(assigned_to).strip()
            )
        if query:
            needle = f"%{str(query).strip()}%"
            stmt = stmt.where(
                or_(
                    InvestigationCase.id.ilike(needle),
                    InvestigationCase.title.ilike(needle),
                    InvestigationCase.description.ilike(needle),
                    InvestigationCase.case_type.ilike(needle),
                )
            )

        records = db.scalars(
            stmt
        ).all()

        return [
            case.to_dict()
            for case in records
        ]


# ============================================================
# 5. SIEM DASHBOARD STATISTICS
# ============================================================

def stats():
    """
    Return actual database statistics.

    No hardcoded counts.
    """

    init_db()

    with db_session() as db:

        event_count = db.scalar(
            select(func.count())
            .select_from(SecurityEvent)
        ) or 0

        alert_count = db.scalar(
            select(func.count())
            .select_from(SecurityAlert)
        ) or 0

        case_count = db.scalar(
            select(func.count())
            .select_from(InvestigationCase)
        ) or 0

        return {
            "events": event_count,
            "alerts": alert_count,
            "cases": case_count,
        }


# ============================================================
# 6. SYNTHETIC DEMONSTRATION DATA
# ============================================================

def seed_demo():
    """
    Generate a synthetic SIEM training scenario.

    Scenario:
        - Synthetic phishing email
        - Repeated authentication failures
        - Synthetic suspicious endpoint activity
        - Synthetic outbound transfer indicator

    All generated events are explicitly
    identified as synthetic.

    Re-running generates another batch.
    """

    samples = [

        # ----------------------------------------------------
        # Synthetic phishing event
        # ----------------------------------------------------

        {
            "source": "training_mail",
            "event_type": "phishing_email",
            "severity": "high",
            "username": "alex",
            "source_ip": "10.0.0.10",
            "description": (
                "Synthetic suspicious phishing email"
            ),
            "risk_score": 80,
        },

        # ----------------------------------------------------
        # Synthetic authentication failures
        # ----------------------------------------------------

        *[
            {
                "source": "training_auth",
                "event_type": "login_failed",
                "severity": "medium",
                "username": "alex",
                "source_ip": "10.0.0.10",
                "description": (
                    "Synthetic failed login attempt"
                ),
                "risk_score": 45,
            }
            for _ in range(5)
        ],

        # ----------------------------------------------------
        # Synthetic endpoint event
        # ----------------------------------------------------

        {
            "source": "training_endpoint",
            "event_type": "suspicious_process",
            "severity": "high",
            "username": "alex",
            "hostname": "workstation-01",
            "source_ip": "10.0.0.10",
            "description": (
                "Synthetic suspicious script execution"
            ),
            "risk_score": 75,
        },

        # ----------------------------------------------------
        # Synthetic network event
        # ----------------------------------------------------

        {
            "source": "training_network",
            "event_type": "large_outbound_transfer",
            "severity": "critical",
            "hostname": "workstation-01",
            "source_ip": "10.0.0.10",
            "description": (
                "Synthetic outbound data transfer"
            ),
            "risk_score": 90,
        },
    ]

    results = []

    # --------------------------------------------------------
    # Ingest synthetic events
    # --------------------------------------------------------

    for sample in samples:

        sample["raw_payload"] = {
            "simulation": True,
            "demo": True,
            "evidence_origin": (
                "synthetic_training"
            ),
        }

        result = ingest(
            sample
        )

        results.append(
            result
        )

    # --------------------------------------------------------
    # Aggregate generated IDs
    # --------------------------------------------------------

    generated_case_ids = [
        case_id
        for result in results
        for case_id in result.get(
            "case_ids",
            [],
        )
    ]

    generated_event_ids = [
        result.get("event_id")
        for result in results
        if result.get("event_id")
    ]

    total_alerts = sum(
        result.get(
            "alert_count",
            0,
        )
        for result in results
    )

    # --------------------------------------------------------
    # Return scenario report
    # --------------------------------------------------------

    return {
        "synthetic": True,
        "scenario": (
            "Phishing, authentication failures, "
            "endpoint activity and possible "
            "exfiltration"
        ),
        "ingested": len(results),
        "events_generated": len(
            generated_event_ids
        ),
        "alerts_generated": total_alerts,
        "cases_generated": len(
            generated_case_ids
        ),
        "event_ids": generated_event_ids,
        "case_ids": generated_case_ids,
        "case_id": (
            generated_case_ids[0]
            if generated_case_ids
            else None
        ),
        "results": results,
    }


# ============================================================
# END OF FILE
# ============================================================
