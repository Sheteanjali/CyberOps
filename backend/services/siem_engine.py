
"""
CyberLab AI - Mini-SIEM Engine

Evidence-preserving security event monitoring.

Features:
- Security event ingestion
- Rule-based threat detection
- MITRE ATT&CK mapping
- Repeated authentication failure correlation
- Alert and investigation case generation
- Multi-field threat hunting
- Dashboard statistics
- Synthetic demonstration events

Accepts synthetic or authorized security logs only.
"""

from datetime import datetime, timedelta, timezone

from sqlalchemy import select, func, or_

from ..database import db_session, init_db
from ..models.event import SecurityEvent
from ..models.incident import (
    SecurityAlert,
    InvestigationCase,
)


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
    Normalize input without inventing security evidence.
    """

    if not isinstance(data, dict):
        raise ValueError(
            "Security event must be a dictionary."
        )

    source = str(data.get("source") or "").strip()
    event_type = str(
        data.get("event_type") or ""
    ).strip().lower()

    if len(source) < 2:
        raise ValueError(
            "Event source must contain at least 2 characters."
        )

    if len(event_type) < 2:
        raise ValueError(
            "Event type must contain at least 2 characters."
        )

    try:
        risk_score = int(data.get("risk_score") or 0)
    except (TypeError, ValueError):
        raise ValueError(
            "Risk score must be an integer."
        )

    risk_score = max(
        0,
        min(100, risk_score)
    )

    severity = str(
        data.get("severity") or "info"
    ).lower().strip()

    allowed_severities = {
        "info",
        "low",
        "medium",
        "high",
        "critical",
    }

    if severity not in allowed_severities:
        raise ValueError(
            "Invalid event severity."
        )

    payload = data.get("raw_payload") or {}

    if not isinstance(payload, dict):
        raise ValueError(
            "raw_payload must be a dictionary."
        )

    def optional_text(name):
        value = data.get(name)

        if value is None:
            return None

        value = str(value).strip()

        return value or None

    return {
        "source": source,
        "event_type": event_type,
        "severity": severity,
        "source_ip": optional_text("source_ip"),
        "destination_ip": optional_text(
            "destination_ip"
        ),
        "username": optional_text("username"),
        "hostname": optional_text("hostname"),
        "description": optional_text("description"),
        "raw_payload": payload,
        "risk_score": risk_score,
    }


# ============================================================
# RULE MATCHING
# ============================================================

def match_rules(event_type: str) -> list:
    """
    Return matching detection rules.

    Each match contains:
    rule_id, title, severity, confidence,
    tactic and technique.
    """

    mapping = {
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
        "phishing_detected": (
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

    match = mapping.get(event_type)

    return [match] if match else []


# ============================================================
# AUTHENTICATION FAILURE CORRELATION
# ============================================================

def check_failed_logins(db, event):
    """
    Detect five failed login attempts within ten minutes.

    Correlation requires a source IP or username.
    Events with neither identifier are not grouped.

    One alert is created for the fifth failure
    within the active correlation window.
    """

    if event.event_type not in {
        "login_failed",
        "auth_failure",
    }:
        return None

    source_ip = event.source_ip
    username = event.username

    if not source_ip and not username:
        return None

    cutoff = (
        datetime.now(timezone.utc)
        - timedelta(minutes=10)
    )

    conditions = [
        SecurityEvent.event_type.in_(
            ["login_failed", "auth_failure"]
        ),
        SecurityEvent.timestamp >= cutoff,
    ]

    if source_ip:
        conditions.append(
            SecurityEvent.source_ip == source_ip
        )
    else:
        conditions.append(
            SecurityEvent.source_ip.is_(None)
        )

    if username:
        conditions.append(
            SecurityEvent.username == username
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

    if count != 5:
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
):
    """
    Persist one alert and its investigation case.

    Evidence refers to the actual ingested event.
    """

    (
        rule_id,
        title,
        severity,
        confidence,
        tactic,
        technique,
    ) = detection

    case = InvestigationCase(
        title=title,
        severity=severity,
        description=f"Detection rule {rule_id}",
        case_metadata={
            "source_event_id": event.id,
            "detection_rule": rule_id,
        },
    )

    db.add(case)
    db.flush()

    alert = SecurityAlert(
        event_id=event.id,
        case_id=case.id,
        rule_id=rule_id,
        title=title,
        severity=severity,
        confidence=confidence,
        mitre_tactic=tactic,
        mitre_technique=technique,
        evidence={
            "event_id": event.id,
            "event_type": event.event_type,
            "rule_id": rule_id,
            "source_ip": event.source_ip,
            "username": event.username,
            "hostname": event.hostname,
        },
    )

    db.add(alert)
    db.flush()

    return alert.to_dict()


# ============================================================
# 1. INGEST SECURITY EVENT
# ============================================================

def ingest(data: dict) -> dict:
    """
    Store an event and run configured detection rules.
    """

    init_db()

    normalized = normalize_event(data)

    with db_session() as db:

        event = SecurityEvent(
            source=normalized["source"],
            event_type=normalized["event_type"],
            severity=normalized["severity"],
            source_ip=normalized["source_ip"],
            destination_ip=normalized[
                "destination_ip"
            ],
            username=normalized["username"],
            hostname=normalized["hostname"],
            description=normalized["description"],
            raw_payload=normalized["raw_payload"],
            risk_score=normalized["risk_score"],
        )

        db.add(event)
        db.flush()

        detections = match_rules(
            event.event_type
        )

        auth_detection = check_failed_logins(
            db,
            event
        )

        if auth_detection:
            detections.append(auth_detection)

        generated_alerts = []

        for detection in detections:
            alert = create_alert_and_case(
                db,
                event,
                detection,
            )

            generated_alerts.append(alert)

        return {
            "event": event.to_dict(),
            "alerts": generated_alerts,
            "alert_count": len(generated_alerts),
        }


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
    Search events by:
    - Description
    - Event type
    - Source
    - Source IP
    - Destination IP
    - Username
    - Hostname

    Existing API function signature is preserved.
    """

    init_db()

    limit = max(
        1,
        min(500, int(limit))
    )

    with db_session() as db:

        stmt = select(SecurityEvent)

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

        if q:
            search = f"%{q.strip()}%"

            stmt = stmt.where(
                or_(
                    SecurityEvent.description.ilike(
                        search
                    ),
                    SecurityEvent.event_type.ilike(
                        search
                    ),
                    SecurityEvent.source.ilike(
                        search
                    ),
                    SecurityEvent.source_ip.ilike(
                        search
                    ),
                    SecurityEvent.destination_ip.ilike(
                        search
                    ),
                    SecurityEvent.username.ilike(
                        search
                    ),
                    SecurityEvent.hostname.ilike(
                        search
                    ),
                )
            )

        stmt = (
            stmt
            .order_by(
                SecurityEvent.timestamp.desc()
            )
            .limit(limit)
        )

        records = db.scalars(stmt).all()

        return [
            record.to_dict()
            for record in records
        ]


# ============================================================
# 3. SECURITY ALERTS
# ============================================================

def alerts(limit=100):
    """
    Retrieve the latest generated alerts.
    """

    init_db()

    limit = max(
        1,
        min(500, int(limit))
    )

    with db_session() as db:

        stmt = (
            select(SecurityAlert)
            .order_by(
                SecurityAlert.created_at.desc()
            )
            .limit(limit)
        )

        return [
            alert.to_dict()
            for alert in db.scalars(stmt).all()
        ]


# ============================================================
# 4. INVESTIGATION CASES
# ============================================================

def cases(limit=100):
    """
    Retrieve the latest SIEM investigation cases.
    """

    init_db()

    limit = max(
        1,
        min(500, int(limit))
    )

    with db_session() as db:

        stmt = (
            select(InvestigationCase)
            .order_by(
                InvestigationCase.created_at.desc()
            )
            .limit(limit)
        )

        return [
            case.to_dict()
            for case in db.scalars(stmt).all()
        ]


# ============================================================
# 5. SIEM STATISTICS
# ============================================================

def stats():
    """
    Return actual stored event, alert and case counts.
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
    Insert a synthetic phishing-to-exfiltration scenario.

    The same demo source is used on each run.
    Re-running this function adds a new demonstration
    batch; it does not modify real security evidence.
    """

    samples = [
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

    for sample in samples:
        result = ingest(sample)
        results.append(result)

    total_alerts = sum(
        len(result["alerts"])
        for result in results
    )

    return {
        "synthetic": True,
        "scenario": (
            "Phishing, authentication failures, "
            "endpoint execution and possible exfiltration"
        ),
        "ingested": len(results),
        "alerts_generated": total_alerts,
        "results": results,
    }
