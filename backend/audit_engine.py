
"""
CyberLab AI - Advanced Audit Engine v6.0
File: backend/audit_engine.py

Defensive cybersecurity investigation audit engine.

Features:
- Persistent SQLite event storage
- Thread-safe audit recording
- Sensitive information redaction
- SHA-256 hash-chain integrity
- Optional HMAC-SHA256 authentication
- Investigation and correlation timelines
- SOC event statistics
- Explainable anomaly detection
- Evidence export and verification
- Database integrity checks

Environment:
    CYBERLAB_AUDIT_DB
    AUDIT_HMAC_KEY

No external Python dependencies required.

IMPORTANT:
API authentication and role authorization must be
implemented separately.
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import os
import re
import sqlite3
import threading
import uuid

from collections import Counter, deque
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


ENGINE_VERSION = "6.0.0"

MAX_EVENTS = 5000
MAX_RECENT_LIMIT = 500
MAX_STRING_LENGTH = 2000
MAX_DETAILS_DEPTH = 8

AUDIT_DB_PATH = os.getenv(
    "CYBERLAB_AUDIT_DB",
    str(Path(__file__).with_name("audit_events.db"))
)

AUDIT_HMAC_KEY = os.getenv("AUDIT_HMAC_KEY", "")

_LOCK = threading.RLock()
_EVENTS = deque(maxlen=MAX_EVENTS)

SEVERITIES = {
    "debug", "info", "low",
    "medium", "high", "critical"
}

CATEGORIES = {
    "system",
    "investigation",
    "osint",
    "ml",
    "risk",
    "threat_intelligence",
    "simulation",
    "lab",
    "evidence",
    "report",
    "security",
    "user_action",
    "soc",
    "authentication",
    "incident_response",
    "analyst_feedback"
}

SENSITIVE_KEYS = {
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "access_token",
    "refresh_token",
    "authorization",
    "api_key",
    "apikey",
    "private_key",
    "cookie",
    "session",
    "session_id",
    "credential",
    "credentials",
    "otp",
    "client_secret",
    "bearer_token"
}


# ============================================================
# GENERAL UTILITIES
# ============================================================

def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str,
        allow_nan=False
    )


def _hash(value: Any) -> str:
    raw = _canonical_json(value).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def _limit(value, default=50, maximum=500):
    try:
        return max(1, min(int(value), maximum))
    except (TypeError, ValueError):
        return default


def _normalize_severity(value):
    value = str(value or "info").strip().lower()
    return value if value in SEVERITIES else "info"


def _normalize_category(value):
    value = str(value or "system").strip().lower()
    return value if value in CATEGORIES else "system"


# ============================================================
# PRIVACY AND DATA SANITIZATION
# ============================================================

def _mask_email(value: str) -> str:
    match = re.fullmatch(
        r"([^@\s]+)@([^@\s]+)",
        value.strip()
    )

    if not match:
        return value

    local, domain = match.groups()
    return local[:2] + "***@" + domain


def _mask_ip(value: str) -> str:
    try:
        ip = ipaddress.ip_address(value)

        if isinstance(ip, ipaddress.IPv4Address):
            parts = value.split(".")
            return ".".join(parts[:2] + ["x", "x"])

        return "[IPv6_REDACTED]"

    except ValueError:
        return value


def _sanitize_string(value: str) -> str:
    value = value[:MAX_STRING_LENGTH]

    value = re.sub(
        r"(?i)(bearer\s+)[a-z0-9._~+/-]+",
        r"\1[REDACTED]",
        value
    )

    value = re.sub(
        r"(?i)(password|secret|token|api[_-]?key)"
        r"\s*[:=]\s*[^\s,;]+",
        r"\1=[REDACTED]",
        value
    )

    return value


def _sanitize(
    value: Any,
    key: Optional[str] = None,
    depth: int = 0
) -> Any:

    if depth > MAX_DETAILS_DEPTH:
        return "[MAX_DEPTH]"

    normalized_key = str(key or "").lower().strip()

    if normalized_key in SENSITIVE_KEYS:
        return "[REDACTED]"

    if value is None or isinstance(value, (bool, int)):
        return value

    if isinstance(value, float):
        if value != value or abs(value) == float("inf"):
            return "[NON_FINITE_NUMBER]"
        return value

    if isinstance(value, str):
        cleaned = _sanitize_string(value)

        if "email" in normalized_key:
            return _mask_email(cleaned)

        if normalized_key in {
            "client_ip", "source_ip", "user_ip"
        }:
            return _mask_ip(cleaned)

        return cleaned

    if isinstance(value, dict):
        return {
            str(k)[:100]: _sanitize(v, str(k), depth + 1)
            for k, v in list(value.items())[:250]
        }

    if isinstance(value, (list, tuple, set)):
        return [
            _sanitize(item, depth=depth + 1)
            for item in list(value)[:250]
        ]

    return _sanitize_string(str(value))


# ============================================================
# SQLITE DATABASE
# ============================================================

def _db_connect():
    path = Path(AUDIT_DB_PATH)

    path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    connection = sqlite3.connect(
        str(path),
        timeout=30
    )

    connection.row_factory = sqlite3.Row

    connection.execute("PRAGMA busy_timeout=30000")

    return connection


def _init_db():
    with _LOCK, _db_connect() as connection:

        connection.execute("""
            CREATE TABLE IF NOT EXISTS audit_events (
                sequence INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT UNIQUE NOT NULL,
                timestamp TEXT NOT NULL,
                event TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                correlation_id TEXT,
                case_id TEXT,
                actor TEXT,
                source TEXT,
                tags_json TEXT NOT NULL,
                details_json TEXT NOT NULL,
                engine_version TEXT NOT NULL,
                previous_hash TEXT,
                integrity_hash TEXT NOT NULL,
                hmac_sha256 TEXT
            )
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_case
            ON audit_events(case_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_correlation
            ON audit_events(correlation_id)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_timestamp
            ON audit_events(timestamp)
        """)

        connection.execute("""
            CREATE INDEX IF NOT EXISTS idx_audit_severity
            ON audit_events(severity)
        """)


# ============================================================
# EVIDENCE INTEGRITY
# ============================================================

def _integrity_payload(item):
    return {
        "event_id": item.get("event_id"),
        "timestamp": item.get("timestamp"),
        "event": item.get("event"),
        "category": item.get("category"),
        "severity": item.get("severity"),
        "correlation_id": item.get("correlation_id"),
        "case_id": item.get("case_id"),
        "actor": item.get("actor"),
        "source": item.get("source"),
        "tags": item.get("tags"),
        "details": item.get("details"),
        "engine_version": item.get("engine_version"),
        "previous_hash": item.get("previous_hash")
    }


def _sign(integrity_hash):
    if not AUDIT_HMAC_KEY:
        return None

    return hmac.new(
        AUDIT_HMAC_KEY.encode("utf-8"),
        integrity_hash.encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def _row_to_event(row):
    if row is None:
        return None

    item = dict(row)

    item["tags"] = json.loads(
        item.pop("tags_json") or "[]"
    )

    item["details"] = json.loads(
        item.pop("details_json") or "{}"
    )

    return item


# ============================================================
# MAIN AUDIT RECORDING ENGINE
# ============================================================

def record(
    event,
    details=None,
    *,
    category="system",
    severity="info",
    correlation_id=None,
    case_id=None,
    actor="system",
    source="backend",
    tags=None
):
    """
    Record a privacy-sanitized persistent audit event.

    Compatible with:
        record("analysis_started", {"url": "..."})
    """

    item = {
        "event_id": uuid.uuid4().hex,
        "timestamp": _now(),
        "event": _sanitize_string(
            str(event or "unknown_event")
        ),
        "category": _normalize_category(category),
        "severity": _normalize_severity(severity),
        "correlation_id": correlation_id or uuid.uuid4().hex,
        "case_id": case_id,
        "actor": _sanitize(actor),
        "source": _sanitize(source),
        "tags": _sanitize(tags or []),
        "details": _sanitize(details or {}),
        "engine_version": ENGINE_VERSION
    }

    _init_db()

    with _LOCK, _db_connect() as connection:

        connection.execute("BEGIN IMMEDIATE")

        previous = connection.execute("""
            SELECT integrity_hash
            FROM audit_events
            ORDER BY sequence DESC
            LIMIT 1
        """).fetchone()

        item["previous_hash"] = (
            previous["integrity_hash"]
            if previous else None
        )

        item["integrity_hash"] = _hash(
            _integrity_payload(item)
        )

        item["hmac_sha256"] = _sign(
            item["integrity_hash"]
        )

        connection.execute("""
            INSERT INTO audit_events (
                event_id, timestamp, event,
                category, severity,
                correlation_id, case_id,
                actor, source,
                tags_json, details_json,
                engine_version, previous_hash,
                integrity_hash, hmac_sha256
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            item["event_id"],
            item["timestamp"],
            item["event"],
            item["category"],
            item["severity"],
            item["correlation_id"],
            item["case_id"],
            item["actor"],
            item["source"],
            _canonical_json(item["tags"]),
            _canonical_json(item["details"]),
            item["engine_version"],
            item["previous_hash"],
            item["integrity_hash"],
            item["hmac_sha256"]
        ))

        connection.commit()
        _EVENTS.append(deepcopy(item))

    return deepcopy(item)


# ============================================================
# EVENT RETRIEVAL
# ============================================================

def recent(limit=50):
    limit = _limit(limit, 50, MAX_RECENT_LIMIT)

    with _LOCK:
        return deepcopy(list(_EVENTS)[-limit:])


def get_event(event_id):
    _init_db()

    with _db_connect() as connection:
        row = connection.execute("""
            SELECT *
            FROM audit_events
            WHERE event_id = ?
        """, (str(event_id),)).fetchone()

    return _row_to_event(row)


def persistent_recent(limit=50):
    limit = _limit(limit, 50, MAX_RECENT_LIMIT)

    _init_db()

    with _db_connect() as connection:
        rows = connection.execute("""
            SELECT *
            FROM audit_events
            ORDER BY sequence DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [
        _row_to_event(row)
        for row in reversed(rows)
    ]


# ============================================================
# ADVANCED AUDIT SEARCH
# ============================================================

def persistent_search(
    *,
    event=None,
    category=None,
    severity=None,
    correlation_id=None,
    case_id=None,
    text=None,
    start_time=None,
    end_time=None,
    limit=100,
    offset=0
):
    _init_db()

    clauses = []
    params = []

    filters = {
        "category": category,
        "severity": severity,
        "correlation_id": correlation_id,
        "case_id": case_id
    }

    for column, value in filters.items():
        if value is not None:
            clauses.append(f"{column} = ?")
            params.append(str(value))

    if event:
        clauses.append("event LIKE ?")
        params.append(f"%{event}%")

    if text:
        clauses.append(
            "(event LIKE ? OR details_json LIKE ?)"
        )
        params.extend([
            f"%{text}%",
            f"%{text}%"
        ])

    if start_time:
        clauses.append("timestamp >= ?")
        params.append(start_time)

    if end_time:
        clauses.append("timestamp <= ?")
        params.append(end_time)

    where_clause = (
        " WHERE " + " AND ".join(clauses)
        if clauses else ""
    )

    limit = _limit(limit, 100, 5000)
    offset = max(0, int(offset))

    query = (
        "SELECT * FROM audit_events"
        + where_clause
        + " ORDER BY sequence DESC LIMIT ? OFFSET ?"
    )

    with _db_connect() as connection:
        rows = connection.execute(
            query,
            params + [limit, offset]
        ).fetchall()

    return [_row_to_event(row) for row in rows]


def search(
    *,
    event=None,
    category=None,
    severity=None,
    correlation_id=None,
    case_id=None,
    text=None,
    limit=100
):
    return persistent_search(
        event=event,
        category=category,
        severity=severity,
        correlation_id=correlation_id,
        case_id=case_id,
        text=text,
        limit=limit
    )


# ============================================================
# INVESTIGATION TIMELINES
# ============================================================

def case_timeline(case_id, limit=250):
    events = persistent_search(
        case_id=case_id,
        limit=limit
    )
    return list(reversed(events))


def persistent_case_timeline(case_id, limit=500):
    return case_timeline(case_id, limit)


def correlation_timeline(correlation_id, limit=250):
    events = persistent_search(
        correlation_id=correlation_id,
        limit=limit
    )
    return list(reversed(events))


# ============================================================
# AUDIT CHAIN VERIFICATION
# ============================================================

def verify_event(event_id):
    item = get_event(event_id)

    if not item:
        return {
            "event_id": event_id,
            "exists": False,
            "integrity_valid": False
        }

    calculated = _hash(
        _integrity_payload(item)
    )

    hash_valid = hmac.compare_digest(
        str(item["integrity_hash"]),
        calculated
    )

    hmac_valid = True

    if AUDIT_HMAC_KEY:
        hmac_valid = hmac.compare_digest(
            str(item.get("hmac_sha256") or ""),
            str(_sign(item["integrity_hash"]))
        )

    return {
        "event_id": event_id,
        "exists": True,
        "integrity_valid": hash_valid and hmac_valid,
        "hash_valid": hash_valid,
        "hmac_valid": hmac_valid
    }


def verify_chain():
    """
    Verify persistent event hashes and previous-hash links.

    Note:
    SHA-256 chains are tamper-evident, not immutable.
    Protect HMAC keys outside the database.
    """

    _init_db()

    with _db_connect() as connection:
        rows = connection.execute("""
            SELECT *
            FROM audit_events
            ORDER BY sequence ASC
        """).fetchall()

    previous_hash = None
    invalid = []

    for row in rows:
        item = _row_to_event(row)

        expected = _hash(
            _integrity_payload(item)
        )

        hash_valid = hmac.compare_digest(
            str(item["integrity_hash"]),
            expected
        )

        link_valid = (
            item["previous_hash"] == previous_hash
        )

        hmac_valid = True

        if AUDIT_HMAC_KEY:
            hmac_valid = hmac.compare_digest(
                str(item.get("hmac_sha256") or ""),
                str(_sign(item["integrity_hash"]))
            )

        if not all([
            hash_valid,
            link_valid,
            hmac_valid
        ]):
            invalid.append({
                "sequence": item["sequence"],
                "event_id": item["event_id"],
                "hash_valid": hash_valid,
                "link_valid": link_valid,
                "hmac_valid": hmac_valid
            })

        previous_hash = item["integrity_hash"]

    return {
        "valid": not invalid,
        "events_checked": len(rows),
        "invalid_events": invalid,
        "hmac_enabled": bool(AUDIT_HMAC_KEY)
    }


# ============================================================
# SOC ANALYTICS
# ============================================================

def soc_dashboard(
    start_time=None,
    end_time=None
):
    _init_db()

    clauses = []
    params = []

    if start_time:
        clauses.append("timestamp >= ?")
        params.append(start_time)

    if end_time:
        clauses.append("timestamp <= ?")
        params.append(end_time)

    where_clause = (
        " WHERE " + " AND ".join(clauses)
        if clauses else ""
    )

    with _db_connect() as connection:
        rows = connection.execute(
            "SELECT * FROM audit_events" + where_clause,
            params
        ).fetchall()

    severities = Counter()
    categories = Counter()
    event_types = Counter()
    hourly_activity = Counter()

    cases = set()
    correlations = set()

    for row in rows:
        severities[row["severity"]] += 1
        categories[row["category"]] += 1
        event_types[row["event"]] += 1

        hourly_activity[
            row["timestamp"][:13]
        ] += 1

        if row["case_id"]:
            cases.add(row["case_id"])

        if row["correlation_id"]:
            correlations.add(row["correlation_id"])

    return {
        "engine": "CyberLab AI SOC Analytics",
        "version": ENGINE_VERSION,
        "total_events": len(rows),
        "unique_cases": len(cases),
        "unique_correlations": len(correlations),
        "severity_distribution": dict(severities),
        "category_distribution": dict(categories),
        "top_events": dict(
            event_types.most_common(10)
        ),
        "hourly_activity": dict(
            sorted(hourly_activity.items())
        ),
        "critical_events": severities["critical"],
        "high_events": severities["high"]
    }


def statistics():
    return soc_dashboard()


def persistent_statistics():
    result = soc_dashboard()

    result["storage"] = "sqlite"
    result["chain_integrity"] = verify_chain()

    return result


# ============================================================
# EXPLAINABLE SOC ANOMALY DETECTION
# ============================================================

def detect_anomalies(
    window_minutes=60,
    minimum_events=10,
    critical_threshold=3
):
    """
    Detect suspicious audit patterns using transparent rules.

    This is not a trained machine-learning detector.
    """

    _init_db()

    window_minutes = max(
        1, int(window_minutes)
    )

    minimum_events = max(
        1, int(minimum_events)
    )

    critical_threshold = max(
        1, int(critical_threshold)
    )

    cutoff = (
        datetime.now(timezone.utc)
        - timedelta(minutes=window_minutes)
    ).isoformat()

    with _db_connect() as connection:
        rows = connection.execute("""
            SELECT *
            FROM audit_events
            WHERE timestamp >= ?
        """, (cutoff,)).fetchall()

    event_counts = Counter(
        row["event"] for row in rows
    )

    severity_counts = Counter(
        row["severity"] for row in rows
    )

    findings = []

    for event_name, count in event_counts.items():
        if count >= minimum_events:
            findings.append({
                "type": "repeated_event",
                "severity": "medium",
                "event": event_name,
                "observed_count": count,
                "threshold": minimum_events,
                "explanation": (
                    "The same audit event occurred "
                    "more frequently than the "
                    "configured threshold."
                )
            })

    if severity_counts["critical"] >= critical_threshold:
        findings.append({
            "type": "critical_event_volume",
            "severity": "high",
            "observed_count": severity_counts["critical"],
            "threshold": critical_threshold,
            "explanation": (
                "Multiple critical events occurred "
                "within the investigation window."
            )
        })

    return {
        "engine": "Explainable SOC Anomaly Detection",
        "method": "rule_based_thresholds",
        "window_minutes": window_minutes,
        "events_analyzed": len(rows),
        "anomaly_count": len(findings),
        "anomalies": findings,
        "limitations": [
            "Alerts are not proof of an attack.",
            "Thresholds require environment-specific tuning.",
            "No trained ML model is used."
        ]
    }


# ============================================================
# INVESTIGATION SUMMARY
# ============================================================

def investigation_summary(case_id):
    events = case_timeline(
        case_id,
        limit=5000
    )

    severities = Counter(
        item["severity"] for item in events
    )

    categories = Counter(
        item["category"] for item in events
    )

    return {
        "case_id": case_id,
        "event_count": len(events),
        "started_at": (
            events[0]["timestamp"] if events else None
        ),
        "last_activity": (
            events[-1]["timestamp"] if events else None
        ),
        "severity_counts": dict(severities),
        "category_counts": dict(categories),
        "integrity_verified": all(
            verify_event(item["event_id"])["integrity_valid"]
            for item in events
        ) if events else True
    }


# ============================================================
# FORENSIC EVIDENCE BUNDLES
# ============================================================

def export_case_bundle(case_id, limit=5000):
    events = case_timeline(
        case_id,
        limit=limit
    )

    payload = {
        "engine": "CyberLab AI Forensic Evidence",
        "engine_version": ENGINE_VERSION,
        "exported_at": _now(),
        "case_id": case_id,
        "summary": investigation_summary(case_id),
        "events": events
    }

    payload["evidence_fingerprint"] = _hash({
        "case_id": case_id,
        "events": events
    })

    return payload


def verify_case_bundle(bundle):
    if not isinstance(bundle, dict):
        return {
            "valid": False,
            "reason": "Invalid evidence bundle"
        }

    expected = bundle.get(
        "evidence_fingerprint"
    )

    calculated = _hash({
        "case_id": bundle.get("case_id"),
        "events": bundle.get("events")
    })

    return {
        "valid": (
            isinstance(expected, str)
            and hmac.compare_digest(
                expected,
                calculated
            )
        ),
        "stored_fingerprint": expected,
        "calculated_fingerprint": calculated
    }


def export_json(
    *,
    case_id=None,
    correlation_id=None,
    limit=500
):
    if case_id:
        events = case_timeline(
            case_id, limit
        )

    elif correlation_id:
        events = correlation_timeline(
            correlation_id, limit
        )

    else:
        events = persistent_recent(limit)

    payload = {
        "engine": "CyberLab AI Audit Engine",
        "engine_version": ENGINE_VERSION,
        "exported_at": _now(),
        "event_count": len(events),
        "events": events
    }

    payload["export_fingerprint"] = _hash(events)

    return json.dumps(
        payload,
        indent=2,
        ensure_ascii=False,
        default=str
    )


# ============================================================
# DATABASE HEALTH MONITORING
# ============================================================

def database_health():
    result = {
        "engine": "CyberLab AI Audit Engine",
        "version": ENGINE_VERSION,
        "storage": "SQLite",
        "hmac_enabled": bool(AUDIT_HMAC_KEY)
    }

    try:
        _init_db()

        with _db_connect() as connection:
            integrity = connection.execute(
                "PRAGMA integrity_check"
            ).fetchone()[0]

            count = connection.execute(
                "SELECT COUNT(*) FROM audit_events"
            ).fetchone()[0]

        result["database_integrity"] = integrity
        result["stored_events"] = count

        result["status"] = (
            "ok" if integrity == "ok" else "degraded"
        )

    except (sqlite3.Error, OSError) as exc:
        result["status"] = "error"
        result["error_type"] = type(exc).__name__

    return result


def health():
    return database_health()


# ============================================================
# CAPABILITY DISCOVERY
# ============================================================

def capabilities():
    return {
        "engine": "CyberLab AI Advanced Audit Engine",
        "version": ENGINE_VERSION,
        "storage": "SQLite + bounded memory cache",
        "features": [
            "Persistent audit event recording",
            "Privacy-aware sanitization",
            "Sensitive-value redaction",
            "Thread-safe event processing",
            "SHA-256 evidence integrity",
            "Previous-hash audit chaining",
            "Optional HMAC-SHA256 authentication",
            "Case investigation timelines",
            "Cross-event correlation",
            "Persistent audit search",
            "SOC dashboard analytics",
            "Explainable anomaly detection",
            "Forensic evidence export",
            "Evidence fingerprint verification",
            "Database health monitoring"
        ],
        "limitations": [
            "Authentication and authorization are external.",
            "Audit storage is not immutable.",
            "Rule-based anomaly detection is not trained ML.",
            "Sensitive-data redaction is best effort.",
            "Forensic exports require independent secure storage."
        ]
    }


# ============================================================
# MEMORY CACHE MANAGEMENT
# ============================================================

def clear():
    """
    Clear in-memory events only.

    Persistent database events are deliberately preserved.
    """
    with _LOCK:
        count = len(_EVENTS)
        _EVENTS.clear()

    return {
        "cleared": True,
        "events_removed": count,
        "persistent_records_preserved": True,
        "timestamp": _now()
    }


# ============================================================
# MAIN
# ============================================================

if __name__ == "__main__":
    _init_db()

    print(json.dumps(
        capabilities(),
        indent=2
    ))

    print(json.dumps(
        health(),
        indent=2
    ))
