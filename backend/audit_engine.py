# ============================================================
# File Name: audit_engine.py
# Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
# Description: Advanced privacy-aware audit, investigation traceability,
# evidence-integrity, correlation and SOC event engine.
# ============================================================
from __future__ import annotations
from collections import Counter,deque
from copy import deepcopy
from datetime import datetime,timezone
from hashlib import sha256
from threading import RLock
from typing import Any,Dict,List,Optional
from uuid import uuid4
import json
import re
import os
import sqlite3
import hmac

ENGINE_VERSION="4.0.0"
MAX_EVENTS=5000
MAX_RECENT_LIMIT=500
MAX_STRING_LENGTH=2000
_EVENTS=deque(maxlen=MAX_EVENTS)
_LOCK=RLock()
_SENSITIVE_KEYS={
    "password","passwd","pwd","secret","token","access_token","refresh_token",
    "authorization","api_key","apikey","private_key","cookie","session",
    "session_id","credential","credentials","otp"
}
SEVERITIES={"debug","info","low","medium","high","critical"}
CATEGORIES={
    "system","investigation","osint","ml","risk","threat_intelligence",
    "simulation","lab","evidence","report","security","user_action"
}

def _now()->str:
    return datetime.now(timezone.utc).isoformat()

def _normalize_text(value:Any)->str:
    return str(value or "").strip()

def _hash(value:Any)->str:
    raw=json.dumps(value,sort_keys=True,default=str,separators=(",",":")).encode("utf-8")
    return sha256(raw).hexdigest()

def _mask_email(value:str)->str:
    match=re.fullmatch(r"([^@\s]+)@([^@\s]+)",value.strip())
    if not match:return value
    local,domain=match.groups()
    visible=local[:2] if len(local)>2 else local[:1]
    return f"{visible}***@{domain}"

def _mask_ip(value:str)->str:
    parts=value.split(".")
    if len(parts)==4 and all(part.isdigit() for part in parts):
        return ".".join(parts[:2]+["x","x"])
    return value

def _sanitize_string(value:str)->str:
    value=value[:MAX_STRING_LENGTH]
    value=re.sub(
        r"(?i)(bearer\s+)[a-z0-9._~+/=-]+",
        r"\1[REDACTED]",
        value
    )
    value=re.sub(
        r"(?i)(api[_-]?key|token|password|secret)\s*[:=]\s*[^\s,;]+",
        r"\1=[REDACTED]",
        value
    )
    return value

def _sanitize(value:Any,key:Optional[str]=None,depth:int=0)->Any:
    if depth>8:
        return "[MAX_DEPTH]"
    normalized_key=(key or "").lower().strip()
    if normalized_key in _SENSITIVE_KEYS:
        return "[REDACTED]"
    if value is None or isinstance(value,(bool,int,float)):
        return value
    if isinstance(value,str):
        cleaned=_sanitize_string(value)
        if "email" in normalized_key:
            return _mask_email(cleaned)
        if normalized_key in {"client_ip","source_ip","user_ip"}:
            return _mask_ip(cleaned)
        return cleaned
    if isinstance(value,dict):
        return {
            str(k):_sanitize(v,str(k),depth+1)
            for k,v in value.items()
        }
    if isinstance(value,(list,tuple,set)):
        return [
            _sanitize(item,None,depth+1)
            for item in list(value)[:250]
        ]
    return _sanitize_string(str(value))

def _severity(value:Any)->str:
    value=_normalize_text(value).lower()
    return value if value in SEVERITIES else "info"

def _category(value:Any)->str:
    value=_normalize_text(value).lower()
    return value if value in CATEGORIES else "system"

def _event_integrity_payload(item:Dict[str,Any])->Dict[str,Any]:
    return {
        "event_id":item.get("event_id"),
        "timestamp":item.get("timestamp"),
        "event":item.get("event"),
        "category":item.get("category"),
        "severity":item.get("severity"),
        "correlation_id":item.get("correlation_id"),
        "case_id":item.get("case_id"),
        "details":item.get("details")
    }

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
    Record one privacy-aware audit event.

    Existing calls remain compatible:
        record("analysis_started",{"url":"..."})

    Advanced usage:
        record(
            "threat_intelligence_completed",
            {...},
            category="threat_intelligence",
            severity="info",
            correlation_id=correlation_id,
            case_id=case_id
        )
    """
    event_name=_normalize_text(event) or "unknown_event"
    sanitized_details=_sanitize(details or {})
    item={
        "event_id":uuid4().hex,
        "timestamp":_now(),
        "event":event_name,
        "category":_category(category),
        "severity":_severity(severity),
        "correlation_id":correlation_id or uuid4().hex,
        "case_id":case_id,
        "actor":_sanitize(actor),
        "source":_sanitize(source),
        "tags":_sanitize(tags or []),
        "details":sanitized_details,
        "engine_version":ENGINE_VERSION
    }
    item["integrity_hash"]=_hash(_event_integrity_payload(item))
    with _LOCK:
        _EVENTS.append(item)
    return deepcopy(item)

def recent(limit=50):
    """
    Return newest audit events while preserving the original API.
    """
    try:
        limit=max(1,min(int(limit),MAX_RECENT_LIMIT))
    except (TypeError,ValueError):
        limit=50
    with _LOCK:
        return deepcopy(list(_EVENTS)[-limit:])

def get_event(event_id:str)->Optional[Dict[str,Any]]:
    with _LOCK:
        for item in reversed(_EVENTS):
            if item.get("event_id")==event_id:
                return deepcopy(item)
    return None

def search(
    *,
    event=None,
    category=None,
    severity=None,
    correlation_id=None,
    case_id=None,
    text=None,
    limit=100
)->List[Dict[str,Any]]:
    """
    Search audit history without exposing internal mutable objects.
    """
    try:
        limit=max(1,min(int(limit),MAX_RECENT_LIMIT))
    except (TypeError,ValueError):
        limit=100
    event=str(event).lower() if event else None
    category=str(category).lower() if category else None
    severity=str(severity).lower() if severity else None
    text=str(text).lower() if text else None
    matches=[]
    with _LOCK:
        snapshot=list(_EVENTS)
    for item in reversed(snapshot):
        if event and event not in item.get("event","").lower():
            continue
        if category and item.get("category")!=category:
            continue
        if severity and item.get("severity")!=severity:
            continue
        if correlation_id and item.get("correlation_id")!=correlation_id:
            continue
        if case_id and item.get("case_id")!=case_id:
            continue
        if text:
            searchable=json.dumps(item,default=str).lower()
            if text not in searchable:
                continue
        matches.append(deepcopy(item))
        if len(matches)>=limit:
            break
    return matches

def case_timeline(case_id:str,limit=250)->List[Dict[str,Any]]:
    """
    Return chronological events belonging to one investigation case.
    """
    events=search(case_id=case_id,limit=limit)
    return sorted(events,key=lambda item:item.get("timestamp",""))

def correlation_timeline(
    correlation_id:str,
    limit=250
)->List[Dict[str,Any]]:
    events=search(
        correlation_id=correlation_id,
        limit=limit
    )
    return sorted(
        events,
        key=lambda item:item.get("timestamp","")
    )

def verify_event(event_id:str)->Dict[str,Any]:
    """
    Verify that an in-memory event still matches its original
    integrity fingerprint.
    """
    item=get_event(event_id)
    if not item:
        return {
            "event_id":event_id,
            "exists":False,
            "integrity_valid":False
        }
    expected=item.get("integrity_hash")
    actual=_hash(_event_integrity_payload(item))
    return {
        "event_id":event_id,
        "exists":True,
        "integrity_valid":expected==actual,
        "stored_hash":expected,
        "calculated_hash":actual
    }

def statistics()->Dict[str,Any]:
    """
    SOC/dashboard-friendly audit statistics.
    """
    with _LOCK:
        events=list(_EVENTS)
    severity_counts=Counter(
        item.get("severity","info")
        for item in events
    )
    category_counts=Counter(
        item.get("category","system")
        for item in events
    )
    event_counts=Counter(
        item.get("event","unknown")
        for item in events
    )
    cases={
        item.get("case_id")
        for item in events
        if item.get("case_id")
    }
    correlations={
        item.get("correlation_id")
        for item in events
        if item.get("correlation_id")
    }
    return {
        "engine_version":ENGINE_VERSION,
        "stored_events":len(events),
        "capacity":MAX_EVENTS,
        "unique_cases":len(cases),
        "unique_correlations":len(correlations),
        "severity_counts":dict(severity_counts),
        "category_counts":dict(category_counts),
        "top_events":dict(event_counts.most_common(10)),
        "oldest_event":events[0].get("timestamp") if events else None,
        "newest_event":events[-1].get("timestamp") if events else None
    }

def investigation_summary(case_id:str)->Dict[str,Any]:
    """
    Build a compact audit summary for one phishing investigation.
    """
    events=case_timeline(case_id)
    severity_counts=Counter(
        item.get("severity","info")
        for item in events
    )
    categories=Counter(
        item.get("category","system")
        for item in events
    )
    return {
        "case_id":case_id,
        "event_count":len(events),
        "started_at":events[0].get("timestamp") if events else None,
        "last_activity":events[-1].get("timestamp") if events else None,
        "severity_counts":dict(severity_counts),
        "category_counts":dict(categories),
        "integrity_verified":all(
            verify_event(item["event_id"])["integrity_valid"]
            for item in events
        ) if events else True
    }

def export_json(
    *,
    case_id=None,
    correlation_id=None,
    limit=500
)->str:
    """
    Export sanitized audit evidence as JSON.
    """
    if case_id:
        events=case_timeline(case_id,limit)
    elif correlation_id:
        events=correlation_timeline(correlation_id,limit)
    else:
        events=recent(limit)
    payload={
        "exported_at":_now(),
        "engine":"Privacy-Aware Audit Engine",
        "engine_version":ENGINE_VERSION,
        "event_count":len(events),
        "events":events
    }
    payload["export_fingerprint"]=_hash(payload["events"])
    return json.dumps(
        payload,
        indent=2,
        ensure_ascii=False,
        default=str
    )

def clear():
    """
    Clear in-memory audit history.

    Intended for application reset/testing only.
    """
    with _LOCK:
        count=len(_EVENTS)
        _EVENTS.clear()
    return {
        "cleared":True,
        "events_removed":count,
        "timestamp":_now()
    }

def health()->Dict[str,Any]:
    with _LOCK:
        count=len(_EVENTS)
    return {
        "status":"ok",
        "engine":"Privacy-Aware Audit Engine",
        "version":ENGINE_VERSION,
        "storage":"in-memory",
        "stored_events":count,
        "capacity":MAX_EVENTS,
        "privacy_sanitization":True,
        "integrity_hashing":True,
        "thread_safe":True
    }

# ============================================================
# PERSISTENT / TAMPER-EVIDENT AUDIT EXTENSIONS (v4)
# ============================================================

AUDIT_DB_PATH=os.getenv(
    "CYBERLAB_AUDIT_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)),"audit_events.db")
)
AUDIT_HMAC_KEY=os.getenv("AUDIT_HMAC_KEY")
_DB_LOCK=RLock()

def _db_connect():
    connection=sqlite3.connect(AUDIT_DB_PATH,timeout=10)
    connection.row_factory=sqlite3.Row
    return connection

def _init_db():
    with _DB_LOCK:
        with _db_connect() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS audit_events(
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
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_case ON audit_events(case_id)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_correlation ON audit_events(correlation_id)"
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp)"
            )

def _chain_payload(item):
    return {
        "event_id":item.get("event_id"),
        "timestamp":item.get("timestamp"),
        "event":item.get("event"),
        "category":item.get("category"),
        "severity":item.get("severity"),
        "correlation_id":item.get("correlation_id"),
        "case_id":item.get("case_id"),
        "actor":item.get("actor"),
        "source":item.get("source"),
        "tags":item.get("tags"),
        "details":item.get("details"),
        "engine_version":item.get("engine_version"),
        "previous_hash":item.get("previous_hash")
    }

def _chain_hash(item):
    return _hash(_chain_payload(item))

def _hmac_hash(integrity_hash):
    if not AUDIT_HMAC_KEY:
        return None
    return hmac.new(
        AUDIT_HMAC_KEY.encode("utf-8"),
        str(integrity_hash).encode("utf-8"),
        sha256
    ).hexdigest()

def _last_persistent_hash(connection):
    row=connection.execute(
        "SELECT integrity_hash FROM audit_events ORDER BY sequence DESC LIMIT 1"
    ).fetchone()
    return row["integrity_hash"] if row else None

def _persist_event(item):
    _init_db()
    with _DB_LOCK:
        with _db_connect() as connection:
            previous_hash=_last_persistent_hash(connection)
            stored=deepcopy(item)
            stored["previous_hash"]=previous_hash
            stored["integrity_hash"]=_chain_hash(stored)
            stored["hmac_sha256"]=_hmac_hash(stored["integrity_hash"])
            connection.execute("""
                INSERT INTO audit_events(
                    event_id,timestamp,event,category,severity,correlation_id,
                    case_id,actor,source,tags_json,details_json,engine_version,
                    previous_hash,integrity_hash,hmac_sha256
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,(
                stored["event_id"],stored["timestamp"],stored["event"],
                stored["category"],stored["severity"],stored.get("correlation_id"),
                stored.get("case_id"),str(stored.get("actor","system")),
                str(stored.get("source","backend")),
                json.dumps(stored.get("tags") or [],ensure_ascii=False,default=str),
                json.dumps(stored.get("details") or {},ensure_ascii=False,default=str),
                stored.get("engine_version",ENGINE_VERSION),
                stored.get("previous_hash"),stored["integrity_hash"],
                stored.get("hmac_sha256")
            ))
    return stored

def _row_to_event(row):
    if row is None:
        return None
    return {
        "sequence":row["sequence"],
        "event_id":row["event_id"],
        "timestamp":row["timestamp"],
        "event":row["event"],
        "category":row["category"],
        "severity":row["severity"],
        "correlation_id":row["correlation_id"],
        "case_id":row["case_id"],
        "actor":row["actor"],
        "source":row["source"],
        "tags":json.loads(row["tags_json"] or "[]"),
        "details":json.loads(row["details_json"] or "{}"),
        "engine_version":row["engine_version"],
        "previous_hash":row["previous_hash"],
        "integrity_hash":row["integrity_hash"],
        "hmac_sha256":row["hmac_sha256"]
    }

# Keep compatibility with record(...) while making new events persistent.
_record_v3=record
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
    item=_record_v3(
        event,
        details,
        category=category,
        severity=severity,
        correlation_id=correlation_id,
        case_id=case_id,
        actor=actor,
        source=source,
        tags=tags
    )
    try:
        stored=_persist_event(item)
        with _LOCK:
            for index in range(len(_EVENTS)-1,-1,-1):
                if _EVENTS[index].get("event_id")==stored["event_id"]:
                    _EVENTS[index]=deepcopy(stored)
                    break
        return deepcopy(stored)
    except Exception as exc:
        # Audit logging must not crash the investigation pipeline.
        item["persistence_error"]=_sanitize_string(str(exc))
        return item

def persistent_recent(limit=50):
    try:
        limit=max(1,min(int(limit),MAX_RECENT_LIMIT))
    except (TypeError,ValueError):
        limit=50
    _init_db()
    with _DB_LOCK:
        with _db_connect() as connection:
            rows=connection.execute(
                "SELECT * FROM audit_events ORDER BY sequence DESC LIMIT ?",
                (limit,)
            ).fetchall()
    return [_row_to_event(row) for row in reversed(rows)]

def persistent_case_timeline(case_id,limit=500):
    try:
        limit=max(1,min(int(limit),5000))
    except (TypeError,ValueError):
        limit=500
    _init_db()
    with _DB_LOCK:
        with _db_connect() as connection:
            rows=connection.execute(
                "SELECT * FROM audit_events WHERE case_id=? ORDER BY sequence ASC LIMIT ?",
                (str(case_id),limit)
            ).fetchall()
    return [_row_to_event(row) for row in rows]

def verify_chain():
    """Verify every persistent event and previous-hash link."""
    _init_db()
    with _DB_LOCK:
        with _db_connect() as connection:
            rows=connection.execute(
                "SELECT * FROM audit_events ORDER BY sequence ASC"
            ).fetchall()
    previous=None
    invalid=[]
    for row in rows:
        item=_row_to_event(row)
        calculated=_chain_hash(item)
        hash_valid=hmac.compare_digest(
            str(item.get("integrity_hash") or ""),
            str(calculated)
        )
        link_valid=item.get("previous_hash")==previous
        hmac_valid=True
        if AUDIT_HMAC_KEY:
            expected=_hmac_hash(item.get("integrity_hash"))
            hmac_valid=hmac.compare_digest(
                str(item.get("hmac_sha256") or ""),
                str(expected or "")
            )
        if not (hash_valid and link_valid and hmac_valid):
            invalid.append({
                "sequence":item.get("sequence"),
                "event_id":item.get("event_id"),
                "hash_valid":hash_valid,
                "link_valid":link_valid,
                "hmac_valid":hmac_valid
            })
        previous=item.get("integrity_hash")
    return {
        "valid":not invalid,
        "events_checked":len(rows),
        "invalid_events":invalid,
        "hmac_enabled":bool(AUDIT_HMAC_KEY),
        "database":AUDIT_DB_PATH
    }

def persistent_statistics():
    _init_db()
    with _DB_LOCK:
        with _db_connect() as connection:
            total=connection.execute(
                "SELECT COUNT(*) AS n FROM audit_events"
            ).fetchone()["n"]
            cases=connection.execute(
                "SELECT COUNT(DISTINCT case_id) AS n FROM audit_events WHERE case_id IS NOT NULL"
            ).fetchone()["n"]
            correlations=connection.execute(
                "SELECT COUNT(DISTINCT correlation_id) AS n FROM audit_events WHERE correlation_id IS NOT NULL"
            ).fetchone()["n"]
    return {
        "engine_version":ENGINE_VERSION,
        "stored_events":total,
        "unique_cases":cases,
        "unique_correlations":correlations,
        "storage":"sqlite",
        "database":AUDIT_DB_PATH,
        "chain_integrity":verify_chain()
    }

def capabilities():
    return {
        "engine":"Privacy-Aware Audit Engine",
        "version":ENGINE_VERSION,
        "storage":"SQLite + bounded in-memory cache",
        "features":[
            "Privacy-aware sanitization",
            "Sensitive-value redaction",
            "Thread-safe event recording",
            "Case and correlation timelines",
            "Persistent SQLite audit history",
            "SHA-256 event integrity",
            "Previous-hash tamper-evident chain",
            "Optional HMAC-SHA256 integrity",
            "JSON export",
            "SOC statistics"
        ],
        "hmac_enabled":bool(AUDIT_HMAC_KEY),
        "database":AUDIT_DB_PATH
    }

# Initialize the schema at import time. This creates only the local audit DB
# and performs no network or external-system activity.
try:
    _init_db()
except Exception:
    pass
