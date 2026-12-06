
"""
CyberLab AI - SIEM API Router

File: backend/api/siem.py

Connects FastAPI endpoints to the existing
backend/services/siem_engine.py service.
"""

from datetime import datetime
from typing import Any, Optional

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from ..services import siem_engine


router = APIRouter(
    prefix="/api/siem",
    tags=["Advanced SOC - SIEM"],
)


# ============================================================
# REQUEST MODELS
# ============================================================

class SecurityEventInput(BaseModel):
    source: str
    event_type: str
    timestamp: Optional[datetime] = None
    case_id: Optional[str] = Field(default=None, max_length=36)
    severity: str = "info"
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    username: Optional[str] = None
    hostname: Optional[str] = None
    description: Optional[str] = None
    raw_payload: dict[str, Any] = Field(default_factory=dict)
    source_metadata: dict[str, Any] = Field(default_factory=dict)
    risk_score: int = Field(default=0, ge=0, le=100)


class HuntRequest(BaseModel):
    query: str = Field(min_length=1, max_length=100)
    limit: int = Field(default=100, ge=1, le=500)


class AlertStatusRequest(BaseModel):
    actor: str = Field(default="system-unverified", max_length=150)


class AlertAssignmentRequest(AlertStatusRequest):
    assignee: str = Field(min_length=1, max_length=150)


class AlertReasonRequest(AlertStatusRequest):
    reason: str = Field(min_length=3, max_length=2000)


class AlertCaseRequest(AlertStatusRequest):
    case_id: str = Field(min_length=1, max_length=36)


class AlertCreateCaseRequest(AlertStatusRequest):
    title: str | None = Field(default=None, max_length=255)


# ============================================================
# HEALTH AND CAPABILITIES
# ============================================================

@router.get("/health")
def siem_health():
    return {
        "status": "healthy",
        "service": "cyberlab_siem",
        "engine_version": siem_engine.ENGINE_VERSION,
    }


@router.get("/capabilities")
def siem_capabilities():
    return siem_engine.capabilities()


# ============================================================
# SECURITY EVENT INGESTION
# ============================================================

@router.post("/events")
def ingest_security_event(payload: SecurityEventInput):
    try:
        return siem_engine.ingest(
            payload.model_dump()
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc


# ============================================================
# LIST SECURITY EVENTS
# ============================================================

@router.get("/events")
def list_security_events(
    limit: int = Query(default=100, ge=1, le=500),
    event_type: Optional[str] = None,
    source_ip: Optional[str] = None,
    q: Optional[str] = None,
):
    return {
        "events": siem_engine.events(
            limit=limit,
            event_type=event_type,
            source_ip=source_ip,
            q=q,
        )
    }


# ============================================================
# SECURITY ALERTS
# ============================================================

@router.get("/alerts")
def list_security_alerts(
    limit: int = Query(default=100, ge=1, le=500),
    status: Optional[str] = None,
    severity: Optional[str] = None,
    detection_source: Optional[str] = None,
    case_id: Optional[str] = None,
    event_id: Optional[str] = None,
    created_from: Optional[datetime] = None,
    created_to: Optional[datetime] = None,
):
    try:
        return {
            "alerts": siem_engine.list_alerts(
                limit=limit,
                status=status,
                severity=severity,
                detection_source=detection_source,
                case_id=case_id,
                event_id=event_id,
                created_from=created_from,
                created_to=created_to,
            )
        }
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/alerts/{alert_id}")
def get_security_alert(alert_id: str):
    alert = siem_engine.get_alert(alert_id)
    if alert is None:
        raise HTTPException(status_code=404, detail="Alert not found.")
    return alert


@router.post("/alerts/{alert_id}/acknowledge")
def acknowledge_security_alert(alert_id: str, payload: AlertStatusRequest):
    try:
        return siem_engine.acknowledge_alert(alert_id, payload.actor)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/alerts/{alert_id}/assign")
def assign_security_alert(alert_id: str, payload: AlertAssignmentRequest):
    try:
        return siem_engine.assign_alert(
            alert_id,
            payload.assignee,
            payload.actor,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/alerts/{alert_id}/escalate")
def escalate_security_alert(alert_id: str, payload: AlertReasonRequest):
    try:
        return siem_engine.escalate_alert(
            alert_id,
            payload.reason,
            payload.actor,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/alerts/{alert_id}/resolve")
def resolve_security_alert(alert_id: str, payload: AlertReasonRequest):
    try:
        return siem_engine.resolve_alert(
            alert_id,
            payload.reason,
            payload.actor,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/alerts/{alert_id}/case")
def link_security_alert_case(alert_id: str, payload: AlertCaseRequest):
    try:
        return siem_engine.link_alert_to_case(
            alert_id,
            payload.case_id,
            payload.actor,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/alerts/{alert_id}/create-case")
def create_alert_case(alert_id: str, payload: AlertCreateCaseRequest):
    try:
        return siem_engine.create_case_from_alert(
            alert_id,
            payload.actor,
            payload.title,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


# ============================================================
# INVESTIGATION CASES
# ============================================================

@router.get("/cases")
def list_investigation_cases(
    limit: int = Query(default=100, ge=1, le=500),
):
    return {
        "cases": siem_engine.cases(limit=limit)
    }


# ============================================================
# SIEM DASHBOARD STATISTICS
# ============================================================

@router.get("/stats")
def get_siem_stats():
    counts = siem_engine.stats()

    return {
        **counts,
        "total_events": counts["events"],
        "total_alerts": counts["alerts"],
        "total_cases": counts["cases"],
    }


# ============================================================
# DETECTION RULES
# ============================================================

@router.get("/rules")
def get_detection_rules():
    return {
        "rules": siem_engine.RULES,
        "count": len(siem_engine.RULES),
    }


# ============================================================
# THREAT HUNTING
# ============================================================

@router.get("/hunt")
def hunt_events_get(
    q: str = Query(min_length=1, max_length=100),
    limit: int = Query(default=100, ge=1, le=500),
):
    results = siem_engine.events(
        q=q,
        limit=limit,
    )

    return {
        "query": q,
        "events": results,
        "count": len(results),
    }


@router.post("/hunt")
def hunt_events_post(payload: HuntRequest):
    results = siem_engine.events(
        q=payload.query,
        limit=payload.limit,
    )

    return {
        "query": payload.query,
        "events": results,
        "count": len(results),
    }


# ============================================================
# SYNTHETIC TRAINING SCENARIO
# ============================================================

@router.post("/demo/seed")
def seed_training_events():
    return siem_engine.seed_demo()


@router.post("/demo/create-case")
def create_training_case():
    result = siem_engine.seed_demo()

    return {
        "synthetic": True,
        "case_id": result.get("case_id"),
        "case_ids": result.get("case_ids", []),
        "cases_generated": result.get("cases_generated", 0),
        "scenario_id": result.get("scenario_id"),
    }
