
from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel, Field

from ..services import siem_engine as svc


# ============================================================
# CYBERLAB AI - MINI SIEM API
# ============================================================

router = APIRouter(
    prefix="/api/siem",
    tags=["Mini-SIEM"]
)


# ============================================================
# REQUEST MODELS
# ============================================================

class EventIn(BaseModel):
    source: str = Field(
        ...,
        min_length=2,
        max_length=100
    )

    event_type: str = Field(
        ...,
        min_length=2,
        max_length=100
    )

    severity: Literal[
        "info",
        "low",
        "medium",
        "high",
        "critical"
    ] = "info"

    source_ip: str | None = Field(
        default=None,
        max_length=45
    )

    destination_ip: str | None = Field(
        default=None,
        max_length=45
    )

    username: str | None = Field(
        default=None,
        max_length=150
    )

    hostname: str | None = Field(
        default=None,
        max_length=255
    )

    description: str | None = Field(
        default=None,
        max_length=2000
    )

    raw_payload: dict[str, Any] = Field(
        default_factory=dict
    )

    risk_score: int = Field(
        default=0,
        ge=0,
        le=100
    )


class HuntRequest(BaseModel):
    query: str = Field(
        ...,
        min_length=1,
        max_length=100
    )

    limit: int = Field(
        default=100,
        ge=1,
        le=500
    )


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def event_to_dict(event: Any) -> dict:
    """
    Convert an event into a JSON-compatible dictionary.
    """

    if isinstance(event, dict):
        return event

    if hasattr(event, "to_dict"):
        return event.to_dict()

    raise TypeError(
        "SIEM engine returned an unsupported event type."
    )


def normalize_events(items: Any) -> list:
    """
    Normalize SIEM engine event results.
    """

    if items is None:
        return []

    if isinstance(items, dict):
        if "events" in items:
            items = items["events"]
        else:
            raise TypeError(
                "Expected an event list or an events dictionary."
            )

    return [
        event_to_dict(event)
        for event in items
    ]


# ============================================================
# 1. SECURITY EVENT INGESTION
# ============================================================

@router.post("/ingest")
def ingest(event: EventIn):
    """
    Ingest a security event into Mini-SIEM.

    Detection and alert generation are handled
    by the SIEM service.
    """

    try:
        return svc.ingest(
            event.model_dump()
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )


# ============================================================
# 2. LIST SECURITY EVENTS
# ============================================================

@router.get("/events")
def events(
    limit: int = Query(
        default=100,
        ge=1,
        le=500
    ),

    event_type: str | None = Query(
        default=None,
        max_length=100
    ),

    source_ip: str | None = Query(
        default=None,
        max_length=45
    ),

    q: str | None = Query(
        default=None,
        max_length=100
    )
):
    """
    Retrieve stored security events.

    Supports filtering by event type,
    source IP and search query.
    """

    result = svc.events(
        limit=limit,
        event_type=event_type,
        source_ip=source_ip,
        q=q
    )

    return {
        "events": normalize_events(result)
    }


# ============================================================
# 3. THREAT HUNTING - GET
# ============================================================

@router.get("/hunt")
def hunt(
    q: str = Query(
        default="",
        max_length=100
    ),

    limit: int = Query(
        default=100,
        ge=1,
        le=500
    )
):
    """
    Search SIEM events through GET requests.

    Example:
    /api/siem/hunt?q=failed_login
    """

    result = svc.events(
        limit=limit,
        q=q
    )

    normalized = normalize_events(result)

    return {
        "query": q,
        "total": len(normalized),
        "events": normalized
    }


# ============================================================
# 4. THREAT HUNTING - POST
# ============================================================

@router.post("/hunt")
def hunt_post(request: HuntRequest):
    """
    Frontend-compatible threat hunting endpoint.

    Example request:

    {
        "query": "failed_login",
        "limit": 100
    }
    """

    result = svc.events(
        limit=request.limit,
        q=request.query
    )

    normalized = normalize_events(result)

    return {
        "query": request.query,
        "total": len(normalized),
        "events": normalized
    }


# ============================================================
# 5. SECURITY ALERTS
# ============================================================

@router.get("/alerts")
def alerts(
    limit: int = Query(
        default=100,
        ge=1,
        le=500
    )
):
    """
    Retrieve security alerts generated by
    the SIEM detection engine.
    """

    return {
        "alerts": svc.alerts(limit)
    }


# ============================================================
# 6. INVESTIGATION CASES
# ============================================================

@router.get("/cases")
def cases(
    limit: int = Query(
        default=100,
        ge=1,
        le=500
    )
):
    """
    Retrieve investigation cases created
    by the SIEM service.
    """

    return {
        "cases": svc.cases(limit)
    }


# ============================================================
# 7. SIEM DASHBOARD STATISTICS
# ============================================================

@router.get("/stats")
def stats():
    """
    Retrieve SIEM dashboard statistics.

    Values come directly from the service,
    not from hardcoded demo counters.
    """

    return svc.stats()


# ============================================================
# 8. DETECTION RULES
# ============================================================

@router.get("/rules")
def rules():
    """
    Retrieve configured SIEM detection rules.
    """

    return {
        "rules": svc.RULES
    }


# ============================================================
# 9. DEMO DATA GENERATION
# ============================================================

@router.post("/demo/seed")
def demo_seed():
    """
    Insert synthetic security events for
    local cybersecurity training.

    This endpoint must not be used to claim
    that real attacks have occurred.
    """

    return svc.seed_demo()


# ============================================================
# 10. SIEM HEALTH CHECK
# ============================================================

@router.get("/health")
def siem_health():
    """
    Check whether the SIEM service is accessible.
    """

    return {
        "status": "ok",
        "module": "Mini-SIEM",
        "mode": "defensive_security_monitoring",
        "available_endpoints": [
            "/api/siem/ingest",
            "/api/siem/events",
            "/api/siem/hunt",
            "/api/siem/alerts",
            "/api/siem/cases",
            "/api/siem/stats",
            "/api/siem/rules",
            "/api/siem/demo/seed"
        ]
    }
