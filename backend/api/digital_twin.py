
"""
CyberLab AI - Digital Twin Cyber Range API

Features:
- Create isolated simulation sessions
- Retrieve simulated infrastructure state
- Execute defensive response actions
- Validate session and asset identifiers
- Handle invalid simulation actions
- Provide API health information

Supported defensive actions:
- isolate
- patch
- restore
- monitor

This module operates through the existing
backend/services/twin_engine.py service.
"""

import logging
from typing import Literal

from fastapi import APIRouter, HTTPException, Path
from pydantic import BaseModel, Field

from ..services import twin_engine as svc


# ============================================================
# LOGGING
# ============================================================

logger = logging.getLogger(__name__)


# ============================================================
# ROUTER CONFIGURATION
# ============================================================

router = APIRouter(
    prefix="/api/twin",
    tags=["Digital Twin Cyber Range"]
)


# ============================================================
# REQUEST MODELS
# ============================================================

class CreateRequest(BaseModel):
    """
    Request model for creating a simulation session.
    """

    name: str = Field(
        default="Training Organization",
        min_length=2,
        max_length=150,
        description="Name of the simulated organization"
    )


class ActionRequest(BaseModel):
    """
    Request model for executing a defensive action.
    """

    asset_id: str = Field(
        ...,
        min_length=2,
        max_length=50,
        description="Target asset identifier"
    )

    action: Literal[
        "isolate",
        "patch",
        "restore",
        "monitor"
    ] = Field(
        ...,
        description="Defensive response action"
    )


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def validate_session_id(
    session_id: str
) -> str:
    """
    Normalize and validate a simulation session ID.
    """

    session_id = session_id.strip()

    if not session_id:
        raise HTTPException(
            status_code=422,
            detail="Simulation session ID is required."
        )

    return session_id


def handle_service_error(
    operation: str,
    exc: Exception
):
    """
    Log unexpected service errors without exposing
    internal database details to API clients.
    """

    logger.error(
        "Digital Twin %s failed: %s",
        operation,
        str(exc),
        exc_info=True
    )

    raise HTTPException(
        status_code=500,
        detail=(
            "Digital Twin operation failed. "
            "Check backend logs for details."
        )
    ) from exc


# ============================================================
# 1. CREATE DIGITAL TWIN SESSION
# ============================================================

@router.post(
    "/sessions",
    summary="Create a Digital Twin simulation",
    description=(
        "Create a new simulated organization and "
        "initialize its cyber range environment."
    ),
    status_code=201
)
def create_session(
    req: CreateRequest
):
    """
    Create a simulation session.

    Request example:
    {
        "name": "CyberLab Training Organization"
    }
    """

    organization_name = req.name.strip()

    if len(organization_name) < 2:
        raise HTTPException(
            status_code=422,
            detail=(
                "Organization name must contain "
                "at least 2 characters."
            )
        )

    try:
        result = svc.create(
            organization_name
        )

        if result is None:
            raise HTTPException(
                status_code=500,
                detail=(
                    "Simulation service did not "
                    "return a session."
                )
            )

        return result

    except HTTPException:
        raise

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        ) from exc

    except Exception as exc:
        handle_service_error(
            "session creation",
            exc
        )


# ============================================================
# 2. GET DIGITAL TWIN STATE
# ============================================================

@router.get(
    "/{session_id}/state",
    summary="Get Digital Twin simulation state",
    description=(
        "Retrieve the current simulated assets, "
        "security status and available state."
    )
)
def session_state(
    session_id: str = Path(
        ...,
        min_length=1,
        max_length=128,
        description="Simulation session identifier"
    )
):
    """
    Retrieve the current state of a simulation.

    Example:
        GET /api/twin/{session_id}/state
    """

    session_id = validate_session_id(
        session_id
    )

    try:
        result = svc.state(
            session_id
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        ) from exc

    except Exception as exc:
        handle_service_error(
            "state retrieval",
            exc
        )

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Simulation session not found."
        )

    return result


# ============================================================
# 3. EXECUTE DEFENSIVE ACTION
# ============================================================

@router.post(
    "/{session_id}/actions",
    summary="Execute a Digital Twin defensive action",
    description=(
        "Apply a defensive action to an asset "
        "inside the simulated cyber range."
    )
)
def session_action(
    req: ActionRequest,
    session_id: str = Path(
        ...,
        min_length=1,
        max_length=128,
        description="Simulation session identifier"
    )
):
    """
    Execute a simulated defensive action.

    Supported actions:
        isolate
        patch
        restore
        monitor

    Request example:
    {
        "asset_id": "workstation",
        "action": "isolate"
    }
    """

    session_id = validate_session_id(
        session_id
    )

    asset_id = req.asset_id.strip()

    if len(asset_id) < 2:
        raise HTTPException(
            status_code=422,
            detail="Valid asset ID is required."
        )

    try:
        result = svc.act(
            session_id,
            asset_id,
            req.action
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        ) from exc

    except Exception as exc:
        handle_service_error(
            "defensive action",
            exc
        )

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="Simulation session not found."
        )

    return result


# ============================================================
# 4. DIGITAL TWIN API HEALTH CHECK
# ============================================================

@router.get(
    "/health",
    summary="Digital Twin API health check"
)
def digital_twin_health():
    """
    Confirm the Digital Twin API is registered.

    This endpoint does not verify database
    connectivity or simulation availability.
    """

    return {
        "status": "ok",
        "module": "Digital Twin Cyber Range",
        "mode": "simulation",
        "supported_actions": [
            "isolate",
            "patch",
            "restore",
            "monitor"
        ],
        "endpoints": {
            "create_session": (
                "POST /api/twin/sessions"
            ),
            "session_state": (
                "GET /api/twin/{session_id}/state"
            ),
            "defensive_action": (
                "POST /api/twin/{session_id}/actions"
            )
        }
    }
