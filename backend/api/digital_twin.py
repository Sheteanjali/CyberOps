
"""
CyberLab AI - Advanced Digital Twin Cyber Range API
====================================================
File: backend/api/digital_twin.py
Version: 2.1.0

Simulation-only Digital Twin API for CyberLab AI.

Existing service integration:
    backend/services/twin_engine.py

Supported simulated defensive actions:
    isolate
    patch
    restore
    monitor

Features:
- Create isolated Digital Twin sessions
- Retrieve simulated organization infrastructure
- Apply simulated defensive actions
- Validate organization names and identifiers
- Validate service response structures
- Handle missing or expired sessions
- Protect internal service error details
- Report API capabilities
- Provide API health checks

Security boundaries:
- No real network isolation
- No real patch deployment
- No host command execution
- No production infrastructure modification

NOTE:
Simulation isolation and persistence must also be
enforced by the underlying twin_engine service.
"""

from __future__ import annotations

import logging
import re

from typing import Any, Literal

from fastapi import APIRouter, HTTPException, Path
from pydantic import BaseModel, Field, field_validator

from ..services import twin_engine as svc


# ============================================================
# CONFIGURATION
# ============================================================

API_VERSION = "2.1.0"

MODULE_NAME = "Digital Twin Cyber Range"

SIMULATION_MODE = True

SUPPORTED_ACTIONS = (
    "isolate",
    "patch",
    "restore",
    "monitor",
)

MAX_ORGANIZATION_NAME_LENGTH = 150
MAX_SESSION_ID_LENGTH = 128
MAX_ASSET_ID_LENGTH = 50

IDENTIFIER_PATTERN = re.compile(
    r"^[A-Za-z0-9_-]+$"
)

logger = logging.getLogger(__name__)


# ============================================================
# ROUTER
# ============================================================

router = APIRouter(
    prefix="/api/twin",
    tags=["Digital Twin Cyber Range"],
)


# ============================================================
# INPUT VALIDATION HELPERS
# ============================================================

def validate_identifier(
    value: Any,
    field_name: str,
    max_length: int,
) -> str:
    """
    Validate session and asset identifiers.

    Only ASCII letters, digits, hyphens,
    and underscores are permitted.
    """

    if (
        isinstance(value, bool)
        or not isinstance(value, (str, int))
    ):
        raise HTTPException(
            status_code=422,
            detail=f"{field_name} must be text.",
        )

    normalized = str(value).strip()

    if not normalized:
        raise HTTPException(
            status_code=422,
            detail=f"{field_name} is required.",
        )

    if len(normalized) > max_length:
        raise HTTPException(
            status_code=422,
            detail=(
                f"{field_name} must not exceed "
                f"{max_length} characters."
            ),
        )

    if not IDENTIFIER_PATTERN.fullmatch(normalized):
        raise HTTPException(
            status_code=422,
            detail=(
                f"{field_name} may contain only "
                "letters, numbers, hyphens, "
                "and underscores."
            ),
        )

    return normalized


def validate_session_id(
    session_id: Any,
) -> str:
    """Validate a Digital Twin session ID."""

    return validate_identifier(
        session_id,
        "Simulation session ID",
        MAX_SESSION_ID_LENGTH,
    )


def validate_asset_id(
    asset_id: Any,
) -> str:
    """Validate a simulated asset ID."""

    normalized = validate_identifier(
        asset_id,
        "Simulated asset ID",
        MAX_ASSET_ID_LENGTH,
    )

    if len(normalized) < 2:
        raise HTTPException(
            status_code=422,
            detail=(
                "Simulated asset ID must contain "
                "at least 2 characters."
            ),
        )

    return normalized


def validate_organization_name(
    name: Any,
) -> str:
    """
    Validate the simulated organization name.

    Reject control characters and empty names.
    """

    if not isinstance(name, str):
        raise HTTPException(
            status_code=422,
            detail="Organization name must be text.",
        )

    normalized = name.strip()

    if not (
        2 <= len(normalized)
        <= MAX_ORGANIZATION_NAME_LENGTH
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "Organization name must contain "
                "2 to 150 characters."
            ),
        )

    if any(
        ord(character) < 32
        or ord(character) == 127
        for character in normalized
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "Organization name contains "
                "invalid control characters."
            ),
        )

    return normalized


# ============================================================
# REQUEST MODELS
# ============================================================

class CreateRequest(BaseModel):
    """
    Create a simulated organization session.
    """

    name: str = Field(
        default="CyberLab Training Organization",
        min_length=2,
        max_length=MAX_ORGANIZATION_NAME_LENGTH,
        description="Simulated organization name",
        examples=["CyberLab Training Organization"],
    )

    @field_validator("name")
    @classmethod
    def check_name(
        cls,
        value: str,
    ) -> str:
        return validate_organization_name(value)


class ActionRequest(BaseModel):
    """
    Apply a defensive action to a simulated asset.
    """

    asset_id: str = Field(
        ...,
        min_length=2,
        max_length=MAX_ASSET_ID_LENGTH,
        description="Existing simulated asset ID",
        examples=["workstation"],
    )

    action: Literal[
        "isolate",
        "patch",
        "restore",
        "monitor",
    ] = Field(
        ...,
        description="Simulated defensive action",
        examples=["isolate"],
    )

    @field_validator("asset_id")
    @classmethod
    def check_asset_id(
        cls,
        value: str,
    ) -> str:
        return validate_asset_id(value)


# ============================================================
# SERVICE ERROR HANDLING
# ============================================================

def handle_service_error(
    operation: str,
    exc: Exception,
) -> None:
    """
    Log unexpected service failures without
    exposing implementation details to clients.
    """

    logger.error(
        "Digital Twin operation failed: %s",
        operation,
        exc_info=(
            type(exc),
            exc,
            exc.__traceback__,
        ),
    )

    raise HTTPException(
        status_code=500,
        detail=(
            "Digital Twin service operation failed. "
            "Check backend logs for details."
        ),
    ) from exc


def handle_validation_error(
    exc: ValueError,
) -> None:
    """
    Translate service validation errors.

    Missing sessions and assets return HTTP 404.
    Invalid action/state transitions return HTTP 400.
    """

    message = str(exc).strip()
    normalized = message.lower()

    missing_phrases = (
        "not found",
        "does not exist",
        "expired",
        "unknown session",
        "invalid session",
        "unknown asset",
        "missing asset",
    )

    if any(
        phrase in normalized
        for phrase in missing_phrases
    ):
        raise HTTPException(
            status_code=404,
            detail=(
                "Simulation session or asset "
                "was not found or has expired."
            ),
        ) from exc

    logger.warning(
        "Digital Twin validation failure: %s",
        message,
    )

    raise HTTPException(
        status_code=400,
        detail=(
            "Invalid simulation operation "
            "or state transition."
        ),
    ) from exc


def validate_service_response(
    result: Any,
    operation: str,
) -> dict[str, Any]:
    """
    Verify the service returns a dictionary.

    Preserve the original service response.
    """

    if result is None:
        raise HTTPException(
            status_code=502,
            detail=(
                f"Digital Twin {operation} "
                "returned no response."
            ),
        )

    if not isinstance(result, dict):
        logger.error(
            "Digital Twin %s returned %s",
            operation,
            type(result).__name__,
        )

        raise HTTPException(
            status_code=502,
            detail=(
                "Digital Twin service returned "
                "an invalid response."
            ),
        )

    return result


# ============================================================
# SERVICE EXECUTION
# ============================================================

def _execute_service(
    operation: str,
    callback,
    *args,
) -> dict:
    """
    Centralize service execution and error handling.
    """

    try:
        result = callback(*args)

    except HTTPException:
        raise

    except (KeyError, LookupError) as exc:
        raise HTTPException(
            status_code=404,
            detail=(
                "Simulation session or asset "
                "was not found."
            ),
        ) from exc

    except ValueError as exc:
        handle_validation_error(exc)

    except Exception as exc:
        handle_service_error(
            operation,
            exc,
        )

    if result is None and operation in (
        "state retrieval",
        "defensive action",
    ):
        raise HTTPException(
            status_code=404,
            detail=(
                "Simulation session or asset "
                "was not found or has expired."
            ),
        )

    return validate_service_response(
        result,
        operation,
    )


# ============================================================
# 1. CREATE DIGITAL TWIN SESSION
# ============================================================

@router.post(
    "/sessions",
    status_code=201,
    summary="Create a Digital Twin simulation",
    description=(
        "Create a simulated organization and "
        "initialize its cyber range environment."
    ),
)
def create_session(req: CreateRequest):
    """
    POST /api/twin/sessions

    Example:
        {
            "name": "CyberLab Training Organization"
        }
    """

    name = validate_organization_name(
        req.name
    )

    result = _execute_service(
        "session creation",
        svc.create,
        name,
    )

    logger.info(
        "Digital Twin simulation session created."
    )

    return result


@router.get(
    "/sessions",
    summary="List saved Digital Twin sessions",
)
def list_sessions():
    return svc.list_sessions()


# ============================================================
# 2. RETRIEVE DIGITAL TWIN STATE
# ============================================================

@router.get(
    "/{session_id}/state",
    summary="Get Digital Twin simulation state",
    description=(
        "Retrieve simulated assets, security "
        "status, and infrastructure state."
    ),
)
def session_state(
    session_id: str = Path(
        ...,
        min_length=1,
        max_length=MAX_SESSION_ID_LENGTH,
        description="Digital Twin session identifier",
    ),
):
    """
    GET /api/twin/{session_id}/state
    """

    normalized_id = validate_session_id(
        session_id
    )

    return _execute_service(
        "state retrieval",
        svc.state,
        normalized_id,
    )


# ============================================================
# 3. SIMULATED DEFENSIVE ACTION
# ============================================================

@router.post(
    "/{session_id}/actions",
    summary="Execute a simulated defensive action",
    description=(
        "Apply a simulated defensive response "
        "to an asset inside the Digital Twin."
    ),
)
def session_action(
    req: ActionRequest,
    session_id: str = Path(
        ...,
        min_length=1,
        max_length=MAX_SESSION_ID_LENGTH,
        description="Digital Twin session identifier",
    ),
):
    """
    POST /api/twin/{session_id}/actions

    Example:
        {
            "asset_id": "workstation",
            "action": "isolate"
        }
    """

    normalized_id = validate_session_id(
        session_id
    )

    asset_id = validate_asset_id(
        req.asset_id
    )

    if req.action not in SUPPORTED_ACTIONS:
        raise HTTPException(
            status_code=422,
            detail="Unsupported defensive action.",
        )

    return _execute_service(
        "defensive action",
        svc.act,
        normalized_id,
        asset_id,
        req.action,
    )


# ============================================================
# 4. DIGITAL TWIN CAPABILITIES
# ============================================================

@router.get(
    "/capabilities",
    summary="Get Digital Twin module capabilities",
)
def digital_twin_capabilities():
    """
    Report declared API capabilities.

    Does not inspect the service's live sessions.
    """

    return {
        "module": MODULE_NAME,
        "version": API_VERSION,
        "mode": "simulation",
        "simulation_only": SIMULATION_MODE,
        "supported_actions": list(
            SUPPORTED_ACTIONS
        ),
        "features": {
            "create_simulation": True,
            "retrieve_state": True,
            "defensive_actions": True,
            "identifier_validation": True,
            "response_validation": True,
            "real_device_modification": False,
            "real_network_isolation": False,
            "real_patch_deployment": False,
            "host_command_execution": False,
        },
        "limits": {
            "max_organization_name_length": (
                MAX_ORGANIZATION_NAME_LENGTH
            ),
            "max_session_id_length": (
                MAX_SESSION_ID_LENGTH
            ),
            "max_asset_id_length": (
                MAX_ASSET_ID_LENGTH
            ),
        },
        "endpoints": {
            "create": "POST /api/twin/sessions",
            "state": "GET /api/twin/{session_id}/state",
            "action": "POST /api/twin/{session_id}/actions",
            "capabilities": "GET /api/twin/capabilities",
            "health": "GET /api/twin/health",
        },
        "limitations": [
            "Simulation actions do not affect real assets.",
            "No real network isolation is performed.",
            "No real software patches are deployed.",
            "No host commands are executed by this API.",
            "Session storage and expiry depend on twin_engine.",
        ],
    }


# ============================================================
# 5. DIGITAL TWIN HEALTH CHECK
# ============================================================

@router.get(
    "/health",
    summary="Digital Twin API health check",
)
def digital_twin_health():
    """
    Confirm API registration.

    Does not verify:
        - Session storage
        - Database connectivity
        - Existing simulated assets
        - Simulation persistence
    """

    return {
        "status": "ok",
        "module": MODULE_NAME,
        "version": API_VERSION,
        "mode": "simulation",
        "service": "backend.services.twin_engine",
        "supported_actions": list(
            SUPPORTED_ACTIONS
        ),
        "database_checked": False,
        "session_storage_checked": False,
        "endpoints": {
            "create_session": "POST /api/twin/sessions",
            "list_sessions": "GET /api/twin/sessions",
            "session_state": (
                "GET /api/twin/{session_id}/state"
            ),
            "defensive_action": (
                "POST /api/twin/{session_id}/actions"
            ),
            "capabilities": "GET /api/twin/capabilities",
            "health": "GET /api/twin/health",
        },
    }


# ============================================================
# END OF FILE
# ============================================================
