
"""
CyberLab AI - Advanced Cyber Range API
======================================

Module: backend/api/advanced_range.py
Version: 3.2.0

Features:
- Cyber Range scenario catalog
- Simulation session management
- Forensic evidence inspection
- Defensive decision making
- Simulated incident containment
- Purple Team defense experiments
- Attack graph visualization
- SOC analyst recommendations
- Investigation reports
- Analyst casebook and notes
- Input validation and error handling

All security operations are simulated.
No real attacks or containment actions are executed.

Engine:
    backend/advanced_range.py
"""

from __future__ import annotations

import logging
import math
from typing import Any

from fastapi import APIRouter, HTTPException, Path
from pydantic import BaseModel, Field, field_validator

from backend import advanced_range as engine


# ============================================================
# CONFIGURATION
# ============================================================

API_VERSION = "3.2.0"

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/range",
    tags=["Advanced Cyber Range"],
)

MAX_SESSION_ID_LENGTH = 128
MAX_EVENT_ID_LENGTH = 128
MAX_SCENARIO_ID_LENGTH = 128
MAX_NOTE_LENGTH = 1200

ALLOWED_DEFENSE_PARAMETERS = {
    "response_delay",
    "control_effectiveness",
    "detection_sensitivity",
}


# ============================================================
# VALIDATION HELPERS
# ============================================================

def required_identifier(
    value: str,
    field_name: str,
    maximum: int = 128,
) -> str:
    """
    Validate required string identifiers.
    """

    if not isinstance(value, str):
        raise ValueError(
            f"{field_name} must be a string."
        )

    value = value.strip()

    if not value:
        raise ValueError(
            f"{field_name} is required."
        )

    if len(value) > maximum:
        raise ValueError(
            f"{field_name} exceeds {maximum} characters."
        )

    if any(
        ord(character) < 32
        for character in value
    ):
        raise ValueError(
            f"{field_name} contains invalid characters."
        )

    return value


def validate_path_identifier(
    value: str,
    field_name: str,
) -> str:
    """
    Validate identifiers supplied through URL paths.
    """

    try:
        return required_identifier(
            value,
            field_name,
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc


# ============================================================
# REQUEST MODELS
# ============================================================

class StartRequest(BaseModel):
    """
    Start a new simulated Cyber Range session.
    """

    scenario_id: str = Field(
        ...,
        min_length=1,
        max_length=MAX_SCENARIO_ID_LENGTH,
    )

    lab_id: str | None = Field(
        default=None,
        max_length=128,
    )

    seed: int | None = Field(
        default=None,
        ge=0,
        lt=2**31,
    )

    @field_validator("scenario_id")
    @classmethod
    def check_scenario_id(cls, value: str) -> str:
        return required_identifier(
            value,
            "Scenario ID",
            MAX_SCENARIO_ID_LENGTH,
        )

    @field_validator("lab_id")
    @classmethod
    def check_lab_id(
        cls,
        value: str | None,
    ) -> str | None:

        if value is None:
            return None

        return required_identifier(
            value,
            "Lab ID",
        )


class EventRequest(BaseModel):
    """
    Identify an event in an existing session.
    """

    session_id: str = Field(
        ...,
        min_length=1,
        max_length=MAX_SESSION_ID_LENGTH,
    )

    event_id: str = Field(
        ...,
        min_length=1,
        max_length=MAX_EVENT_ID_LENGTH,
    )

    @field_validator("session_id", "event_id")
    @classmethod
    def check_identifiers(
        cls,
        value: str,
    ) -> str:
        return required_identifier(
            value,
            "Identifier",
        )


class DecisionRequest(EventRequest):
    """
    Choose a simulated defensive action.
    """

    action: str = Field(
        ...,
        min_length=1,
        max_length=200,
    )

    @field_validator("action")
    @classmethod
    def check_action(cls, value: str) -> str:
        return required_identifier(
            value,
            "Defensive action",
            200,
        )


class DefenseTestRequest(BaseModel):
    """
    Run a seeded Purple Team defense experiment.
    """

    session_id: str = Field(
        ...,
        min_length=1,
        max_length=MAX_SESSION_ID_LENGTH,
    )

    parameters: dict[str, float] = Field(
        default_factory=dict,
    )

    repeats: int = Field(
        default=10,
        ge=1,
        le=30,
    )

    @field_validator("session_id")
    @classmethod
    def check_session_id(
        cls,
        value: str,
    ) -> str:
        return required_identifier(
            value,
            "Session ID",
        )

    @field_validator("parameters")
    @classmethod
    def check_parameters(
        cls,
        values: dict[str, float],
    ) -> dict[str, float]:

        unknown = (
            set(values)
            - ALLOWED_DEFENSE_PARAMETERS
        )

        if unknown:
            raise ValueError(
                "Unsupported defense parameter(s): "
                + ", ".join(sorted(unknown))
            )

        for key, value in values.items():

            if not math.isfinite(value):
                raise ValueError(
                    f"{key} must be finite."
                )

            if key == "response_delay":
                if not 0 <= value <= 120:
                    raise ValueError(
                        "response_delay must be between "
                        "0 and 120."
                    )

            else:
                if not 0 <= value <= 1:
                    raise ValueError(
                        f"{key} must be between 0 and 1."
                    )

        return values


class CaseNoteRequest(BaseModel):
    """
    Add an analyst investigation note.
    """

    text: str = Field(
        ...,
        min_length=1,
        max_length=MAX_NOTE_LENGTH,
    )

    event_id: str | None = Field(
        default=None,
        max_length=MAX_EVENT_ID_LENGTH,
    )

    @field_validator("text")
    @classmethod
    def check_note(cls, value: str) -> str:

        value = value.strip()

        if not value:
            raise ValueError(
                "Investigation note cannot be empty."
            )

        return value

    @field_validator("event_id")
    @classmethod
    def check_event_id(
        cls,
        value: str | None,
    ) -> str | None:

        if value is None:
            return None

        return required_identifier(
            value,
            "Event ID",
            MAX_EVENT_ID_LENGTH,
        )


# ============================================================
# ENGINE EXECUTION
# ============================================================

def run_engine(
    function,
    *args: Any,
    **kwargs: Any,
):
    """
    Execute the existing simulation engine.

    Known validation errors return HTTP 400.

    Unexpected failures are logged without
    exposing internal application details.
    """

    try:
        return function(
            *args,
            **kwargs,
        )

    except HTTPException:
        raise

    except (ValueError, KeyError) as exc:

        logger.warning(
            "Cyber Range request rejected: %s",
            exc,
        )

        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    except Exception as exc:

        logger.exception(
            "Unexpected Advanced Cyber Range failure"
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Advanced Cyber Range operation failed. "
                "Check backend logs."
            ),
        ) from exc


# ============================================================
# 1. SCENARIO CATALOG
# ============================================================

@router.get(
    "/catalog",
    summary="List available Cyber Range scenarios",
)
def catalog():
    return run_engine(
        engine.catalog
    )


# ============================================================
# 2. HEALTH CHECK
# ============================================================

@router.get(
    "/health",
    summary="Advanced Cyber Range health",
)
def health():
    return run_engine(
        engine.health
    )


# ============================================================
# 3. START SCENARIO
# ============================================================

@router.post(
    "/start",
    summary="Start a simulated Cyber Range scenario",
)
def start(data: StartRequest):

    return run_engine(
        engine.start,
        data.scenario_id,
        lab_id=data.lab_id,
        seed=data.seed,
    )


# ============================================================
# 4. INSPECT FORENSIC EVIDENCE
# ============================================================

@router.post(
    "/inspect",
    summary="Inspect a simulated security event",
)
def inspect(data: EventRequest):

    return run_engine(
        engine.inspect,
        data.session_id,
        data.event_id,
    )


# ============================================================
# 5. DEFENSIVE CONTROL OPTIONS
# ============================================================

@router.get(
    "/{session_id}/events/{event_id}/options",
    summary="Get defensive control options",
)
def options(
    session_id: str = Path(...),
    event_id: str = Path(...),
):

    session_id = validate_path_identifier(
        session_id,
        "Session ID",
    )

    event_id = validate_path_identifier(
        event_id,
        "Event ID",
    )

    return run_engine(
        engine.decision_options,
        session_id,
        event_id,
    )


# ============================================================
# 6. BLUE TEAM DECISION
# ============================================================

@router.post(
    "/decide",
    summary="Choose a defensive security control",
)
def decide(data: DecisionRequest):

    return run_engine(
        engine.decide,
        data.session_id,
        data.event_id,
        data.action,
    )


# ============================================================
# 7. SIMULATED CONTAINMENT
# ============================================================

@router.post(
    "/contain",
    summary="Perform simulated incident containment",
)
def contain(data: EventRequest):

    return run_engine(
        engine.contain,
        data.session_id,
        data.event_id,
    )


# ============================================================
# 8. PURPLE TEAM EXPERIMENT
# ============================================================

@router.post(
    "/experiment",
    summary="Run a simulated defense experiment",
)
def experiment(data: DefenseTestRequest):

    return run_engine(
        engine.experiment,
        data.session_id,
        parameters=data.parameters,
        repeats=data.repeats,
    )


# ============================================================
# 9. SESSION STATUS
# ============================================================

@router.get(
    "/{session_id}/status",
    summary="Get Cyber Range session status",
)
def status(session_id: str):

    session_id = validate_path_identifier(
        session_id,
        "Session ID",
    )

    return run_engine(
        engine.status,
        session_id,
    )


# ============================================================
# 10. ATTACK GRAPH
# ============================================================

@router.get(
    "/{session_id}/graph",
    summary="Get simulated attack graph",
)
def graph(session_id: str):

    session_id = validate_path_identifier(
        session_id,
        "Session ID",
    )

    return run_engine(
        engine.graph,
        session_id,
    )


# ============================================================
# 11. SOC RECOMMENDATIONS
# ============================================================

@router.get(
    "/{session_id}/recommendations",
    summary="Get defensive investigation recommendations",
)
def recommendations(session_id: str):

    session_id = validate_path_identifier(
        session_id,
        "Session ID",
    )

    return run_engine(
        engine.recommendations,
        session_id,
    )


# ============================================================
# 12. INVESTIGATION REPORT
# ============================================================

@router.get(
    "/{session_id}/report",
    summary="Generate Cyber Range investigation report",
)
def report(session_id: str):

    session_id = validate_path_identifier(
        session_id,
        "Session ID",
    )

    return run_engine(
        engine.report,
        session_id,
    )


# ============================================================
# 13. ANALYST CASEBOOK
# ============================================================

@router.get(
    "/{session_id}/casebook",
    summary="Get SOC analyst casebook",
)
def casebook(session_id: str):

    session_id = validate_path_identifier(
        session_id,
        "Session ID",
    )

    return run_engine(
        engine.casebook,
        session_id,
    )


# ============================================================
# 14. ADD INVESTIGATION NOTE
# ============================================================

@router.post(
    "/{session_id}/casebook/notes",
    summary="Add SOC investigation note",
)
def add_case_note(
    data: CaseNoteRequest,
    session_id: str,
):

    session_id = validate_path_identifier(
        session_id,
        "Session ID",
    )

    return run_engine(
        engine.add_case_note,
        session_id,
        data.text,
        event_id=data.event_id,
    )


# ============================================================
# 15. RESET SIMULATION
# ============================================================

@router.post(
    "/{session_id}/reset",
    summary="Reset Cyber Range session",
)
def reset(session_id: str):

    session_id = validate_path_identifier(
        session_id,
        "Session ID",
    )

    return run_engine(
        engine.reset,
        session_id,
    )


# ============================================================
# 16. RELEASE SIMULATION
# ============================================================

@router.delete(
    "/{session_id}",
    summary="Release Cyber Range session",
)
def release(session_id: str):

    session_id = validate_path_identifier(
        session_id,
        "Session ID",
    )

    return run_engine(
        engine.release,
        session_id,
    )


# ============================================================
# END OF ADVANCED CYBER RANGE API v3.2
# ============================================================
