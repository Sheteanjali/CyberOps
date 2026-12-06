
"""
CyberLab AI - Advanced Digital Twin Cyber Range Engine
=======================================================
File: backend/services/twin_engine.py
Version: 2.2.0

Persistent, state-only cybersecurity training simulation.

Features:
- Simulated enterprise infrastructure
- Persistent Digital Twin sessions
- Synthetic phishing-to-endpoint-compromise scenario
- Defensive action simulation
- Isolation, patching, restoration and monitoring
- Repeat-action protection
- Risk-based defender scoring
- Synthetic security posture calculation
- Incident timeline
- Persistent action history
- Database audit logging
- Validated simulation state
- Safe session and asset lookup
- Atomic database updates

IMPORTANT:
- No real network scanning
- No real host command execution
- No production infrastructure modification
- No real endpoint isolation
- No actual patch deployment
- No malware execution

All actions update synthetic database state only.
"""

from __future__ import annotations

import copy
import logging
import math
import re

from datetime import datetime, timezone
from typing import Any

from ..database import db_session, init_db
from ..models.advanced import TwinSession, AuditEntry


ENGINE_VERSION = "2.2.0"

logger = logging.getLogger(__name__)


# ============================================================
# CONFIGURATION
# ============================================================

ACTIONS = {
    "isolate",
    "patch",
    "restore",
    "monitor",
}

MAX_TIMELINE_ENTRIES = 200
MAX_ACTION_HISTORY = 1000
MAX_SCORE = 100

MAX_ORGANIZATION_NAME_LENGTH = 150
MAX_SESSION_ID_LENGTH = 128
MAX_ASSET_ID_LENGTH = 50

IDENTIFIER_PATTERN = re.compile(
    r"^[A-Za-z0-9_-]+$"
)

ATTACK_PROGRESS_REDUCTION = {
    "isolate": 15,
    "patch": 10,
    "restore": 10,
    "monitor": 2,
}

DEFENDER_SCORE_REWARD = {
    "isolate": 15,
    "patch": 12,
    "restore": 20,
    "monitor": 5,
}

CRITICALITY_WEIGHTS = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


# ============================================================
# INITIAL SIMULATION STATE
# ============================================================

INITIAL = {
    "assets": [
        {
            "id": "mail",
            "name": "Mail Gateway",
            "type": "email_security",
            "compromised": False,
            "isolated": False,
            "patched": False,
            "monitored": False,
            "criticality": "high",
        },
        {
            "id": "workstation",
            "name": "Employee Workstation",
            "type": "endpoint",
            "compromised": True,
            "isolated": False,
            "patched": False,
            "monitored": False,
            "criticality": "medium",
        },
        {
            "id": "server",
            "name": "Application Server",
            "type": "application_server",
            "compromised": False,
            "isolated": False,
            "patched": False,
            "monitored": False,
            "criticality": "critical",
        },
    ],
    "attacker_progress": 35,
    "defender_score": 0,
    "timeline": [
        "Synthetic phishing scenario initialized"
    ],
    "scenario": {
        "name": "Phishing to Endpoint Compromise",
        "description": (
            "A synthetic phishing scenario where an "
            "employee workstation is initially compromised. "
            "Analysts must investigate and apply "
            "simulated defensive actions."
        ),
        "synthetic": True,
    },
    "actions_taken": [],
    "status": "active",
}


# ============================================================
# TIME AND NUMBER HELPERS
# ============================================================

def utc_now() -> str:
    """Return an ISO-8601 UTC timestamp."""

    return datetime.now(
        timezone.utc
    ).isoformat()


def clamp(
    value: Any,
    minimum: float = 0,
    maximum: float = MAX_SCORE,
) -> float:
    """
    Clamp a finite numeric value.

    Reject booleans, NaN, infinity and
    non-numeric values.
    """

    if isinstance(value, bool):
        raise ValueError(
            "Simulation score must be numeric."
        )

    try:
        number = float(value)
    except (
        TypeError,
        ValueError,
        OverflowError,
    ) as exc:
        raise ValueError(
            "Simulation score must be numeric."
        ) from exc

    if not math.isfinite(number):
        raise ValueError(
            "Simulation score must be finite."
        )

    return max(
        minimum,
        min(maximum, number),
    )


def _score(value: Any) -> int:
    return int(
        round(clamp(value))
    )


# ============================================================
# INPUT VALIDATION
# ============================================================

def validate_identifier(
    value: Any,
    label: str,
    max_length: int,
    minimum_length: int = 1,
) -> str:
    """
    Validate session and asset identifiers.
    """

    if (
        isinstance(value, bool)
        or not isinstance(value, (str, int))
    ):
        raise ValueError(
            f"{label} must be a string or integer."
        )

    normalized = str(value).strip()

    if not (
        minimum_length <= len(normalized) <= max_length
    ):
        raise ValueError(
            f"{label} must contain "
            f"{minimum_length} to {max_length} characters."
        )

    if not IDENTIFIER_PATTERN.fullmatch(
        normalized
    ):
        raise ValueError(
            f"{label} contains invalid characters."
        )

    return normalized


def validate_organization_name(
    name: Any,
) -> str:
    """
    Validate a synthetic organization name.
    """

    if not isinstance(name, str):
        raise ValueError(
            "Organization name must be text."
        )

    normalized = name.strip()

    if not (
        2 <= len(normalized)
        <= MAX_ORGANIZATION_NAME_LENGTH
    ):
        raise ValueError(
            "Organization name must contain "
            "2 to 150 characters."
        )

    if any(
        ord(character) < 32
        or ord(character) == 127
        for character in normalized
    ):
        raise ValueError(
            "Organization name contains "
            "invalid control characters."
        )

    return normalized


# ============================================================
# ASSET HELPERS
# ============================================================

def find_asset(
    assets: list[dict],
    asset_id: str,
):
    """
    Locate an existing simulated asset.
    """

    return next(
        (
            asset
            for asset in assets
            if isinstance(asset, dict)
            and asset.get("id") == asset_id
        ),
        None,
    )


def append_timeline(
    state: dict,
    message: str,
) -> None:
    """
    Append a simulation event while
    retaining a bounded timeline.
    """

    timeline = state.get(
        "timeline", []
    )

    if not isinstance(timeline, list):
        raise ValueError(
            "Simulation timeline is invalid."
        )

    timeline = list(timeline)

    timeline.append(
        str(message)
    )

    state["timeline"] = timeline[
        -MAX_TIMELINE_ENTRIES:
    ]


# ============================================================
# SIMULATION STATE VALIDATION
# ============================================================

def validate_state(
    state: Any,
) -> dict:
    """
    Validate stored simulation data.

    Existing session state is not silently
    replaced with a fresh scenario.
    """

    if not isinstance(state, dict):
        raise ValueError(
            "Simulation state is invalid."
        )

    assets = state.get("assets")

    if not isinstance(assets, list):
        raise ValueError(
            "Simulation assets are invalid."
        )

    asset_ids = set()

    for asset in assets:
        if not isinstance(asset, dict):
            raise ValueError(
                "Simulation asset record is invalid."
            )

        asset_id = validate_identifier(
            asset.get("id"),
            "Simulated asset ID",
            MAX_ASSET_ID_LENGTH,
            minimum_length=2,
        )

        if asset_id in asset_ids:
            raise ValueError(
                "Duplicate simulated asset ID."
            )

        asset_ids.add(asset_id)

        for field in (
            "compromised",
            "isolated",
            "patched",
            "monitored",
        ):
            if not isinstance(
                asset.get(field),
                bool,
            ):
                raise ValueError(
                    f"Asset {asset_id} has invalid "
                    f"{field} state."
                )

    for field in (
        "attacker_progress",
        "defender_score",
    ):
        clamp(
            state.get(field)
        )

    if not isinstance(
        state.get("timeline"),
        list,
    ):
        raise ValueError(
            "Simulation timeline is invalid."
        )

    if not isinstance(
        state.get("actions_taken"),
        list,
    ):
        raise ValueError(
            "Simulation action history is invalid."
        )

    if not isinstance(
        state.get("scenario"),
        dict,
    ):
        raise ValueError(
            "Simulation scenario is invalid."
        )

    if state.get("status") not in (
        "active",
        "completed",
        "expired",
    ):
        raise ValueError(
            "Simulation session status is invalid."
        )

    return state


# ============================================================
# SECURITY POSTURE CALCULATION
# ============================================================

def calculate_security_posture(
    assets: list[dict],
) -> dict:
    """
    Calculate synthetic security posture.

    Training heuristic:
        Baseline: 50
        Patched: +20
        Monitored: +10
        Isolated: +10
        Compromised: -40

    This is not a real vulnerability assessment.
    """

    if not assets:
        return {
            "score": 0,
            "level": "unknown",
            "method": "synthetic_training_heuristic",
        }

    total = 0

    for asset in assets:
        score = 50

        if asset.get("patched"):
            score += 20

        if asset.get("monitored"):
            score += 10

        if asset.get("isolated"):
            score += 10

        if asset.get("compromised"):
            score -= 40

        total += _score(score)

    average = int(
        round(total / len(assets))
    )

    if average >= 85:
        level = "strong"
    elif average >= 65:
        level = "moderate"
    elif average >= 40:
        level = "weak"
    else:
        level = "critical"

    return {
        "score": average,
        "level": level,
        "method": "synthetic_training_heuristic",
        "real_world_assessment": False,
    }


# ============================================================
# SYNTHETIC RISK CALCULATION
# ============================================================

def calculate_risk(
    assets: list[dict],
    attacker_progress: Any,
) -> dict:
    """
    Calculate synthetic organizational risk.

    Risk is derived from attacker progress
    and weighted compromised assets.
    """

    compromised_weight = 0

    for asset in assets:
        if asset.get("compromised"):
            criticality = str(
                asset.get("criticality", "low")
            ).lower()

            compromised_weight += (
                CRITICALITY_WEIGHTS.get(
                    criticality, 1
                ) * 10
            )

    score = _score(
        clamp(attacker_progress)
        + compromised_weight
    )

    if score >= 85:
        level = "critical"
    elif score >= 65:
        level = "high"
    elif score >= 35:
        level = "medium"
    else:
        level = "low"

    return {
        "score": score,
        "level": level,
        "method": "synthetic_training_heuristic",
        "real_world_assessment": False,
    }


# ============================================================
# ENRICH SIMULATION STATE
# ============================================================

def enrich_state(
    state: dict,
) -> dict:
    """
    Add calculated metrics to a copy
    of the stored simulation state.
    """

    validate_state(state)

    result = copy.deepcopy(
        state
    )

    assets = result["assets"]

    result["security_posture"] = (
        calculate_security_posture(
            assets
        )
    )

    result["risk_assessment"] = (
        calculate_risk(
            assets,
            result["attacker_progress"],
        )
    )

    result["asset_summary"] = {
        "total": len(assets),
        "compromised": sum(
            asset["compromised"]
            for asset in assets
        ),
        "isolated": sum(
            asset["isolated"]
            for asset in assets
        ),
        "patched": sum(
            asset["patched"]
            for asset in assets
        ),
        "monitored": sum(
            asset["monitored"]
            for asset in assets
        ),
    }

    result["simulation_metadata"] = {
        "engine_version": ENGINE_VERSION,
        "simulation_only": True,
        "real_actions_executed": False,
        "scoring_method": (
            "deterministic_training_heuristic"
        ),
    }

    return result


# ============================================================
# DEFENSIVE ACTION VALIDATION
# ============================================================

def validate_action(
    asset: dict,
    action: str,
) -> None:
    """
    Reject unsupported or repeated actions.

    Restoration requires isolation and
    an existing compromised asset.
    """

    if action not in ACTIONS:
        raise ValueError(
            "Unknown defensive action."
        )

    if action == "isolate":
        if asset.get("isolated"):
            raise ValueError(
                "Asset is already isolated."
            )

    elif action == "patch":
        if asset.get("patched"):
            raise ValueError(
                "Asset is already patched."
            )

    elif action == "restore":
        if not asset.get("isolated"):
            raise ValueError(
                "Isolate the asset before "
                "simulated restoration."
            )

        if not asset.get("compromised"):
            raise ValueError(
                "Asset is not compromised."
            )

    elif action == "monitor":
        if asset.get("monitored"):
            raise ValueError(
                "Asset monitoring is already enabled."
            )


# ============================================================
# APPLY SIMULATED DEFENSIVE ACTION
# ============================================================

def apply_defensive_action(
    state: dict,
    asset: dict,
    action: str,
) -> dict:
    """
    Update in-memory synthetic state.

    Does not execute real security operations.
    """

    validate_action(
        asset,
        action,
    )

    if action == "isolate":
        asset["isolated"] = True

    elif action == "patch":
        asset["patched"] = True

    elif action == "restore":
        asset["compromised"] = False

    elif action == "monitor":
        asset["monitored"] = True

    reduction = ATTACK_PROGRESS_REDUCTION[
        action
    ]

    reward = DEFENDER_SCORE_REWARD[
        action
    ]

    state["attacker_progress"] = _score(
        clamp(state["attacker_progress"])
        - reduction
    )

    state["defender_score"] = _score(
        clamp(state["defender_score"])
        + reward
    )

    action_record = {
        "timestamp": utc_now(),
        "asset_id": asset["id"],
        "action": action,
        "simulated": True,
    }

    actions_taken = list(
        state["actions_taken"]
    )

    actions_taken.append(
        action_record
    )

    state["actions_taken"] = actions_taken[
        -MAX_ACTION_HISTORY:
    ]

    append_timeline(
        state,
        (
            f"{action.upper()} applied to "
            f"{asset.get('name', asset['id'])} "
            "(simulation only)"
        ),
    )

    return action_record


# ============================================================
# DATABASE SESSION LOOKUP
# ============================================================

def _load_session(
    db,
    session_id: Any,
):
    """
    Retrieve a simulation session.

    Supports string and integer identifiers.
    """

    normalized = validate_identifier(
        session_id,
        "Simulation session ID",
        MAX_SESSION_ID_LENGTH,
    )

    # Preserve the original identifier for
    # database models using string primary keys.
    session = db.get(
        TwinSession,
        normalized,
    )

    # Support integer primary keys if the
    # installed model uses an integer ID.
    if session is None and normalized.isdigit():
        session = db.get(
            TwinSession,
            int(normalized),
        )

    return session


# ============================================================
# CREATE SIMULATION SESSION
# ============================================================

def create(
    name: str = "Training Organization",
) -> dict:
    """
    Create a persistent Digital Twin session.

    Compatible API:
        POST /api/twin/sessions
    """

    organization_name = validate_organization_name(
        name
    )

    init_db()

    initial_state = copy.deepcopy(
        INITIAL
    )

    validate_state(
        initial_state
    )

    with db_session() as db:
        session = TwinSession(
            name=organization_name,
            state=initial_state,
        )

        db.add(session)
        db.flush()

        result = {
            "session_id": session.id,
            "name": session.name,
            "state": enrich_state(
                initial_state
            ),
            "synthetic": True,
        }

        logger.info(
            "Digital Twin session created: %s",
            session.id,
        )

        return result


def list_sessions() -> dict:
    """Return saved Digital Twin sessions for the dashboard."""

    init_db()

    with db_session() as db:
        sessions = (
            db.query(TwinSession)
            .order_by(TwinSession.created_at.desc())
            .all()
        )

        return {
            "sessions": [
                {
                    "session_id": str(session.id),
                    "name": session.name,
                }
                for session in sessions
            ],
            "synthetic": True,
        }


# ============================================================
# RETRIEVE SIMULATION STATE
# ============================================================

def state(
    session_id: Any,
) -> dict | None:
    """
    Retrieve persisted simulation state.

    Returns None when the session is absent.
    """

    init_db()

    with db_session() as db:
        session = _load_session(
            db,
            session_id,
        )

        if session is None:
            return None

        current_state = copy.deepcopy(
            session.state
        )

        validate_state(
            current_state
        )

        return {
            "session_id": session.id,
            "name": session.name,
            "state": enrich_state(
                current_state
            ),
            "synthetic": True,
        }


# ============================================================
# APPLY PERSISTENT DEFENSIVE ACTION
# ============================================================

def act(
    session_id: Any,
    asset_id: str,
    action: str,
) -> dict | None:
    """
    Apply a simulated defensive action.

    Compatible API:
        POST /api/twin/{session_id}/actions

    State changes and audit entry are committed
    within the same database transaction.
    """

    normalized_asset_id = validate_identifier(
        asset_id,
        "Simulated asset ID",
        MAX_ASSET_ID_LENGTH,
        minimum_length=2,
    )

    if action not in ACTIONS:
        raise ValueError(
            "Unknown defensive action."
        )

    init_db()

    with db_session() as db:
        session = _load_session(
            db,
            session_id,
        )

        if session is None:
            return None

        current_state = copy.deepcopy(
            session.state
        )

        validate_state(
            current_state
        )

        if current_state["status"] != "active":
            raise ValueError(
                "Simulation session is not active."
            )

        assets = current_state["assets"]

        asset = find_asset(
            assets,
            normalized_asset_id,
        )

        if asset is None:
            raise ValueError(
                "Unknown asset."
            )

        # --------------------------------------------
        # APPLY THE SYNTHETIC ACTION
        # --------------------------------------------

        action_record = apply_defensive_action(
            current_state,
            asset,
            action,
        )

        current_state["assets"] = assets

        validate_state(
            current_state
        )

        # --------------------------------------------
        # PERSIST THE UPDATED STATE
        # --------------------------------------------

        session.state = current_state

        # --------------------------------------------
        # WRITE DATABASE AUDIT ENTRY
        # --------------------------------------------

        audit_entry = AuditEntry(
            action="twin_" + action,
            details={
                "session_id": str(session.id),
                "asset_id": normalized_asset_id,
                "action": action,
                "timestamp": action_record[
                    "timestamp"
                ],
                "simulated": True,
                "engine_version": ENGINE_VERSION,
            },
        )

        db.add(audit_entry)
        db.flush()

        logger.info(
            "Digital Twin simulated action: "
            "session=%s asset=%s action=%s",
            session.id,
            normalized_asset_id,
            action,
        )

        return {
            "session_id": session.id,
            "state": enrich_state(
                current_state
            ),
            "action": action_record,
            "synthetic": True,
        }


# ============================================================
# CAPABILITIES
# ============================================================

def capabilities() -> dict:
    """
    Report implemented engine capabilities.
    """

    return {
        "engine": "digital_twin_cyber_range",
        "version": ENGINE_VERSION,
        "mode": "persistent_state_simulation",
        "simulation_only": True,
        "supported_actions": sorted(
            ACTIONS
        ),
        "features": [
            "Persistent simulation sessions",
            "Simulated enterprise assets",
            "Synthetic phishing scenario",
            "Defensive action simulation",
            "Repeat-action protection",
            "Defender scoring",
            "Synthetic risk assessment",
            "Security posture calculation",
            "Action timeline",
            "Database audit logging",
            "State validation",
        ],
        "limits": {
            "max_timeline_entries": (
                MAX_TIMELINE_ENTRIES
            ),
            "max_action_history": (
                MAX_ACTION_HISTORY
            ),
            "max_score": MAX_SCORE,
        },
        "real_network_operations": False,
        "real_host_modification": False,
        "real_attack_execution": False,
        "external_scanning": False,
    }


# ============================================================
# END OF FILE
# ============================================================
