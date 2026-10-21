
"""
CyberLab AI - Advanced Digital Twin Cyber Range Engine

Isolated, state-only cybersecurity simulation.

Features:
- Persistent simulation sessions
- Simulated enterprise infrastructure
- Asset security status tracking
- Attack progression modeling
- Defensive action simulation
- Isolation, patching, restoration and monitoring
- Risk-based defender scoring
- Audit logging
- Incident timeline
- Repeat-action protection
- Security posture calculation
- Session state persistence

IMPORTANT:
This engine does NOT:
- Execute system commands
- Modify actual endpoints
- Scan real networks
- Access external systems
- Deploy malware
- Perform real attacks

All operations modify synthetic database state only.
"""

import copy

from datetime import datetime, timezone

from ..database import db_session, init_db
from ..models.advanced import (
    TwinSession,
    AuditEntry,
)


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

MAX_SCORE = 100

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
            "A synthetic phishing scenario where "
            "an employee workstation is initially "
            "compromised. Analysts must investigate "
            "and apply defensive actions."
        ),
        "synthetic": True,
    },
    "actions_taken": [],
    "status": "active",
}


# ============================================================
# UTILITY FUNCTIONS
# ============================================================

def utc_now():
    """
    Return current UTC timestamp.
    """

    return datetime.now(
        timezone.utc
    ).isoformat()


def clamp(value, minimum=0, maximum=100):
    """
    Restrict numeric values to a valid range.
    """

    return max(
        minimum,
        min(maximum, value)
    )


def find_asset(assets, asset_id):
    """
    Find a simulated asset by its identifier.
    """

    return next(
        (
            asset
            for asset in assets
            if asset.get("id") == asset_id
        ),
        None,
    )


def append_timeline(state, message):
    """
    Append an event to the simulation timeline.
    """

    timeline = list(
        state.get("timeline", [])
    )

    timeline.append(message)

    state["timeline"] = timeline[
        -MAX_TIMELINE_ENTRIES:
    ]


def calculate_security_posture(assets):
    """
    Calculate a synthetic security posture score.

    This is a training heuristic, not a real
    vulnerability assessment.
    """

    if not assets:
        return {
            "score": 0,
            "level": "unknown",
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

        total += clamp(score)

    average = round(
        total / len(assets)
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
    }


def calculate_risk(assets, attacker_progress):
    """
    Calculate synthetic organizational risk.
    """

    criticality_weights = {
        "low": 1,
        "medium": 2,
        "high": 3,
        "critical": 4,
    }

    compromised_weight = 0

    for asset in assets:
        if asset.get("compromised"):
            compromised_weight += (
                criticality_weights.get(
                    asset.get("criticality"),
                    1,
                ) * 10
            )

    score = clamp(
        attacker_progress + compromised_weight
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
    }


def enrich_state(state):
    """
    Add calculated metrics without modifying
    the persisted source state.
    """

    result = copy.deepcopy(state)

    assets = result.get("assets", [])

    result["security_posture"] = (
        calculate_security_posture(assets)
    )

    result["risk_assessment"] = calculate_risk(
        assets,
        result.get("attacker_progress", 0),
    )

    result["asset_summary"] = {
        "total": len(assets),
        "compromised": sum(
            bool(asset.get("compromised"))
            for asset in assets
        ),
        "isolated": sum(
            bool(asset.get("isolated"))
            for asset in assets
        ),
        "patched": sum(
            bool(asset.get("patched"))
            for asset in assets
        ),
        "monitored": sum(
            bool(asset.get("monitored"))
            for asset in assets
        ),
    }

    return result


# ============================================================
# ACTION VALIDATION
# ============================================================

def validate_action(asset, action):
    """
    Validate the requested defensive action.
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
# ACTION EXECUTION
# ============================================================

def apply_defensive_action(
    state,
    asset,
    action,
):
    """
    Modify synthetic asset state.

    No real-world security operations are executed.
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

    state["attacker_progress"] = clamp(
        state.get("attacker_progress", 0)
        - reduction
    )

    state["defender_score"] = clamp(
        state.get("defender_score", 0)
        + reward
    )

    action_record = {
        "timestamp": utc_now(),
        "asset_id": asset["id"],
        "action": action,
        "simulated": True,
    }

    actions_taken = list(
        state.get("actions_taken", [])
    )

    actions_taken.append(
        action_record
    )

    state["actions_taken"] = actions_taken

    append_timeline(
        state,
        (
            f"{action.upper()} applied to "
            f"{asset['name']} "
            "(simulation only)"
        ),
    )

    return action_record


# ============================================================
# 1. CREATE SIMULATION SESSION
# ============================================================

def create(name="Training Organization"):
    """
    Create a persistent Digital Twin session.

    Compatible endpoint:
        POST /api/twin/sessions
    """

    init_db()

    name = str(name).strip()

    if not 2 <= len(name) <= 150:
        raise ValueError(
            "Organization name must contain "
            "2 to 150 characters."
        )

    initial_state = copy.deepcopy(
        INITIAL
    )

    with db_session() as db:

        session = TwinSession(
            name=name,
            state=initial_state,
        )

        db.add(session)
        db.flush()

        return {
            "session_id": session.id,
            "name": session.name,
            "state": enrich_state(
                session.state
            ),
            "synthetic": True,
        }


# ============================================================
# 2. GET SIMULATION STATE
# ============================================================

def state(session_id):
    """
    Retrieve current Digital Twin session state.

    Compatible endpoint:
        GET /api/twin/{session_id}/state
    """

    init_db()

    with db_session() as db:

        session = db.get(
            TwinSession,
            session_id
        )

        if session is None:
            return None

        return {
            "session_id": session.id,
            "name": session.name,
            "state": enrich_state(
                session.state
            ),
            "synthetic": True,
        }


# ============================================================
# 3. APPLY DEFENSIVE ACTION
# ============================================================

def act(
    session_id,
    asset_id,
    action,
):
    """
    Apply a simulated defensive action.

    Compatible endpoint:
        POST /api/twin/{session_id}/actions
    """

    if action not in ACTIONS:
        raise ValueError(
            "Unknown defensive action."
        )

    asset_id = str(asset_id).strip()

    if not asset_id:
        raise ValueError(
            "Asset ID is required."
        )

    init_db()

    with db_session() as db:

        session = db.get(
            TwinSession,
            session_id
        )

        if session is None:
            return None

        current_state = copy.deepcopy(
            session.state
        )

        assets = current_state.get(
            "assets", []
        )

        asset = find_asset(
            assets,
            asset_id
        )

        if asset is None:
            raise ValueError(
                "Unknown asset."
            )

        # ----------------------------------------------------
        # APPLY SIMULATED ACTION
        # ----------------------------------------------------

        action_record = apply_defensive_action(
            current_state,
            asset,
            action,
        )

        # ----------------------------------------------------
        # UPDATE PERSISTED STATE
        # ----------------------------------------------------

        current_state["assets"] = assets

        session.state = current_state

        # ----------------------------------------------------
        # WRITE AUDIT ENTRY
        # ----------------------------------------------------

        audit_entry = AuditEntry(
            action="twin_" + action,
            details={
                "session_id": session_id,
                "asset_id": asset_id,
                "action": action,
                "timestamp": action_record[
                    "timestamp"
                ],
                "simulated": True,
            },
        )

        db.add(audit_entry)
        db.flush()

        # ----------------------------------------------------
        # RETURN UPDATED STATE
        # ----------------------------------------------------

        return {
            "session_id": session.id,
            "state": enrich_state(
                current_state
            ),
            "action": action_record,
            "simulated": True,
        }
