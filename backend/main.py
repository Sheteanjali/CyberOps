# ============================================================
# File Name: main.py
# Project: AI-Powered Cybersecurity Simulator with
#          OSINT-Based Phishing Detection
#
# Description:
# Main FastAPI backend for real-time passive phishing
# investigation. It performs actual URL feature extraction,
# DNS/IP OSINT, RDAP domain intelligence, SSL/TLS analysis,
# threat-intelligence lookup, trained ML prediction,
# evidence-based risk correlation and AI explanation.
#
# Also provides AI coaching plus isolated practical lab sessions,
# CyberBox actions, objective tracking and server-side CTF validation.
# Analysis status and evidence coverage reflect actual completed lookups.
# No fake/static investigation results are generated.
# ============================================================

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4
from typing import Any, Dict, List, Optional
import hashlib
import hmac
import secrets
import time

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from .url_analyzer import extract_features
from .osint_analyzer import analyze_host
from .domain_analyzer import analyze_domain
from .ssl_analyzer import analyze_ssl
from .threat_intel import analyze_reputation
from .ml_predictor import predict
from .risk_score import calculate
from .ai_explanation import generate


# ============================================================
# PROJECT PATHS
# ============================================================

ROOT = Path(__file__).resolve().parent.parent
FRONT = ROOT / "frontend"


# ============================================================
# CHECK REQUIRED FRONTEND
# ============================================================

if not FRONT.exists():
    raise RuntimeError(
        f"Frontend directory not found: {FRONT}"
    )


# ============================================================
# FASTAPI APPLICATION
# ============================================================

app = FastAPI(
    title=(
        "AI-Powered Cybersecurity Simulator "
        "with OSINT-Based Phishing Detection"
    ),
    description=(
        "Passive defensive cybersecurity investigation platform "
        "using OSINT, threat intelligence and machine learning."
    ),
    version="5.0.0"
)


# ============================================================
# STATIC FRONTEND
# ============================================================

app.mount(
    "/static",
    StaticFiles(directory=str(FRONT)),
    name="static"
)


# ============================================================
# REQUEST MODEL
# ============================================================

class AnalyzeRequest(BaseModel):

    url: str = Field(
        ...,
        min_length=3,
        max_length=2048,
        description="Suspicious HTTP/HTTPS URL to investigate"
    )



# ============================================================
# AI LAB COACH REQUEST MODEL
# ============================================================

class LabCoachRequest(BaseModel):
    """
    Evidence sent by a safe/local cybersecurity training lab.

    This endpoint does not execute payloads, crack external
    credentials, run malware, or attack public systems.
    It only explains evidence produced by the simulator.
    """

    module: str = Field(
        ...,
        min_length=2,
        max_length=64,
        description="Training module identifier"
    )

    action: str = Field(
        default="analyze",
        min_length=2,
        max_length=64,
        description="Safe lab action that was performed"
    )

    evidence: Dict[str, Any] = Field(
        default_factory=dict,
        description="Observed simulator evidence"
    )

    learner_answer: Optional[str] = Field(
        default=None,
        max_length=2000,
        description="Optional learner answer for coaching"
    )


# ============================================================
# SAFE AI LAB COACH
# ============================================================

LAB_COACH_MODULES = {
    "phishing": {
        "title": "Phishing Triage",
        "recommendations": [
            "Verify the sender and destination independently.",
            "Do not open suspicious links directly.",
            "Report suspicious messages through the approved channel."
        ]
    },
    "xss": {
        "title": "XSS Defense",
        "recommendations": [
            "Use context-aware output encoding.",
            "Sanitize untrusted HTML only when HTML input is required.",
            "Use Content Security Policy as defense in depth."
        ]
    },
    "sqli": {
        "title": "SQL Injection Defense",
        "recommendations": [
            "Use parameterized queries or prepared statements.",
            "Keep user input separate from SQL syntax.",
            "Use least-privileged database accounts."
        ]
    },
    "password": {
        "title": "Password Security",
        "recommendations": [
            "Use long and unique passwords or passphrases.",
            "Avoid common words, dates, sequences and reused passwords.",
            "Use a password manager and enable MFA."
        ]
    },
    "malware": {
        "title": "Malware Triage",
        "recommendations": [
            "Keep suspicious artifacts isolated.",
            "Preserve hashes, metadata, strings and endpoint evidence.",
            "Do not execute an unknown sample during basic static triage."
        ]
    },
    "virus": {
        "title": "Propagation & Containment",
        "recommendations": [
            "Isolate affected systems quickly.",
            "Use network segmentation to reduce lateral movement.",
            "Patch vulnerable systems and monitor for reinfection."
        ]
    },
    "ransomware": {
        "title": "Ransomware Response",
        "recommendations": [
            "Contain affected systems first.",
            "Preserve incident evidence before cleanup.",
            "Restore only from verified clean backups after containment."
        ]
    },
    "social": {
        "title": "Social Engineering Defense",
        "recommendations": [
            "Verify unexpected requests using an independent trusted channel.",
            "Do not share passwords, OTPs or confidential data under pressure.",
            "Treat urgency, authority, fear, reward and secrecy as warning signals."
        ]
    },
    "weak": {
        "title": "Weak Credential Analysis",
        "recommendations": [
            "Avoid predictable words, years and keyboard patterns.",
            "Use a unique credential for every account.",
            "Use a password manager and MFA."
        ]
    },
    "leakage": {
        "title": "Data Leakage Prevention",
        "recommendations": [
            "Minimize collection and sharing of sensitive data.",
            "Use role-based access control and encryption.",
            "Use approved channels for sensitive information."
        ]
    },
    "quiz": {
        "title": "CyberLab Study Coach",
        "recommendations": [
            "Review concepts behind incorrect answers.",
            "Repeat incomplete practical rooms.",
            "Base security decisions on evidence rather than one indicator."
        ]
    }
}


def _safe_text(value: Any, limit: int = 180) -> str:
    """
    Convert simulator evidence to short display-safe text.
    """
    if value is None:
        return "Unavailable"

    if isinstance(value, bool):
        return "Yes" if value else "No"

    if isinstance(value, (int, float)):
        return str(value)

    if isinstance(value, (list, tuple, set)):
        items = [
            _safe_text(item, 80)
            for item in list(value)[:6]
        ]
        return ", ".join(items) if items else "None"

    if isinstance(value, dict):
        pairs = []
        for key, item in list(value.items())[:6]:
            pairs.append(
                f"{key}: {_safe_text(item, 80)}"
            )
        return "; ".join(pairs) if pairs else "None"

    cleaned = " ".join(str(value).split())
    return cleaned[:limit]


def _lab_findings(
    module: str,
    evidence: Dict[str, Any]
) -> List[str]:
    """
    Build findings only from evidence actually supplied by the lab.
    No fabricated detections are added.
    """
    findings: List[str] = []

    for key, value in list(evidence.items())[:12]:
        if value in (
            None,
            "",
            [],
            {},
            False
        ):
            continue

        label = str(key).replace("_", " ").strip().title()

        findings.append(
            f"{label}: {_safe_text(value)}"
        )

    if not findings:
        findings.append(
            "No strong simulator evidence was supplied for this action."
        )

    return findings


def _lab_confidence(
    evidence: Dict[str, Any]
) -> int:
    """
    Confidence reflects evidence coverage, not certainty that
    something is malicious.
    """
    meaningful = sum(
        1
        for value in evidence.values()
        if value not in (
            None,
            "",
            [],
            {},
            False
        )
    )

    return min(
        95,
        55 + meaningful * 5
    )


def generate_lab_coach(
    module: str,
    action: str,
    evidence: Dict[str, Any],
    learner_answer: Optional[str] = None
) -> Dict[str, Any]:
    """
    Evidence-based coach for the safe training modules.

    This is intentionally deterministic and transparent.
    It does not pretend that a third-party LLM was called.
    """
    module_key = module.strip().lower()

    if module_key == "investigator":
        return {
            "module": "investigator",
            "title": "AI / OSINT URL Investigation",
            "status": "Use /api/analyze",
            "message": (
                "The URL investigation room already has a dedicated "
                "real passive OSINT + ML + risk + AI explanation pipeline."
            ),
            "endpoint": "/api/analyze"
        }

    config = LAB_COACH_MODULES.get(module_key)

    if not config:
        raise ValueError(
            f"Unsupported training module: {module}"
        )

    findings = _lab_findings(
        module_key,
        evidence
    )

    recommendations = list(
        config["recommendations"]
    )

    answer_feedback = None

    if learner_answer:
        answer_feedback = (
            "Learner answer received. Compare it with the observed "
            "evidence and defensive recommendations shown below."
        )

    return {
        "module": module_key,
        "title": config["title"],
        "action": action,
        "analysis_type": (
            "Evidence-based defensive lab coaching"
        ),
        "findings": findings,
        "recommendations": recommendations,
        "confidence": _lab_confidence(evidence),
        "confidence_meaning": (
            "Evidence coverage score, not maliciousness probability"
        ),
        "learner_feedback": answer_feedback,
        "safety": {
            "local_training_only": True,
            "external_attack_performed": False,
            "credential_cracking_performed": False,
            "malware_execution_performed": False
        },
        "generated_at": datetime.now(
            timezone.utc
        ).isoformat()
    }


# ============================================================
# AI LAB COACH API
# ============================================================

@app.post(
    "/api/lab-coach"
)
def lab_coach(
    req: LabCoachRequest
):
    """
    Return dynamic evidence-based guidance for simulator rooms.

    The OSINT investigator is intentionally kept on /api/analyze
    because that endpoint performs its real passive lookups and ML.
    """
    try:
        if len(req.evidence) > 50:
            raise ValueError(
                "Lab evidence contains too many fields. "
                "Send at most 50 evidence items."
            )

        return generate_lab_coach(
            module=req.module,
            action=req.action,
            evidence=req.evidence,
            learner_answer=req.learner_answer
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail=(
                "Lab coach analysis failed: "
                f"{exc}"
            )
        )


# ============================================================
# SAFE MODULE EXECUTION
# ============================================================

def safe_execute(
    module_name,
    function,
    *args
):
    """
    Execute a real investigation module.

    If the external service/network lookup fails,
    return the actual failure instead of generating
    fake/default security results.
    """

    try:

        data = function(*args)

        if data is None:

            return {
                "lookup_performed": False,
                "status": "Unavailable",
                "source": module_name,
                "error": (
                    f"{module_name} returned no data"
                )
            }

        return data

    except Exception as exc:

        return {
            "lookup_performed": False,
            "status": "Unavailable",
            "source": module_name,
            "error": str(exc)
        }


# ============================================================
# ML PROBABILITY NORMALIZATION
# ============================================================

def get_ml_probability(
    ml_data
):
    """
    Convert model probability to 0.0 - 1.0.

    Supports predictor output in either:
    84.5
    or
    0.845
    """

    value = ml_data.get(
        "phishing_probability",
        0
    )

    try:

        value = float(value)

    except (
        TypeError,
        ValueError
    ):

        return 0.0

    if value > 1:

        value = value / 100.0

    return max(
        0.0,
        min(
            1.0,
            value
        )
    )


# ============================================================
# INVESTIGATION STATUS / COVERAGE HELPERS
# ============================================================

def _lookup_available(
    data: Dict[str, Any],
    *,
    require_status: Optional[str] = None
) -> bool:
    """
    True only when a module reports that its real lookup ran and,
    when requested, returned the expected provider status.
    """
    if not isinstance(data, dict):
        return False

    performed = (
        data.get("lookup_performed") is True
        or data.get("checked") is True
    )

    if not performed:
        return False

    if require_status is not None:
        return data.get("status") == require_status

    # Some successful modules may include informational messages,
    # but an explicit error means the evidence family is incomplete.
    return not bool(data.get("error"))


def _analysis_coverage(
    analysis_status: Dict[str, bool]
) -> Dict[str, Any]:
    checks = {
        key: bool(value)
        for key, value in analysis_status.items()
    }

    completed = sum(
        1
        for value in checks.values()
        if value
    )

    total = len(checks)

    return {
        "score": (
            round(completed / total * 100)
            if total
            else 0
        ),
        "completed": completed,
        "total": total,
        "checks": checks,
        "unavailable": [
            key
            for key, value in checks.items()
            if not value
        ],
        "meaning": (
            "Coverage shows which investigation stages returned "
            "usable evidence. It is not a phishing probability."
        )
    }



# ============================================================
# ISOLATED PRACTICAL LAB / CYBERBOX ENGINE
# ============================================================
#
# This is a safe application-level training engine. Displayed
# 10.x.x.x addresses are fictional room identifiers. Commands
# are interpreted by this backend and are never executed by the
# operating system or sent to the displayed target address.
#
# Flags are generated per session and stored only as HMAC
# digests. The plaintext flag is returned only after the learner
# completes the required evidence chain.
# ============================================================

LAB_SESSION_TTL_SECONDS = 60 * 60 * 2
LAB_SECRET = secrets.token_bytes(32)
LAB_SESSIONS: Dict[str, Dict[str, Any]] = {}

LAB_MODULES = {
    "phishing": "Phishing Triage",
    "investigator": "AI / OSINT Investigation",
    "xss": "XSS Defense",
    "sqli": "SQL Injection Defense",
    "password": "Password Security",
    "malware": "Malware Triage",
    "virus": "Propagation & Containment",
    "ransomware": "Ransomware Response",
    "social": "Social Engineering",
    "weak": "Weak Credential Defense",
    "leakage": "Data Exposure Control",
}

LAB_EVIDENCE = {
    "phishing": (
        "Mail evidence shows urgency, sender/domain inconsistency "
        "and a sensitive-action request that requires verification."
    ),
    "investigator": (
        "The case requires correlation of URL, DNS, RDAP, TLS, IP "
        "and reputation evidence. Use /api/analyze for live OSINT."
    ),
    "xss": (
        "The isolated web trace shows untrusted input reaching an "
        "output context. Context-aware encoding is the key defense."
    ),
    "sqli": (
        "The mock application trace shows unsafe query construction. "
        "Parameterized queries keep data separate from SQL syntax."
    ),
    "password": (
        "Credential evidence shows that length, uniqueness and MFA "
        "increase resistance to guessing and credential reuse."
    ),
    "malware": (
        "Static triage evidence indicates that the fictional artifact "
        "should be reviewed by hash, metadata and strings without execution."
    ),
    "virus": (
        "Propagation evidence shows isolation and segmentation breaking "
        "the simulated lateral-spread path."
    ),
    "ransomware": (
        "Incident evidence supports isolation, evidence preservation and "
        "verified clean-backup restoration after containment."
    ),
    "social": (
        "Human-layer evidence contains urgency or authority cues that "
        "should be independently verified."
    ),
    "weak": (
        "Credential evidence shows reuse and predictable patterns "
        "increasing simulated account risk."
    ),
    "leakage": (
        "DLP evidence shows sensitive sample information crossing an "
        "unauthorized sharing boundary."
    ),
}


class LabStartRequest(BaseModel):
    lab_id: str = Field(
        ...,
        min_length=4,
        max_length=64
    )


class LabCommandRequest(BaseModel):
    session_id: str = Field(
        ...,
        min_length=8,
        max_length=80
    )
    command: str = Field(
        ...,
        min_length=1,
        max_length=160
    )


class LabFlagRequest(BaseModel):
    session_id: str = Field(
        ...,
        min_length=8,
        max_length=80
    )
    flag: str = Field(
        ...,
        min_length=8,
        max_length=160
    )


def _parse_lab_id(lab_id: str) -> Dict[str, Any]:
    cleaned = lab_id.strip().lower()

    if "-" not in cleaned:
        raise ValueError(
            "Invalid lab id. Expected module-01 through module-10."
        )

    module, number_text = cleaned.rsplit("-", 1)

    if module not in LAB_MODULES:
        raise ValueError(
            f"Unsupported lab module: {module}"
        )

    try:
        number = int(number_text)
    except ValueError as exc:
        raise ValueError(
            "Lab number must be between 01 and 10."
        ) from exc

    if not 1 <= number <= 10:
        raise ValueError(
            "Lab number must be between 01 and 10."
        )

    difficulty = (
        "Easy"
        if number <= 3
        else "Moderate"
        if number <= 7
        else "Hard"
    )

    base_xp = (
        80
        + number * 20
        + (
            0
            if difficulty == "Easy"
            else 40
            if difficulty == "Moderate"
            else 100
        )
    )

    return {
        "lab_id": cleaned,
        "module": module,
        "number": number,
        "difficulty": difficulty,
        "title": (
            f"{LAB_MODULES[module]} {number:02d}"
        ),
        "xp": base_xp,
    }


def _lab_target(
    module: str,
    number: int
) -> str:
    """
    Stable fictional RFC1918-style training identifier.
    No network request is ever made to this address.
    """
    second = (
        len(module) * 7
        + number
    ) % 200 + 10

    third = (
        number * 13
    ) % 240 + 10

    fourth = (
        number * 29
    ) % 240 + 10

    return (
        f"10.{second}.{third}.{fourth}"
    )


def _flag_digest(
    session_id: str,
    flag: str
) -> str:
    return hmac.new(
        LAB_SECRET,
        f"{session_id}|{flag}".encode("utf-8"),
        hashlib.sha256
    ).hexdigest()


def _create_session_flag(
    session_id: str,
    lab_id: str
) -> str:
    random_part = secrets.token_hex(12).upper()
    proof = hmac.new(
        LAB_SECRET,
        f"{session_id}|{lab_id}|{random_part}".encode("utf-8"),
        hashlib.sha256
    ).hexdigest()[:12].upper()

    return (
        f"FLAG{{{random_part}{proof}}}"
    )


def _cleanup_lab_sessions() -> None:
    now = time.time()

    expired = [
        session_id
        for session_id, session
        in LAB_SESSIONS.items()
        if (
            now
            - float(
                session.get(
                    "created_epoch",
                    now
                )
            )
            > LAB_SESSION_TTL_SECONDS
        )
    ]

    for session_id in expired:
        LAB_SESSIONS.pop(
            session_id,
            None
        )


def _get_lab_session(
    session_id: str
) -> Dict[str, Any]:
    _cleanup_lab_sessions()

    session = LAB_SESSIONS.get(
        session_id
    )

    if not session:
        raise ValueError(
            "Lab session not found or expired. Start the lab again."
        )

    return session


def _public_lab_tasks(
    session: Dict[str, Any]
) -> Dict[str, bool]:
    return {
        key: bool(value)
        for key, value
        in session["tasks"].items()
    }


def _lab_hint(
    session: Dict[str, Any]
) -> str:
    session["hints_used"] += 1

    difficulty = session[
        "difficulty"
    ]

    if difficulty == "Hard":
        return (
            "Conceptual hint: compare the evidence state before and "
            "after each investigation action. Build the chain yourself."
        )

    if difficulty == "Moderate":
        return (
            "Hint: establish target context, collect evidence, correlate "
            "it, then inspect the newly unlocked artifact."
        )

    return (
        "Hint: briefing -> target -> inspect -> evidence -> "
        "files -> cat <final-artifact>"
    )


def _execute_lab_command(
    session: Dict[str, Any],
    command: str
) -> str:
    """
    Interpret a small allowlisted CyberBox command language.

    This function deliberately does not invoke subprocess, shell,
    sockets, scanners, HTTP clients or external targets.
    """
    raw = " ".join(
        command.strip().split()
    )

    if not raw:
        return (
            "Enter a command. Type help."
        )

    parts = raw.split(" ")
    cmd = parts[0].lower()
    args = parts[1:]

    allowed = {
        "help",
        "briefing",
        "status",
        "target",
        "inspect",
        "logs",
        "evidence",
        "files",
        "cat",
        "hint",
    }

    if cmd not in allowed:
        return (
            "Command unavailable in this isolated CyberBox. "
            "Type help for the allowlisted training commands."
        )

    if cmd == "help":
        return "\n".join([
            "CyberBox safe commands:",
            "briefing",
            "status",
            "target",
            "inspect",
            "logs",
            "evidence",
            "files",
            "cat <file>",
            "hint",
            "",
            "No command is executed on the host OS or target IP."
        ])

    if cmd == "briefing":
        session["tasks"]["briefing"] = True

        return "\n".join([
            session["title"],
            f"Difficulty: {session['difficulty']}",
            f"Target: {session['target_ip']}",
            (
                "Mission: collect evidence, correlate the findings "
                "and recover the final evidence artifact."
            )
        ])

    if cmd == "status":
        completed = sum(
            1
            for value
            in session["tasks"].values()
            if value
        )

        return "\n".join([
            f"Session: {session['session_id']}",
            f"Target: {session['target_ip']}",
            (
                f"Objectives: {completed}/"
                f"{len(session['tasks'])}"
            ),
            f"Hints used: {session['hints_used']}"
        ])

    if cmd == "target":
        session["tasks"]["target"] = True

        return "\n".join([
            f"TARGET {session['target_ip']}",
            "STATUS: ONLINE (ISOLATED TRAINING)",
            "SCOPE: fictional/local training evidence only",
            "Next: inspect"
        ])

    if cmd in {
        "inspect",
        "logs"
    }:
        if not session["tasks"]["target"]:
            return (
                "Target context not loaded. Run: target"
            )

        session["tasks"]["evidence"] = True

        return "\n".join([
            "EVIDENCE ACQUIRED",
            LAB_EVIDENCE[
                session["module"]
            ],
            "Next: evidence"
        ])

    if cmd == "evidence":
        if not session["tasks"]["evidence"]:
            return (
                "No correlated evidence yet. Run inspect or logs first."
            )

        session["tasks"]["artifact"] = True

        return "\n".join([
            "Evidence correlation complete.",
            (
                "Final artifact discovered: "
                f"{session['artifact']}"
            ),
            (
                "Use: cat "
                f"{session['artifact']}"
            )
        ])

    if cmd == "files":
        files = [
            "briefing.txt",
            "target.txt",
        ]

        if session["tasks"]["artifact"]:
            files.append(
                session["artifact"]
            )
        else:
            files.append(
                "[final-artifact-locked]"
            )

        return "\n".join(files)

    if cmd == "cat":
        if not args:
            return (
                "Usage: cat <file>"
            )

        filename = " ".join(args)

        if filename == "briefing.txt":
            session["tasks"]["briefing"] = True

            return "\n".join([
                session["title"],
                (
                    "Difficulty: "
                    f"{session['difficulty']}"
                )
            ])

        if filename == "target.txt":
            session["tasks"]["target"] = True

            return "\n".join([
                (
                    "Target: "
                    f"{session['target_ip']}"
                ),
                "Scope: isolated fictional training target"
            ])

        if (
            session["tasks"]["artifact"]
            and filename
            == session["artifact"]
        ):
            session[
                "flag_revealed"
            ] = True

            return "\n".join([
                "FINAL EVIDENCE ARTIFACT",
                "Required investigation stages completed.",
                f"Flag: {session['flag_plaintext']}",
                "Submit this flag in the room."
            ])

        return (
            "File unavailable or still locked."
        )

    if cmd == "hint":
        return _lab_hint(
            session
        )

    return (
        "Command unavailable."
    )


@app.post(
    "/api/labs/start"
)
def start_lab(
    req: LabStartRequest
):
    """
    Create a temporary isolated training session.

    The displayed target IP is a fictional identifier and is not
    contacted by this endpoint.
    """
    try:
        _cleanup_lab_sessions()

        lab = _parse_lab_id(
            req.lab_id
        )

        session_id = (
            "LAB-"
            + uuid4().hex[:16].upper()
        )

        artifact = (
            "evidence-"
            + secrets.token_hex(5)
            + ".txt"
        )

        flag = _create_session_flag(
            session_id,
            lab["lab_id"]
        )

        session = {
            **lab,
            "session_id": session_id,
            "target_ip": _lab_target(
                lab["module"],
                lab["number"]
            ),
            "artifact": artifact,
            "flag_plaintext": flag,
            "flag_digest": _flag_digest(
                session_id,
                flag
            ),
            "flag_revealed": False,
            "tasks": {
                "briefing": False,
                "target": False,
                "evidence": False,
                "artifact": False,
            },
            "hints_used": 0,
            "attempts": 0,
            "completed": False,
            "created_epoch": time.time(),
            "started_at": datetime.now(
                timezone.utc
            ).isoformat(),
        }

        LAB_SESSIONS[
            session_id
        ] = session

        return {
            "session_id":
                session_id,
            "lab_id":
                lab["lab_id"],
            "title":
                lab["title"],
            "difficulty":
                lab["difficulty"],
            "xp":
                lab["xp"],
            "target_ip":
                session["target_ip"],
            "tasks":
                _public_lab_tasks(
                    session
                ),
            "started_at":
                session["started_at"],
            "expires_in_seconds":
                LAB_SESSION_TTL_SECONDS,
            "safety": {
                "isolated_training": True,
                "fictional_target": True,
                "network_attack_performed": False,
            }
        }

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )


@app.post(
    "/api/labs/command"
)
def lab_command(
    req: LabCommandRequest
):
    """
    Run one allowlisted training action in the CyberBox state
    machine. No shell command or network action is performed.
    """
    try:
        session = _get_lab_session(
            req.session_id
        )

        output = _execute_lab_command(
            session,
            req.command
        )

        return {
            "session_id":
                session["session_id"],
            "output":
                output,
            "tasks":
                _public_lab_tasks(
                    session
                ),
            "hints_used":
                session["hints_used"],
            "flag_revealed":
                session["flag_revealed"],
        }

    except ValueError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc)
        )


@app.post(
    "/api/labs/submit-flag"
)
def submit_lab_flag(
    req: LabFlagRequest
):
    """
    Validate the per-session flag using a server-side HMAC digest.
    """
    try:
        session = _get_lab_session(
            req.session_id
        )

        session["attempts"] += 1

        supplied_digest = _flag_digest(
            session["session_id"],
            req.flag.strip()
        )

        valid = (
            session["flag_revealed"]
            and session["tasks"]["artifact"]
            and hmac.compare_digest(
                supplied_digest,
                session["flag_digest"]
            )
        )

        if not valid:
            return {
                "valid": False,
                "completed": False,
                "attempts":
                    session["attempts"],
                "message": (
                    "Incorrect flag or required objectives "
                    "are incomplete."
                )
            }

        first_completion = not session[
            "completed"
        ]

        session["completed"] = True

        hint_penalty = min(
            session["xp"] // 2,
            session["hints_used"] * 10
        )

        awarded_xp = (
            max(
                10,
                session["xp"]
                - hint_penalty
            )
            if first_completion
            else 0
        )

        return {
            "valid": True,
            "completed": True,
            "first_completion":
                first_completion,
            "awarded_xp":
                awarded_xp,
            "base_xp":
                session["xp"],
            "hint_penalty":
                hint_penalty,
            "hints_used":
                session["hints_used"],
            "attempts":
                session["attempts"],
            "message":
                "Flag accepted. Lab completed."
        }

    except ValueError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc)
        )


@app.get(
    "/api/labs/{session_id}/status"
)
def lab_status(
    session_id: str
):
    """
    Return public state for one temporary training session.
    """
    try:
        session = _get_lab_session(
            session_id
        )

        return {
            "session_id":
                session["session_id"],
            "lab_id":
                session["lab_id"],
            "title":
                session["title"],
            "difficulty":
                session["difficulty"],
            "target_ip":
                session["target_ip"],
            "tasks":
                _public_lab_tasks(
                    session
                ),
            "hints_used":
                session["hints_used"],
            "attempts":
                session["attempts"],
            "completed":
                session["completed"],
            "flag_revealed":
                session["flag_revealed"],
            "expires_in_seconds":
                max(
                    0,
                    int(
                        LAB_SESSION_TTL_SECONDS
                        - (
                            time.time()
                            - session["created_epoch"]
                        )
                    )
                )
        }

    except ValueError as exc:
        raise HTTPException(
            status_code=404,
            detail=str(exc)
        )



# ============================================================
# HEALTH CHECK
# ============================================================

@app.get(
    "/api/health"
)
def health():

    return {

        "status":
            "ok",

        "version":
            "5.0.0",

        "backend":
            "FastAPI",

        "analysis_mode":
            "Real-time passive defensive analysis",

        "timestamp":
            datetime.now(
                timezone.utc
            ).isoformat()
    }


# ============================================================
# PHISHING INVESTIGATION API
# ============================================================

@app.post(
    "/api/analyze"
)
def analyze(
    req: AnalyzeRequest
):

    # --------------------------------------------------------
    # CREATE REAL INVESTIGATION CASE
    # --------------------------------------------------------

    case_id = (
        "CASE-"
        + uuid4().hex[:12].upper()
    )

    started_at = datetime.now(
        timezone.utc
    )


    try:

        # ====================================================
        # 1. REAL URL FEATURE EXTRACTION
        # ====================================================

        url_data = extract_features(
            req.url
        )

        host = url_data[
            "host"
        ]

        normalized_url = url_data[
            "normalized_url"
        ]


        # ====================================================
        # 2-5. REAL PASSIVE OSINT LOOKUPS
        #
        # These are independent network operations.
        # Run them in parallel for faster investigation.
        # ====================================================

        with ThreadPoolExecutor(
            max_workers=4
        ) as executor:

            osint_future = executor.submit(
                safe_execute,
                "DNS/IP OSINT",
                analyze_host,
                host,
                normalized_url
            )

            domain_future = executor.submit(
                safe_execute,
                "RDAP Domain Intelligence",
                analyze_domain,
                host
            )

            ssl_future = executor.submit(
                safe_execute,
                "SSL/TLS Analysis",
                analyze_ssl,
                host
            )

            threat_future = executor.submit(
                safe_execute,
                "Threat Intelligence",
                analyze_reputation,
                normalized_url
            )


            osint_data = (
                osint_future.result()
            )

            domain_data = (
                domain_future.result()
            )

            ssl_data = (
                ssl_future.result()
            )

            threat_data = (
                threat_future.result()
            )


        # ====================================================
        # 6. REAL TRAINED ML MODEL PREDICTION
        # ====================================================

        try:

            ml_data = predict(
                url_data[
                    "features"
                ]
            )

        except Exception as exc:

            raise RuntimeError(
                "Machine-learning prediction failed. "
                "Make sure phishing_model.joblib exists "
                "and was trained using the same features. "
                f"Reason: {exc}"
            )


        ml_probability = (
            get_ml_probability(
                ml_data
            )
        )


        # ====================================================
        # 7. DYNAMIC RISK CORRELATION
        # ====================================================

        risk_data = calculate(

            url_features=(
                url_data[
                    "features"
                ]
            ),

            ml_probability=(
                ml_probability
            ),

            osint=(
                osint_data
            ),

            domain_info=(
                domain_data
            ),

            ssl_info=(
                ssl_data
            ),

            threat_intel=(
                threat_data
            )
        )


        # ====================================================
        # 8. EVIDENCE-BASED AI EXPLANATION
        # ====================================================

        ai_data = generate(

            indicators=(
                risk_data.get(
                    "indicators",
                    url_data.get(
                        "indicators",
                        []
                    )
                )
            ),

            risk=(
                risk_data
            ),

            ml=(
                ml_data
            ),

            osint=(
                osint_data
            ),

            url_features=(
                url_data
            ),

            threat_intel=(
                threat_data
            ),

            ssl_info=(
                ssl_data
            ),

            domain_info=(
                domain_data
            )
        )


        # ====================================================
        # ANALYSIS STATUS
        # ====================================================

        analysis_status = {

            "url_analysis":
                True,

            "dns_ip_osint":
                _lookup_available(
                    osint_data
                ),

            "domain_rdap":
                _lookup_available(
                    domain_data
                ),

            "ssl_tls":
                (
                    ssl_data.get("checked") is True
                    or ssl_data.get("lookup_performed") is True
                ),

            # "No existing report" is missing TI evidence, not a
            # successful clean reputation result.
            "threat_intelligence":
                _lookup_available(
                    threat_data,
                    require_status="Available"
                ),

            "machine_learning":
                True,

            "risk_correlation":
                True,

            "ai_explanation":
                True
        }

        analysis_coverage = (
            _analysis_coverage(
                analysis_status
            )
        )


        # ====================================================
        # CALCULATE ACTUAL PROCESSING TIME
        # ====================================================

        completed_at = datetime.now(
            timezone.utc
        )

        processing_seconds = (
            completed_at
            - started_at
        ).total_seconds()


        # ====================================================
        # 9. FINAL REAL INVESTIGATION RESPONSE
        # ====================================================

        return {

            # ------------------------------------------------
            # Investigation information
            # ------------------------------------------------

            "investigation": {

                "case_id":
                    case_id,

                "started_at":
                    started_at.isoformat(),

                "completed_at":
                    completed_at.isoformat(),

                "processing_seconds":
                    round(
                        processing_seconds,
                        3
                    ),

                "analysis_type":
                    (
                        "Passive defensive "
                        "phishing investigation"
                    ),

                "backend_version":
                    "5.0.0"
            },


            # ------------------------------------------------
            # Target
            # ------------------------------------------------

            "url": {

                "original":
                    req.url,

                "normalized":
                    normalized_url,

                "host":
                    host,

                "registered_domain":
                    url_data.get(
                        "registered_domain"
                    ),

                "scheme":
                    url_data.get(
                        "scheme"
                    )
            },


            # ------------------------------------------------
            # URL analysis
            # ------------------------------------------------

            "url_analysis":
                url_data,


            # ------------------------------------------------
            # DNS / IP OSINT
            # ------------------------------------------------

            "osint":
                osint_data,


            # ------------------------------------------------
            # Domain / RDAP
            # ------------------------------------------------

            "domain":
                domain_data,


            # ------------------------------------------------
            # SSL / TLS
            # ------------------------------------------------

            "ssl":
                ssl_data,


            # ------------------------------------------------
            # Threat intelligence
            # ------------------------------------------------

            "threat_intelligence":
                threat_data,


            # ------------------------------------------------
            # Machine learning
            # ------------------------------------------------

            "machine_learning":
                ml_data,


            # ------------------------------------------------
            # Risk correlation
            # ------------------------------------------------

            "risk":
                risk_data,


            # ------------------------------------------------
            # AI explanation
            # ------------------------------------------------

            "ai_analysis":
                ai_data,

            # ------------------------------------------------
            # Compact SOC-style correlation summary
            # ------------------------------------------------

            "correlation_summary": {
                "risk_score":
                    risk_data.get("risk_score"),

                "risk_level":
                    risk_data.get("risk_level"),

                "ml_phishing_probability":
                    ml_data.get(
                        "phishing_probability"
                    ),

                "top_risk_contributors":
                    risk_data.get(
                        "top_contributors",
                        []
                    ),

                "evidence_coverage":
                    risk_data.get(
                        "evidence_coverage"
                    ),

                "ai_explanation":
                    ai_data.get(
                        "explanation"
                    ),

                "recommendations":
                    ai_data.get(
                        "recommendations",
                        []
                    )
            },


            # ------------------------------------------------
            # Which checks actually succeeded
            # ------------------------------------------------

            "analysis_status":
                analysis_status,

            "analysis_coverage":
                analysis_coverage,


            # ------------------------------------------------
            # Safety / accuracy notice
            # ------------------------------------------------

            "disclaimer": (
                "This system performs passive defensive "
                "cybersecurity analysis. Results are based "
                "on live evidence available at investigation "
                "time. External services may sometimes be "
                "unavailable. Missing data is reported as "
                "unavailable and is not fabricated."
            )
        }


    # ========================================================
    # INVALID URL / USER INPUT
    # ========================================================

    except ValueError as exc:

        raise HTTPException(
            status_code=400,
            detail=str(exc)
        )


    # ========================================================
    # INTERNAL ANALYSIS FAILURE
    # ========================================================

    except RuntimeError as exc:

        raise HTTPException(
            status_code=500,
            detail=str(exc)
        )


    except Exception as exc:

        raise HTTPException(

            status_code=500,

            detail=(
                "Investigation failed: "
                f"{exc}"
            )
        )


# ============================================================
# FRONTEND HOME PAGE
# ============================================================

@app.get("/")
def index():

    index_file = (
        FRONT
        / "index.html"
    )

    if not index_file.exists():

        raise HTTPException(
            status_code=404,
            detail=(
                "frontend/index.html "
                "was not found."
            )
        )

    return FileResponse(
        index_file
    )