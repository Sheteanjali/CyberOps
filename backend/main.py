# ============================================================

# File Name: main.py

#

# Project: AI-Powered Cybersecurity Simulator with

#          OSINT-Based Phishing Detection

#

# Version: 11.1.0

#

# Description:

# Main FastAPI backend for real-time passive phishing

# investigation.

#

# Features:

# - Real URL feature extraction

# - DNS/IP OSINT

# - RDAP domain intelligence

# - SSL/TLS analysis

# - Threat-intelligence lookup

# - Trained ML phishing prediction

# - Evidence-aware risk correlation

# - AI explanation

# - AI Lab Coach

# - 11 modules with AI-powered Learn sections and 110 hands-on labs

# - Backend-authoritative CyberBox

# - Server-side session management

# - Server-side flag validation

# ============================================================

from concurrent.futures import ThreadPoolExecutor

from datetime import datetime, timezone

from pathlib import Path
import ipaddress
import socket


from typing import Any, Dict, List, Optional
import logging
import math

from fastapi import FastAPI, Header, HTTPException, UploadFile, File, Form

from fastapi.responses import FileResponse, JSONResponse

from fastapi.staticfiles import StaticFiles

from pydantic import BaseModel, Field

from sqlalchemy import select

# ============================================================

# ANALYSIS MODULES

# ============================================================

from .url_analyzer import extract_features

from .osint_analyzer import analyze_host

from .domain_analyzer import analyze_domain

from .ssl_analyzer import analyze_ssl

from .threat_intel import analyze_reputation

from .ml_predictor import predict, explain_prediction

from .risk_score import calculate

from .ai_explanation import generate

from .evidence_correlation import correlate as correlate_evidence, build_relationship_graph as build_correlation_graph, capabilities as correlation_capabilities

from .case_engine import (

    create_case,

    get_case,

    list_cases,

    add_evidence,

    add_note,

    attach_analysis,

    attach_relationship_graph,

    get_relationship_graph,

    verify_relationship_graph,

    relationship_summary,

    summary as case_summary,

    capabilities as case_capabilities,

    search_cases,

    update_status,

    set_severity,

    assign_case,

)

from .services import siem_engine
from .services import evidence_manager
from .services import incident_response

# ============================================================

# CYBERLAB AI v8.0 CURRICULUM ENGINE

# ============================================================

from .lab_engine import (

    catalog as lab_catalog,

    get_lab_details,

    learning_catalog,

    start_learning,

    answer_learning,

    learning_progress,

    start_session,

    execute_command,

    validate_flag,

    session_status,

)

# ============================================================

# PROJECT PATHS

# ============================================================

logger = logging.getLogger(__name__)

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

        "using OSINT, threat intelligence, machine learning and "

        "an isolated practical SOC CyberBox."

    ),

    version="11.1.0"

)

# ============================================================

# STATIC FRONTEND

# ============================================================

app.mount(

    "/static",

    StaticFiles(

        directory=str(FRONT)

    ),

    name="static"

)

# ============================================================

# PHISHING ANALYSIS REQUEST

# ============================================================

class AnalyzeRequest(BaseModel):

    url: str = Field(

        ...,

        min_length=3,

        max_length=2048,

        description=(
            "Suspicious HTTP/HTTPS URL to investigate"
        )
    )

    external_enrichment_consent: bool = Field(
        default=False,
        description=(
            "Explicit consent to passive external DNS/RDAP/TLS/"
            "threat-intelligence enrichment"
        ),
    )

# ============================================================

# AI LAB COACH REQUEST

# ============================================================

class LabCoachRequest(BaseModel):

    """

    Evidence sent by a safe/local cybersecurity training lab.

    This endpoint does not execute payloads,

    crack external credentials,

    run malware or attack public systems.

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

        description=(

            "Optional learner answer for coaching"

        )

    )

# ============================================================

# SAFE AI LAB COACH

# ============================================================

LAB_COACH_MODULES = {

    "phishing": {

        "title":

            "Phishing Triage",

        "recommendations": [

            "Verify the sender and destination independently.",

            "Do not open suspicious links directly.",

            "Report suspicious messages through the approved channel."

        ]

    },

    "xss": {

        "title":

            "XSS Defense",

        "recommendations": [

            "Use context-aware output encoding.",

            "Sanitize untrusted HTML only when HTML input is required.",

            "Use Content Security Policy as defense in depth."

        ]

    },

    "sqli": {

        "title":

            "SQL Injection Defense",

        "recommendations": [

            "Use parameterized queries or prepared statements.",

            "Keep user input separate from SQL syntax.",

            "Use least-privileged database accounts."

        ]

    },

    "password": {

        "title":

            "Password Security",

        "recommendations": [

            "Use long and unique passwords or passphrases.",

            "Avoid common words, dates, sequences and reused passwords.",

            "Use a password manager and enable MFA."

        ]

    },

    "malware": {

        "title":

            "Malware Triage",

        "recommendations": [

            "Keep suspicious artifacts isolated.",

            "Preserve hashes, metadata, strings and endpoint evidence.",

            "Do not execute an unknown sample during basic static triage."

        ]

    },

    "virus": {

        "title":

            "Propagation & Containment",

        "recommendations": [

            "Isolate affected systems quickly.",

            "Use network segmentation to reduce lateral movement.",

            "Patch vulnerable systems and monitor for reinfection."

        ]

    },

    "ransomware": {

        "title":

            "Ransomware Response",

        "recommendations": [

            "Contain affected systems first.",

            "Preserve incident evidence before cleanup.",

            "Restore only from verified clean backups after containment."

        ]

    },

    "social": {

        "title":

            "Social Engineering Defense",

        "recommendations": [

            "Verify unexpected requests using an independent trusted channel.",

            "Do not share passwords, OTPs or confidential data under pressure.",

            "Treat urgency, authority, fear, reward and secrecy as warning signals."

        ]

    },

    "weak": {

        "title":

            "Weak Credential Analysis",

        "recommendations": [

            "Avoid predictable words, years and keyboard patterns.",

            "Use a unique credential for every account.",

            "Use a password manager and MFA."

        ]

    },

    "leakage": {

        "title":

            "Data Leakage Prevention",

        "recommendations": [

            "Minimize collection and sharing of sensitive data.",

            "Use role-based access control and encryption.",

            "Use approved channels for sensitive information."

        ]

    },

    "quiz": {

        "title":

            "CyberLab Study Coach",

        "recommendations": [

            "Review concepts behind incorrect answers.",

            "Repeat incomplete practical rooms.",

            "Base security decisions on evidence rather than one indicator."

        ]

    }

}

# ============================================================

# SAFE DISPLAY TEXT

# ============================================================

def _safe_text(

    value: Any,

    limit: int = 180

) -> str:

    """

    Convert simulator evidence to short display-safe text.

    """

    if value is None:

        return "Unavailable"

    if isinstance(value, bool):

        return "Yes" if value else "No"

    if isinstance(

        value,

        (int, float)

    ):

        return str(value)

    if isinstance(

        value,

        (list, tuple, set)

    ):

        items = [

            _safe_text(

                item,

                80

            )

            for item in list(value)[:6]

        ]

        return (

            ", ".join(items)

            if items

            else "None"

        )

    if isinstance(value, dict):

        pairs = []

        for key, item in list(

            value.items()

        )[:6]:

            pairs.append(

                f"{key}: "

                f"{_safe_text(item, 80)}"

            )

        return (

            "; ".join(pairs)

            if pairs

            else "None"

        )

    cleaned = " ".join(

        str(value).split()

    )

    return cleaned[:limit]

# ============================================================

# LAB FINDINGS

# ============================================================

def _lab_findings(

    module: str,

    evidence: Dict[str, Any]

) -> List[str]:

    """

    Build findings only from evidence actually supplied

    by the lab.

    No fabricated detections are added.

    """

    findings: List[str] = []

    for key, value in list(

        evidence.items()

    )[:12]:

        if value in (

            None,

            "",

            [],

            {},

            False

        ):

            continue

        label = (

            str(key)

            .replace("_", " ")

            .strip()

            .title()

        )

        findings.append(

            f"{label}: "

            f"{_safe_text(value)}"

        )

    if not findings:

        findings.append(

            "No strong simulator evidence was "

            "supplied for this action."

        )

    return findings

# ============================================================

# LAB EVIDENCE CONFIDENCE

# ============================================================

def _lab_confidence(

    evidence: Dict[str, Any]

) -> int:

    """

    Confidence reflects evidence coverage.

    It is NOT a maliciousness probability.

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

# ============================================================

# GENERATE LAB COACH RESPONSE

# ============================================================

def generate_lab_coach(

    module: str,

    action: str,

    evidence: Dict[str, Any],

    learner_answer: Optional[str] = None

) -> Dict[str, Any]:

    """

    Evidence-based coach for safe training modules.

    It is deterministic and transparent.

    It does not falsely claim that an external LLM

    was called.

    """

    module_key = (

        module

        .strip()

        .lower()

    )

    # --------------------------------------------------------

    # INVESTIGATOR HAS ITS OWN REAL PIPELINE

    # --------------------------------------------------------

    if module_key == "investigator":

        return {

            "module":

                "investigator",

            "title":

                "AI / OSINT URL Investigation",

            "status":

                "Use /api/analyze",

            "message": (

                "The URL investigation room has a "

                "dedicated real passive OSINT + ML + "

                "risk + AI explanation pipeline."

            ),

            "endpoint":

                "/api/analyze"

        }

    config = LAB_COACH_MODULES.get(

        module_key

    )

    if not config:

        raise ValueError(

            f"Unsupported training module: "

            f"{module}"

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

            "Learner answer received. "

            "Compare it with the observed evidence "

            "and defensive recommendations shown below."

        )

    return {

        "module":

            module_key,

        "title":

            config["title"],

        "action":

            action,

        "analysis_type":

            "Evidence-based defensive lab coaching",

        "findings":

            findings,

        "recommendations":

            recommendations,

        "confidence":

            _lab_confidence(

                evidence

            ),

        "confidence_meaning": (

            "Evidence coverage score, "

            "not maliciousness probability"

        ),

        "learner_feedback":

            answer_feedback,

        "safety": {

            "local_training_only":

                True,

            "external_attack_performed":

                False,

            "credential_cracking_performed":

                False,

            "malware_execution_performed":

                False

        },

        "generated_at":

            datetime.now(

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

    Return dynamic evidence-based guidance

    for simulator rooms.

    The OSINT investigator remains on /api/analyze

    because that endpoint performs real passive

    lookups and ML prediction.

    """

    try:

        if len(

            req.evidence

        ) > 50:

            raise ValueError(

                "Lab evidence contains too many fields. "

                "Send at most 50 evidence items."

            )

        return generate_lab_coach(

            module=

                req.module,

            action=

                req.action,

            evidence=

                req.evidence,

            learner_answer=

                req.learner_answer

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

    If an external service or network lookup fails,

    return the actual failure instead of generating

    fake/default security results.

    """

    try:

        data = function(*args)

        if data is None:

            return {

                "lookup_performed":

                    False,

                "status":

                    "Unavailable",

                "source":

                    module_name,

                "error": (

                    f"{module_name} returned no data"

                )

            }

        return data

    except Exception as exc:

        return {

            "lookup_performed":

                False,

            "status":

                "Unavailable",

            "source":

                module_name,

            "error":

                str(exc)

        }

# ============================================================

# PUBLIC DESTINATION VALIDATION

# ============================================================

def validate_public_destination(host: str) -> list[str]:
    """Resolve a hostname and reject destinations outside public address scope."""
    if not isinstance(host, str) or not host.strip():
        raise ValueError("A valid hostname is required.")

    try:
        records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ValueError("Hostname could not be resolved safely.") from exc

    addresses = []
    for record in records:
        value = str(record[4][0]).split("%", 1)[0]
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if not address.is_global:
            raise ValueError(
                "The destination resolves to a private, loopback, "
                "reserved or link-local address."
            )
        normalized = str(address)
        if normalized not in addresses:
            addresses.append(normalized)

    if not addresses:
        raise ValueError("No public IP address was resolved.")
    return addresses

# ML PROBABILITY NORMALIZATION

# ============================================================

def get_ml_probability(ml_data: Dict[str, Any]) -> float:
    """Normalize an explicitly reported model probability to [0, 1].

    Invalid or missing predictions are errors, never silently treated as 0%.
    """
    if not isinstance(ml_data, dict) or "phishing_probability" not in ml_data:
        raise RuntimeError("ML predictor did not return phishing_probability")
    try:
        value = float(ml_data["phishing_probability"])
    except (TypeError, ValueError) as exc:
        raise RuntimeError("ML predictor returned a nonnumeric probability") from exc
    if not math.isfinite(value) or value < 0 or value > 100:
        raise RuntimeError("ML predictor returned an out-of-range probability")
    if value > 1:
        value /= 100.0
    return value

# ============================================================

# INVESTIGATION STATUS / COVERAGE HELPERS

# ============================================================

def _lookup_available(

    data: Dict[str, Any],

    *,

    require_status: Optional[str] = None

) -> bool:

    """

    Return True only when a module reports that its

    real lookup actually ran.

    When require_status is supplied, the provider

    must also return that expected status.

    """

    if not isinstance(

        data,

        dict

    ):

        return False

    performed = (

        data.get(

            "lookup_performed"

        ) is True

        or

        data.get(

            "checked"

        ) is True

    )

    if not performed:

        return False

    if require_status is not None:

        return (

            data.get("status")

            == require_status

        )

    # An explicit error means that this evidence

    # family was not successfully completed.

    return not bool(

        data.get("error")

    )

# ============================================================

# ANALYSIS COVERAGE

# ============================================================

def _analysis_coverage(

    analysis_status: Dict[str, bool]

) -> Dict[str, Any]:

    checks = {

        key:

            bool(value)

        for key, value

        in analysis_status.items()

    }

    completed = sum(

        1

        for value

        in checks.values()

        if value

    )

    total = len(

        checks

    )

    return {

        "score": (

            round(

                completed

                / total

                * 100

            )

            if total

            else 0

        ),

        "completed":

            completed,

        "total":

            total,

        "checks":

            checks,

        "unavailable": [

            key

            for key, value

            in checks.items()

            if not value

        ],

        "meaning": (

            "Coverage shows which investigation "

            "stages returned usable evidence. "

            "It is not a phishing probability."

        )

    }

# ============================================================

# LEARNING LAB / CYBERBOX API — v8.0

# ============================================================

#

# IMPORTANT:

#

# The authoritative lab state now lives inside:

#

#     backend/lab_engine.py

#

# main.py only exposes the engine through FastAPI.

#

# Therefore:

#

# - session state is backend controlled

# - evidence progress is backend controlled

# - flags are backend validated

# - XP/scoring comes from the lab engine

# - frontend does not need to know expected flags

#

# ============================================================

# ============================================================

# LAB START REQUEST

# ============================================================

class LabStartRequest(

    BaseModel

):

    lab_id: str = Field(

        ...,

        min_length=4,

        max_length=64

    )

# ============================================================

# LAB COMMAND REQUEST

# ============================================================

class LabCommandRequest(

    BaseModel

):

    session_id: str = Field(

        ...,

        min_length=8,

        max_length=80

    )

    command: str = Field(

        ...,

        min_length=1,

        max_length=240

    )

# ============================================================

# LAB FLAG REQUEST

# ============================================================

class LabFlagRequest(

    BaseModel

):

    session_id: str = Field(

        ...,

        min_length=8,

        max_length=80

    )

    flag: str = Field(

        ...,

        min_length=8,

        max_length=200

    )

# ============================================================

# MODULE LEARNING API — v8.0

# ============================================================

@app.get("/api/labs/modules/{module}/learning")

def get_module_learning(module: str):

    """Return the AI-powered Learn section for one module."""

    try:

        return learning_catalog(module.strip().lower())

    except ValueError as exc:

        raise HTTPException(status_code=404,detail=str(exc))

    except Exception as exc:

        raise HTTPException(status_code=500,detail=f"Unable to load module learning content: {exc}")

# ============================================================

# LAB DETAILS API — v8.0

# ============================================================

@app.get("/api/labs/details/{lab_id}")

def get_lab(lab_id: str):

    """Return authoritative metadata, tasks and walkthrough for one lab."""

    try:

        return get_lab_details(lab_id)

    except ValueError as exc:

        raise HTTPException(status_code=404,detail=str(exc))

    except Exception as exc:

        raise HTTPException(status_code=500,detail=f"Unable to load lab details: {exc}")

# ============================================================

# GET COMPLETE LAB CATALOG

# ============================================================

@app.get(

    "/api/labs/catalog"

)

def get_lab_catalog():

    """

    Return the public CyberLab v8.0 curriculum catalog.

    The catalog comes from lab_engine.py rather than

    being duplicated in main.py.

    """

    try:

        return lab_catalog()

    except Exception as exc:

        raise HTTPException(

            status_code=500,

            detail=(

                "Unable to load lab catalog: "

                f"{exc}"

            )

        )

# ============================================================

@app.get("/api/labs/{lab_id}/details")

def lab_details(lab_id: str):

    """Return one backend-authoritative lab definition."""

    try:

        return get_lab_details(lab_id)

    except ValueError as exc:

        raise HTTPException(status_code=404, detail=str(exc))

# START PRACTICAL LAB

# ============================================================

@app.post(

    "/api/labs/start"

)

def start_lab(

    req: LabStartRequest

):

    """

    Create one temporary backend-authoritative

    CyberBox session.

    The actual session is created by lab_engine.py.

    """

    try:

        return start_session(

            req.lab_id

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

                "Unable to start lab: "

                f"{exc}"

            )

        )

# ============================================================

# EXECUTE CYBERBOX COMMAND

# ============================================================

@app.post(

    "/api/labs/command"

)

def lab_command(

    req: LabCommandRequest

):

    """

    Execute one allowlisted virtual CyberBox command.

    Commands are interpreted by lab_engine.py.

    They are NOT passed to:

    - subprocess

    - operating-system shell

    - PowerShell

    - CMD

    - external target systems

    """

    try:

        return execute_command(

            req.session_id,

            req.command

        )

    except ValueError as exc:

        raise HTTPException(

            status_code=404,

            detail=str(exc)

        )

    except Exception as exc:

        raise HTTPException(

            status_code=500,

            detail=(

                "CyberBox command failed: "

                f"{exc}"

            )

        )

# ============================================================

# SUBMIT / VALIDATE FLAG

# ============================================================

@app.post(

    "/api/labs/submit-flag"

)

def submit_lab_flag(

    req: LabFlagRequest

):

    """

    Validate a practical-lab flag.

    Validation is performed by the backend v8.0

    lab engine instead of JavaScript.

    """

    try:

        return validate_flag(

            req.session_id,

            req.flag

        )

    except ValueError as exc:

        raise HTTPException(

            status_code=404,

            detail=str(exc)

        )

    except Exception as exc:

        raise HTTPException(

            status_code=500,

            detail=(

                "Flag validation failed: "

                f"{exc}"

            )

        )

# ============================================================

# GET LAB SESSION STATUS

# ============================================================

@app.get(

    "/api/labs/{session_id}/status"

)

def lab_status(

    session_id: str

):

    """

    Return public state for one CyberBox session.

    Secret flag material is not exposed here.

    """

    try:

        return session_status(

            session_id

        )

    except ValueError as exc:

        raise HTTPException(

            status_code=404,

            detail=str(exc)

        )

    except Exception as exc:

        raise HTTPException(

            status_code=500,

            detail=(

                "Unable to read lab status: "

                f"{exc}"

            )

        )

# ============================================================

# HEALTH CHECK

# ============================================================

@app.get(

    "/api/health"

)

def health():

    """

    Basic backend health endpoint.

    Used by index.html to dynamically display

    backend/platform availability.

    """

    return {

        "status":

            "ok",

        "version":

            "11.1.0",

        "backend":

            "FastAPI",

        "analysis_mode":

            "Real-time passive defensive analysis",

        "lab_engine":

            "CyberLab v8.0 backend-authoritative curriculum",

        "lab_catalog_count":

            len(

                lab_catalog()

            ),

        "timestamp":

            datetime.now(

                timezone.utc

            ).isoformat()

    }

# ============================================================

# PHISHING INVESTIGATION API

# ============================================================

def _replay_phishing_analysis(event):
    payload = event.get("raw_payload") or {}
    case_id = event.get("case_id")
    if not case_id:
        raise RuntimeError(
            "The idempotent analysis record has no linked case."
        )

    case_data = get_case(case_id)
    if case_data is None:
        raise RuntimeError(
            "The idempotent analysis case could not be loaded."
        )

    evidence_id = payload.get("analysis_evidence_id")
    evidence_record = next(
        (
            item
            for item in case_data.get("evidence", [])
            if item.get("evidence_id") == evidence_id
        ),
        None,
    )
    if evidence_record is None or not isinstance(
        evidence_record.get("value"), dict
    ):
        raise RuntimeError(
            "The idempotent analysis evidence could not be loaded."
        )

    analysis = evidence_record["value"]
    url_data = analysis.get("url_analysis") or {}
    risk_data = analysis.get("risk") or {}
    ml_data = analysis.get("machine_learning") or {}
    correlation_data = analysis.get("evidence_correlation") or {}
    ai_data = analysis.get("ai_analysis") or {}
    alerts = siem_engine.list_alerts(
        limit=100,
        case_id=case_id,
        event_id=event.get("id"),
    )
    graph = analysis.get("relationship_graph")
    analysis_status = analysis.get("analysis_status") or {}

    return {
        "duplicate_request": True,
        "investigation": {
            "case_id": case_id,
            "started_at": case_data.get("created_at"),
            "completed_at": payload.get("analysis_completed_at"),
            "processing_seconds": 0,
            "analysis_type": "Passive defensive phishing investigation",
            "backend_version": "11.1.0",
            "idempotent_replay": True,
        },
        "url": {
            "original": case_data.get("target"),
            "normalized": url_data.get("normalized_url"),
            "host": url_data.get("host"),
            "registered_domain": url_data.get("registered_domain"),
            "scheme": url_data.get("scheme"),
        },
        "url_analysis": url_data,
        "osint": analysis.get("osint"),
        "domain": analysis.get("domain"),
        "ssl": analysis.get("ssl"),
        "threat_intelligence": analysis.get("threat_intelligence"),
        "machine_learning": ml_data,
        "risk": risk_data,
        "ai_analysis": ai_data,
        "xai": analysis.get("xai"),
        "evidence_correlation": correlation_data,
        "relationship_graph": graph,
        "case": {
            "case_id": case_id,
            "status": case_data.get("status"),
            "severity": case_data.get("severity"),
            "evidence_fingerprint": case_data.get("evidence_fingerprint"),
            "graph_fingerprint": (graph or {}).get("graph_fingerprint"),
            "relationship_graph_available": bool(graph),
            "statistics": case_data.get("statistics"),
            "event_ids": [event.get("id")],
            "alert_ids": [alert["id"] for alert in alerts],
            "evidence_ids": [evidence_id],
        },
        "siem": {
            "event_id": event.get("id"),
            "alerts": alerts,
            "alerts_created_count": 0,
            "alert_decision": payload.get("alert_decision"),
            "linked_case_id": case_id,
            "idempotent_replay": True,
        },
        "correlation_summary": {
            "risk_score": risk_data.get("risk_score"),
            "risk_level": risk_data.get("risk_level"),
            "ml_phishing_probability": ml_data.get("phishing_probability"),
            "top_risk_contributors": risk_data.get("top_contributors", []),
            "evidence_coverage": risk_data.get("evidence_coverage"),
            "correlation_confidence": correlation_data.get("confidence"),
            "supporting_evidence": correlation_data.get(
                "supporting_evidence", []
            ),
            "conflicting_evidence": correlation_data.get(
                "conflicting_evidence", []
            ),
            "evidence_gaps": correlation_data.get("evidence_gaps", []),
            "ai_explanation": ai_data.get("explanation"),
            "recommendations": ai_data.get("recommendations", []),
        },
        "analysis_status": analysis_status,
        "analysis_coverage": _analysis_coverage(analysis_status),
        "disclaimer": (
            "This system performs passive defensive cybersecurity analysis. "
            "Results are reused from the original idempotent request; they are "
            "not a new analysis or a new alert."
        ),
    }


@app.post(

    "/api/analyze"

)

def analyze(

    req: AnalyzeRequest,
    idempotency_key: Optional[str] = Header(
        default=None,
        alias="Idempotency-Key",
    ),

):

    # --------------------------------------------------------

    # CREATE REAL INVESTIGATION CASE

    # --------------------------------------------------------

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

        if idempotency_key is not None:
            idempotency_key = idempotency_key.strip()
            if not idempotency_key or len(idempotency_key) > 128:
                raise ValueError(
                    "Idempotency-Key must contain 1-128 non-space characters."
                )

        if not isinstance(req.external_enrichment_consent, bool):
            raise ValueError(
                "external_enrichment_consent must be true or false."
            )

        if idempotency_key:
            existing_event = (
                siem_engine.find_phishing_analysis_by_idempotency_key(
                    idempotency_key
                )
            )
            if existing_event is not None:
                existing_url = (
                    existing_event.get("source_metadata") or {}
                ).get("normalized_url")
                if existing_url != normalized_url:
                    return JSONResponse(
                        status_code=409,
                        content={
                            "detail": (
                                "Idempotency-Key was already used for a "
                                "different normalized URL."
                            )
                        },
                    )
                return _replay_phishing_analysis(existing_event)

        enrichment_status = None
        if req.external_enrichment_consent:
            try:
                public_addresses = validate_public_destination(host)
                enrichment_status = {
                    "lookup_permitted": True,
                    "resolved_public_addresses": public_addresses,
                }
            except ValueError as exc:
                enrichment_status = {
                    "lookup_permitted": False,
                    "error": str(exc),
                }
        else:
            enrichment_status = {
                "lookup_permitted": False,
                "error": "External enrichment was not consented.",
            }

        # Create the case only after URL parsing succeeds.
        case = create_case(
            req.url,
            case_type="Phishing Investigation",
            title="AI/OSINT Phishing Investigation",
            metadata={"api": "/api/analyze", "backend_version": "11.1.0"},
        )
        case_id = case["case_id"]

        # ====================================================

        # 2-5. REAL PASSIVE OSINT LOOKUPS

        # ====================================================

        #

        # These are independent network operations.

        #

        # Run them in parallel for faster investigation.

        # ====================================================

        if not enrichment_status["lookup_permitted"]:
            unavailable_external = {
                "lookup_performed": False,
                "status": "Unavailable",
                "source": "external_enrichment",
                "error": enrichment_status["error"],
                "external_enrichment_consent": False,
            }
            osint_data = dict(unavailable_external)
            domain_data = dict(unavailable_external)
            ssl_data = dict(unavailable_external)
            threat_data = dict(unavailable_external)
        else:
            with ThreadPoolExecutor(
                max_workers=4
            ) as executor:
                osint_future = executor.submit(
                    safe_execute,
                    "DNS/IP OSINT",
                    analyze_host,
                    host,
                    normalized_url,
                )
                domain_future = executor.submit(
                    safe_execute,
                    "RDAP Domain Intelligence",
                    analyze_domain,
                    host,
                )
                ssl_future = executor.submit(
                    safe_execute,
                    "SSL/TLS Analysis",
                    analyze_ssl,
                    host,
                )
                threat_future = executor.submit(
                    safe_execute,
                    "Threat Intelligence",
                    analyze_reputation,
                    normalized_url,
                )

                osint_data = osint_future.result()
                domain_data = domain_future.result()
                ssl_data = ssl_future.result()
                threat_data = threat_future.result()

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

        # 9. MODEL EXPLAINABILITY + MULTI-SOURCE CORRELATION

        # ====================================================

        try:

            xai_data = explain_prediction(url_data["features"],top_n=10)

        except Exception as exc:

            xai_data = {"available":False,"reason":str(exc)}

        correlation_data = correlate_evidence(

            url_features=url_data,

            osint=osint_data,

            domain_info=domain_data,

            ssl_info=ssl_data,

            threat_intel=threat_data,

            ml=ml_data,

            risk=risk_data,

            xai=xai_data

        )

        case_data = attach_analysis(

            case_id,

            risk=risk_data,

            ml=ml_data,

            xai=xai_data,

            correlation=correlation_data,

            actor="analysis_pipeline"

        )

        # ====================================================

        # ====================================================

        # RELATIONSHIP GRAPH

        # ====================================================

        try:

            relationship_graph=build_correlation_graph(

                url=normalized_url,url_features=url_data,osint=osint_data,

                domain_info=domain_data,ssl_info=ssl_data,threat_intel=threat_data,

                ml=ml_data,risk=risk_data,xai=xai_data,case=case_data

            )

            case_data=attach_relationship_graph(case_id,relationship_graph,actor="analysis_pipeline")

            relationship_graph_available=True

        except Exception as exc:

            relationship_graph={"available":False,"status":"Unavailable","error":str(exc),"nodes":[],"edges":[]}

            relationship_graph_available=False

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

            "ssl_tls": _lookup_available(ssl_data),

            # ------------------------------------------------

            # IMPORTANT:

            #

            # "No existing report" does NOT mean that

            # reputation evidence says the URL is clean.

            #

            # It means the threat-intelligence provider has

            # no usable existing report.

            # ------------------------------------------------

            "threat_intelligence":

                _lookup_available(

                    threat_data,

                    require_status=

                        "Available"

                ),

            "machine_learning":

                True,

            "risk_correlation":

                True,

            "ai_explanation":

                True,

            "model_explainability":

                bool(xai_data) and xai_data.get("available",True) is not False,

            "evidence_correlation":

                True,

            "case_management":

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

        risk_severity = str(
            risk_data.get("risk_level") or ""
        ).strip().lower()
        if risk_severity not in {
            "info",
            "low",
            "medium",
            "high",
            "critical",
        }:
            raise RuntimeError(
                "Phishing analysis completed without a valid "
                "severity, so it could not be linked to the SIEM."
            )

        raw_risk_score = risk_data.get("risk_score")
        if (
            isinstance(raw_risk_score, bool)
            or not isinstance(raw_risk_score, (int, float))
            or not 0 <= raw_risk_score <= 100
        ):
            raise RuntimeError(
                "Phishing analysis completed without a valid "
                "risk score, so it could not be linked to the SIEM."
            )

        phishing_evidence = {
            "url_analysis": url_data,
            "osint": osint_data,
            "domain": domain_data,
            "ssl": ssl_data,
            "threat_intelligence": threat_data,
            "machine_learning": ml_data,
            "risk": risk_data,
            "ai_analysis": ai_data,
            "xai": xai_data,
            "evidence_correlation": correlation_data,
            "relationship_graph": relationship_graph,
            "analysis_status": analysis_status,
        }

        from .database import db_session

        with db_session() as db:
            evidence_record = add_evidence(
                case_id,
                source="phishing_analysis",
                finding="Persisted phishing analysis results",
                value=phishing_evidence,
                severity=risk_severity.title(),
                metadata={
                    "evidence_type": "phishing_analysis",
                    "source_api": "/api/analyze",
                    "target": normalized_url,
                    "observed_at": completed_at.isoformat(),
                    "original_source_timestamp": None,
                },
                actor="analysis_pipeline",
                db=db,
            )
            siem_result = siem_engine.ingest(
                {
                    "case_id": case_id,
                    "source": "phishing_analysis",
                    "event_type": "phishing_detected",
                    "severity": risk_severity,
                    "description": (
                        "Phishing analysis completed for "
                        + normalized_url
                    ),
                    "risk_score": int(raw_risk_score),
                    "raw_payload": {
                        "evidence_origin": "derived_phishing_analysis",
                        "analysis_evidence_id": evidence_record[
                            "evidence_id"
                        ],
                        "analysis_reference": evidence_record[
                            "evidence_id"
                        ],
                        "phishing_probability": ml_data.get(
                            "phishing_probability"
                        ),
                        "model_output": {
                            key: ml_data.get(key)
                            for key in (
                                "prediction",
                                "predicted_class",
                                "model_label",
                                "phishing_probability",
                                "legitimate_probability",
                                "confidence",
                                "model_type",
                                "model_file",
                            )
                        },
                        "risk_assessment": {
                            key: risk_data.get(key)
                            for key in (
                                "risk_score",
                                "risk_level",
                                "scoring_mode",
                                "raw_evidence_points",
                                "contributions",
                                "evidence_coverage",
                            )
                        },
                        "threat_intelligence": {
                            key: threat_data.get(key)
                            for key in (
                                "lookup_performed",
                                "status",
                                "source",
                                "malicious_detections",
                                "suspicious_detections",
                                "total_engines",
                                "retrieved_at",
                            )
                        },
                        "analysis_completed_at": (
                            completed_at.isoformat()
                        ),
                    },
                    "source_metadata": {
                        "source_api": "/api/analyze",
                        "case_id": case_id,
                        "analysis_evidence_id": evidence_record[
                            "evidence_id"
                        ],
                        "analysis_reference": evidence_record[
                            "evidence_id"
                        ],
                        "idempotency_key": idempotency_key,
                        "normalized_url": normalized_url,
                        "source_category": "analysis_derived",
                        "source_timestamp_available": False,
                    },
                },
                db=db,
            )

        case_data = get_case(case_id)

        # ====================================================

        # PART 2 ENDS HERE

        #

        # Part 3 continues with:

        #

        # - final investigation JSON response

        # - SOC correlation summary

        # - analysis coverage

        # - disclaimer

        # - HTTP error handling

        # - frontend "/" route

        # ====================================================

        # ====================================================

        # 9. FINAL REAL INVESTIGATION RESPONSE

        # ====================================================

        return {

            # ------------------------------------------------

            # INVESTIGATION INFORMATION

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

                "analysis_type": (

                    "Passive defensive "

                    "phishing investigation"

                ),

                "backend_version":

                    "11.1.0"

            },

            # ------------------------------------------------

            # TARGET URL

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

            # URL FEATURE ANALYSIS

            # ------------------------------------------------

            "url_analysis":

                url_data,

            # ------------------------------------------------

            # DNS / IP OSINT

            # ------------------------------------------------

            "osint":

                osint_data,

            # ------------------------------------------------

            # DOMAIN / RDAP

            # ------------------------------------------------

            "domain":

                domain_data,

            # ------------------------------------------------

            # SSL / TLS

            # ------------------------------------------------

            "ssl":

                ssl_data,

            # ------------------------------------------------

            # THREAT INTELLIGENCE

            # ------------------------------------------------

            "threat_intelligence":

                threat_data,

            # ------------------------------------------------

            # MACHINE LEARNING

            # ------------------------------------------------

            "machine_learning":

                ml_data,

            # ------------------------------------------------

            # RISK CORRELATION

            # ------------------------------------------------

            "risk":

                risk_data,

            # ------------------------------------------------

            # AI EXPLANATION

            # ------------------------------------------------

            "ai_analysis":

                ai_data,

            "xai":

                xai_data,

            "evidence_correlation":

                correlation_data,

            "relationship_graph": relationship_graph,

            "case": {

                "case_id": case_data.get("case_id"),

                "status": case_data.get("status"),

                "severity": case_data.get("severity"),

                "evidence_fingerprint": case_data.get("evidence_fingerprint"),

                "graph_fingerprint": (case_data.get("relationship_graph") or {}).get("graph_fingerprint"),

                "relationship_graph_available": relationship_graph_available,

                "statistics": case_data.get("statistics"),
                "event_ids": [siem_result["event_id"]],
                "alert_ids": [
                    alert["id"]
                    for alert in siem_result["alerts"]
                ],
                "evidence_ids": [
                    evidence_record["evidence_id"]
                ],

            },

            "siem": {
                "event_id": siem_result["event_id"],
                "alerts": siem_result["alerts"],
                "alerts_created_count": siem_result[
                    "alerts_created_count"
                ],
                "alert_decision": siem_result["alert_decision"],
                "linked_case_id": siem_result["case_id"],
            },

            # ------------------------------------------------

            # COMPACT SOC CORRELATION SUMMARY

            # ------------------------------------------------

            "correlation_summary": {

                "risk_score":

                    risk_data.get(

                        "risk_score"

                    ),

                "risk_level":

                    risk_data.get(

                        "risk_level"

                    ),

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

                "correlation_confidence":

                    correlation_data.get("confidence"),

                "supporting_evidence":

                    correlation_data.get("supporting_evidence",[]),

                "conflicting_evidence":

                    correlation_data.get("conflicting_evidence",[]),

                "evidence_gaps":

                    correlation_data.get("evidence_gaps",[]),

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

            # WHICH REAL CHECKS SUCCEEDED

            # ------------------------------------------------

            "analysis_status":

                analysis_status,

            "analysis_coverage":

                analysis_coverage,

            # ------------------------------------------------

            # SAFETY / ACCURACY NOTICE

            # ------------------------------------------------

            "disclaimer": (

                "This system performs passive defensive "

                "cybersecurity analysis. "

                "Results are based on live evidence "

                "available at investigation time. "

                "External services may sometimes be "

                "unavailable. "

                "Missing data is reported as unavailable "

                "and is not fabricated."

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

    # ========================================================

    # UNEXPECTED ANALYSIS FAILURE

    # ========================================================

    except Exception:
        logger.exception("Investigation pipeline failed")
        raise HTTPException(status_code=500, detail="Investigation failed; see server logs")

# ============================================================

# FRONTEND HOME PAGE

# ============================================================

@app.get("/")

def index():

    index_file = (

        FRONT

        / "unified.html"

    )

    if not index_file.exists():

        raise HTTPException(

            status_code=404,

            detail=(

            "frontend/unified.html "

                "was not found."

            )

        )

    return FileResponse(

        index_file

    )

# ============================================================

# BACKEND-AUTHORITATIVE LEARNING API — v9.0

# ============================================================

class LearningStartRequest(BaseModel):

    module: str = Field(...,min_length=2,max_length=32)

class LearningAnswerRequest(BaseModel):

    session_id: str = Field(...,min_length=8,max_length=80)

    item_id: str = Field(...,min_length=4,max_length=80)

    choice: str = Field(...,min_length=1,max_length=120)

@app.get("/api/learning/{module}")

def api_learning_catalog(module: str):

    try: return learning_catalog(module.strip().lower())

    except ValueError as exc: raise HTTPException(status_code=404,detail=str(exc))

@app.post("/api/learning/start")

def api_learning_start(req: LearningStartRequest):

    try: return start_learning(req.module.strip().lower())

    except ValueError as exc: raise HTTPException(status_code=400,detail=str(exc))

@app.post("/api/learning/answer")

def api_learning_answer(req: LearningAnswerRequest):

    try: return answer_learning(req.session_id,req.item_id,req.choice)

    except ValueError as exc: raise HTTPException(status_code=400,detail=str(exc))

@app.get("/api/learning/{session_id}/progress")

def api_learning_progress(session_id: str):

    try: return learning_progress(session_id)

    except ValueError as exc: raise HTTPException(status_code=404,detail=str(exc))

# ============================================================

# ADVANCED SOC / XAI CAPABILITIES

# ============================================================

from .advanced_intelligence import correlate as correlate_case

from .report_engine import json_report,ioc_csv,markdown_report

from .audit_engine import record as audit_record,recent as recent_audit

class AdvancedCaseRequest(BaseModel):

    url: str=Field(...,min_length=3,max_length=2048)

    url_analysis: Dict[str,Any]=Field(default_factory=dict)

    osint: Dict[str,Any]=Field(default_factory=dict)

    domain: Dict[str,Any]=Field(default_factory=dict)

    ssl: Dict[str,Any]=Field(default_factory=dict)

    threat_intel: Dict[str,Any]=Field(default_factory=dict)

    ml: Dict[str,Any]=Field(default_factory=dict)

    risk: Dict[str,Any]=Field(default_factory=dict)

    ai: Dict[str,Any]=Field(default_factory=dict)

@app.post("/api/advanced/correlate")

def advanced_correlate(req:AdvancedCaseRequest):

    case=correlate_case(req.url,req.url_analysis,req.osint,req.domain,req.ssl,req.threat_intel,req.ml,req.risk,req.ai)

    audit_record("advanced_case_correlated",{"fingerprint":case["evidence_fingerprint"],"target_host":__import__("urllib.parse",fromlist=["urlparse"]).urlparse(req.url).hostname})

    return case

@app.post("/api/advanced/report")

def advanced_report(req:AdvancedCaseRequest):

    case=correlate_case(req.url,req.url_analysis,req.osint,req.domain,req.ssl,req.threat_intel,req.ml,req.risk,req.ai)

    return {"case":case,"markdown":markdown_report(case),"json":json_report(case),"ioc_csv":ioc_csv(case)}

@app.get("/api/advanced/capabilities")

def advanced_capabilities():

    return {"project":"AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection","edition":"Ultimate v5","capabilities":["Live passive URL/DNS/IP/RDAP/TLS investigation","Threat-intelligence correlation","Trained ML phishing inference","Evidence-grounded AI/XAI explanation","Cross-source confidence and conflict-aware correlation","IOC extraction and export","Evidence fingerprinting","Professional SOC report generation","Safe CyberLab learning and practical labs","Server-side dynamic evidence and flags"],"safety":"Passive defensive investigation plus isolated fictional training labs; no public-system exploitation."}

@app.get("/api/advanced/audit")

def advanced_audit(limit:int=50):

    return {"events":recent_audit(limit)}

# ============================================================

# ADVANCED CASE MANAGEMENT API — v10.0

# ============================================================

class CaseNoteRequest(BaseModel):

    note: str=Field(...,min_length=1,max_length=8000)

    analyst: Optional[str]=Field(default=None,max_length=200)


class CaseCreateRequest(BaseModel):
    title: str = Field(..., min_length=1, max_length=255)
    description: Optional[str] = Field(default=None, max_length=4000)
    target: Optional[str] = Field(default=None, max_length=800)
    case_type: str = Field(default="Manual Investigation", max_length=100)
    severity: str = Field(default="Medium", max_length=20)
    assigned_to: Optional[str] = Field(default=None, max_length=150)


class CaseStatusRequest(BaseModel):
    status: str = Field(..., max_length=30)
    resolution_summary: Optional[str] = Field(default=None, max_length=8000)
    actor: str = Field(default="system-unverified", max_length=150)


class CasePriorityRequest(BaseModel):
    severity: str = Field(..., max_length=20)
    actor: str = Field(default="system-unverified", max_length=150)


class CaseAssignmentRequest(BaseModel):
    assigned_to: str = Field(..., min_length=1, max_length=150)
    actor: str = Field(default="system-unverified", max_length=150)


class CaseAlertLinkRequest(BaseModel):
    alert_id: str = Field(..., min_length=1, max_length=36)
    actor: str = Field(default="system-unverified", max_length=150)


class CaseEventLinkRequest(BaseModel):
    event_id: str = Field(..., min_length=1, max_length=36)
    actor: str = Field(default="system-unverified", max_length=150)


class EvidenceReferenceRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    evidence_type: str = Field(..., min_length=1, max_length=80)
    description: str = Field(..., min_length=1, max_length=4000)
    source: str = Field(..., min_length=1, max_length=200)
    collection_method: Optional[str] = Field(default=None, max_length=500)
    collector_label: Optional[str] = Field(default=None, max_length=200)
    collected_at: Optional[str] = Field(default=None, max_length=80)
    source_event_id: Optional[str] = Field(default=None, max_length=36)
    source_alert_id: Optional[str] = Field(default=None, max_length=36)
    actor_label: str = Field(default="system-unverified", max_length=200)


class EvidenceLifecycleRequest(BaseModel):
    status: str = Field(..., max_length=40)
    actor_label: str = Field(default="system-unverified", max_length=200)


class EvidenceHandlingRequest(BaseModel):
    activity_type: str = Field(..., min_length=1, max_length=80)
    description: str = Field(..., min_length=1, max_length=4000)
    actor_label: str = Field(default="system-unverified", max_length=200)
    metadata: dict[str, Any] = Field(default_factory=dict)


class ResponsePlanRequest(BaseModel):
    alert_id: Optional[str] = Field(default=None, max_length=36)
    incident_type: str = Field(..., min_length=1, max_length=200)
    action_type: str = Field(..., min_length=1, max_length=80)
    use_llm: bool = False
    actor_label: str = Field(default="system-unverified", max_length=150)


class ResponseApprovalRequest(BaseModel):
    analyst_label: str = Field(default="system-unverified", max_length=150)


class ResponseVerificationRequest(BaseModel):
    actor_label: str = Field(default="system-unverified", max_length=150)
    status: Optional[str] = Field(default=None, max_length=20)


class ResponseClosureRequest(BaseModel):
    resolution_summary: str = Field(..., min_length=1, max_length=8000)
    actor_label: str = Field(default="system-unverified", max_length=150)

@app.get("/api/cases")

def api_cases(
    status: Optional[str] = None,
    severity: Optional[str] = None,
    analyst: Optional[str] = None,
    q: Optional[str] = None,
    limit: int = 100,
):
    try:
        return {
            "cases": search_cases(
                query=q or "",
                status=status,
                severity=severity,
                analyst=analyst,
                limit=limit,
            )
        }
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

@app.post("/api/cases")
def api_create_case(req: CaseCreateRequest):
    try:
        case = create_case(
            req.target or req.title,
            case_type=req.case_type,
            title=req.title,
            analyst=req.assigned_to,
            severity=req.severity,
            metadata={
                "description": req.description,
                "created_by": "system-unverified",
                "authenticated": False,
            },
        )
        return case
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

@app.get("/api/cases/{case_id}")

def api_case(case_id:str):

    case=get_case(case_id)

    if not case:raise HTTPException(status_code=404,detail="Case not found.")

    return case

@app.get("/api/cases/{case_id}/workspace")
def api_case_workspace(case_id: str):
    case = get_case(case_id)
    if not case:
        raise HTTPException(status_code=404, detail="Case not found.")
    from .database import db_session
    from .models.event import SecurityEvent
    from .models.incident import CaseTimelineEntry, SecurityAlert
    with db_session() as db:
        alerts = db.scalars(
            select(SecurityAlert).where(
                SecurityAlert.case_id == case_id
            )
        ).all()
        events = db.scalars(
            select(SecurityEvent).where(
                SecurityEvent.case_id == case_id
            )
        ).all()
        timeline_entries = db.scalars(
            select(CaseTimelineEntry)
            .where(CaseTimelineEntry.case_id == case_id)
            .order_by(CaseTimelineEntry.recorded_at)
        ).all()
        timeline = list(case.get("timeline", []))
        existing_sources = {
            str(item.get("event_id") or item.get("id"))
            for item in timeline
            if isinstance(item, dict)
            and (item.get("event_id") or item.get("id"))
        }
        for entry in timeline_entries:
            if (
                entry.source_record_id
                and entry.source_record_id in existing_sources
            ):
                continue
            provenance = (
                entry.provenance
                if isinstance(entry.provenance, dict)
                else {}
            )
            timeline.append(
                {
                    "timestamp": (
                        entry.original_timestamp
                        or entry.recorded_at.isoformat()
                    ),
                    "event": entry.description or entry.activity_type
                    or "Case activity",
                    "activity_type": entry.activity_type,
                    "actor": provenance.get("actor") or "system",
                    "details": provenance.get("details") or {},
                    "provenance": provenance,
                    "source_record_id": entry.source_record_id,
                }
            )
        timeline.sort(
            key=lambda item: str(
                item.get("timestamp") or item.get("recorded_at") or ""
            )
        )
    return {
        "case": case,
        "alerts": [alert.to_dict() for alert in alerts],
        "events": [event.to_dict() for event in events],
        "notes": case.get("notes", []),
        "timeline": timeline,
    }

@app.post("/api/cases/{case_id}/response-plans")
def api_create_response_plan(case_id: str, req: ResponsePlanRequest):
    try:
        return incident_response.create_plan(
            case_id=case_id,
            alert_id=req.alert_id,
            action_type=req.action_type,
            incident_type=req.incident_type,
            use_llm=req.use_llm,
            actor=req.actor_label,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.get("/api/cases/{case_id}/response-plans")
def api_list_response_plans(case_id: str):
    try:
        return {"response_plans": incident_response.list_plans(case_id)}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

@app.get("/api/response-plans/{plan_id}")
def api_get_response_plan(plan_id: str):
    from .database import db_session
    from .models.incident import CaseResponseHistory
    init_db()
    with db_session() as db:
        record = db.get(CaseResponseHistory, plan_id)
        if record is None or record.action_type != "response_plan":
            raise HTTPException(status_code=404, detail="Response plan not found.")
        return incident_response.plan_detail(db, record)

@app.post("/api/response-plans/{plan_id}/approve")
def api_approve_response_plan(plan_id: str, req: ResponseApprovalRequest):
    try:
        return incident_response.approve_plan(
            plan_id,
            analyst=req.analyst_label,
            approved=True,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.post("/api/response-plans/{plan_id}/reject")
def api_reject_response_plan(plan_id: str, req: ResponseApprovalRequest):
    try:
        return incident_response.reject_plan(
            plan_id,
            analyst=req.analyst_label,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.post("/api/response-plans/{plan_id}/execute")
def api_execute_response_plan(plan_id: str, req: ResponseApprovalRequest):
    try:
        return incident_response.execute_plan(
            plan_id,
            actor=req.analyst_label,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.post("/api/response-plans/{plan_id}/verify")
def api_verify_response_plan(plan_id: str, req: ResponseVerificationRequest):
    try:
        return incident_response.verify_plan(
            plan_id,
            force_status=req.status,
            actor=req.actor_label,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.post("/api/response-plans/{plan_id}/close")
def api_close_response_plan(plan_id: str, req: ResponseClosureRequest):
    try:
        return incident_response.close_plan(
            plan_id,
            resolution_summary=req.resolution_summary,
            actor=req.actor_label,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.patch("/api/cases/{case_id}/status")
def api_case_status(case_id: str, req: CaseStatusRequest):
    try:
        return update_status(
            case_id,
            req.status,
            actor=req.actor,
            resolution_summary=req.resolution_summary,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.patch("/api/cases/{case_id}/priority")
def api_case_priority(case_id: str, req: CasePriorityRequest):
    try:
        return set_severity(case_id, req.severity, actor=req.actor)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

@app.patch("/api/cases/{case_id}/assignment")
def api_case_assignment(case_id: str, req: CaseAssignmentRequest):
    try:
        return assign_case(case_id, req.assigned_to, actor=req.actor)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

@app.get("/api/cases/{case_id}/context")

def api_case_context(case_id:str):

    from .services.correlation import build_chain

    try:

        context=build_chain(case_id)

    except ValueError as exc:

        raise HTTPException(status_code=400,detail=str(exc)) from exc

    if context is None:

        raise HTTPException(status_code=404,detail="Case not found.")

    return context

@app.get("/api/cases/{case_id}/summary")

def api_case_summary(case_id:str):

    try:return case_summary(case_id)

    except KeyError as exc:raise HTTPException(status_code=404,detail=str(exc))

@app.post("/api/cases/{case_id}/notes")

def api_case_note(case_id:str,req:CaseNoteRequest):

    try:return add_note(case_id,req.note,req.analyst)

    except KeyError as exc:raise HTTPException(status_code=404,detail=str(exc))

    except ValueError as exc:raise HTTPException(status_code=400,detail=str(exc))

@app.post("/api/cases/{case_id}/evidence/reference")
def api_register_reference_evidence(case_id: str, req: EvidenceReferenceRequest):
    try:
        return evidence_manager.register_reference(
            case_id=case_id,
            evidence_name=req.name,
            evidence_type=req.evidence_type,
            description=req.description,
            source=req.source,
            collection_method=req.collection_method,
            collector_label=req.collector_label,
            collected_at=req.collected_at,
            source_event_id=req.source_event_id,
            source_alert_id=req.source_alert_id,
            actor_label=req.actor_label,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

@app.post("/api/cases/{case_id}/evidence/upload")
async def api_register_file_evidence(
    case_id: str,
    file: UploadFile = File(...),
    name: str = Form(...),
    evidence_type: str = Form(...),
    description: str = Form(...),
    source: str = Form(...),
    collection_method: Optional[str] = Form(default=None),
    collector_label: Optional[str] = Form(default=None),
    collected_at: Optional[str] = Form(default=None),
    source_event_id: Optional[str] = Form(default=None),
    source_alert_id: Optional[str] = Form(default=None),
    actor_label: str = Form(default="system-unverified"),
):
    try:
        return evidence_manager.register_file(
            case_id=case_id,
            upload=file,
            evidence_name=name,
            evidence_type=evidence_type,
            description=description,
            source=source,
            collection_method=collection_method,
            collector_label=collector_label,
            collected_at=collected_at,
            source_event_id=source_event_id,
            source_alert_id=source_alert_id,
            actor_label=actor_label,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    finally:
        await file.close()

@app.get("/api/cases/{case_id}/evidence")
def api_list_case_evidence(case_id: str):
    try:
        return {"evidence": evidence_manager.list_evidence(case_id)}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

@app.get("/api/evidence/{evidence_id}")
def api_get_evidence(evidence_id: str):
    try:
        return evidence_manager.get_evidence(evidence_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

@app.post("/api/evidence/{evidence_id}/verify")
def api_verify_evidence(evidence_id: str, actor_label: str = "system-unverified"):
    try:
        return evidence_manager.verify_integrity(evidence_id, actor_label)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

@app.get("/api/evidence/{evidence_id}/custody")
def api_evidence_custody(evidence_id: str):
    try:
        return {"custody": evidence_manager.custody_history(evidence_id)}
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

@app.post("/api/evidence/{evidence_id}/custody/verify")
def api_verify_evidence_custody(evidence_id: str):
    try:
        return evidence_manager.verify_custody_chain(evidence_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

@app.patch("/api/evidence/{evidence_id}/lifecycle")
def api_update_evidence_lifecycle(evidence_id: str, req: EvidenceLifecycleRequest):
    try:
        return evidence_manager.update_lifecycle(
            evidence_id,
            req.status,
            req.actor_label,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.post("/api/evidence/{evidence_id}/custody")
def api_add_evidence_handling(evidence_id: str, req: EvidenceHandlingRequest):
    try:
        return evidence_manager.add_handling_record(
            evidence_id,
            req.activity_type,
            req.description,
            req.actor_label,
            req.metadata,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

@app.get("/api/evidence/{evidence_id}/download")
def api_download_evidence(evidence_id: str):
    try:
        path, download_name = evidence_manager.safe_download_path(evidence_id)
        return FileResponse(
            path,
            filename=download_name,
            media_type="application/octet-stream",
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except (FileNotFoundError, OSError):
        raise HTTPException(status_code=404, detail="Stored evidence file is missing or unavailable.")

@app.post("/api/cases/{case_id}/alerts/{alert_id}")
def api_link_case_alert(case_id: str, alert_id: str, req: CaseAlertLinkRequest):
    try:
        if req.alert_id != alert_id:
            raise ValueError("Alert ID in the path and body must match.")
        return siem_engine.link_alert_to_case(alert_id, case_id, req.actor)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.delete("/api/cases/{case_id}/alerts/{alert_id}")
def api_unlink_case_alert(case_id: str, alert_id: str, actor: str = "system-unverified"):
    try:
        return siem_engine.unlink_alert_from_case(alert_id, actor, case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.post("/api/cases/{case_id}/events/{event_id}")
def api_link_case_event(case_id: str, event_id: str, req: CaseEventLinkRequest):
    try:
        if req.event_id != event_id:
            raise ValueError("Event ID in the path and body must match.")
        return siem_engine.link_event_to_case(event_id, case_id, req.actor)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.delete("/api/cases/{case_id}/events/{event_id}")
def api_unlink_case_event(case_id: str, event_id: str, actor: str = "system-unverified"):
    try:
        return siem_engine.unlink_event_from_case(event_id, actor, case_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))

@app.get("/api/cases/{case_id}/relationships")

def api_case_relationships(case_id:str):

    try:

        graph=get_relationship_graph(case_id)

        if not graph:raise HTTPException(status_code=404,detail="No relationship graph attached to this case.")

        return graph

    except KeyError as exc:raise HTTPException(status_code=404,detail=str(exc))

@app.get("/api/cases/{case_id}/relationships/summary")

def api_case_relationship_summary(case_id:str):

    try:return relationship_summary(case_id)

    except KeyError as exc:raise HTTPException(status_code=404,detail=str(exc))

@app.get("/api/cases/{case_id}/relationships/verify")

def api_case_relationship_verify(case_id:str):

    try:return verify_relationship_graph(case_id)

    except KeyError as exc:raise HTTPException(status_code=404,detail=str(exc))

@app.get("/api/intelligence/capabilities")

def intelligence_capabilities():

    return {"evidence_correlation":correlation_capabilities(),"case_management":case_capabilities(),"relationship_graph":{"enabled":True,"integrated_with_analysis":True,"case_endpoints":True}}

# ============================================================

# ADVANCED PHISHING INVESTIGATION CENTER v23

# ============================================================

from .email_analyzer import analyze_email as analyze_email_artifact

from .brand_guard import analyze_brand as analyze_brand_identity

from .campaign_engine import correlate as correlate_campaign

class EmailInvestigationRequest(BaseModel):

    raw_email: Optional[str]=Field(default=None,max_length=200000)

    headers: Dict[str,Any]=Field(default_factory=dict)

    body: Optional[str]=Field(default=None,max_length=100000)

class BrandInvestigationRequest(BaseModel):

    target: str=Field(...,min_length=3,max_length=2048)

    claimed_brand: Optional[str]=Field(default=None,max_length=100)

class CampaignInvestigationRequest(BaseModel):

    samples: List[Dict[str,Any]]=Field(default_factory=list)

@app.post("/api/phishing/email/analyze")

def api_phishing_email(req:EmailInvestigationRequest):

    return analyze_email_artifact(req.raw_email,req.headers,req.body)

@app.post("/api/phishing/brand/analyze")

def api_phishing_brand(req:BrandInvestigationRequest):

    return analyze_brand_identity(req.target,req.claimed_brand)

@app.post("/api/phishing/campaign/correlate")

def api_phishing_campaign(req:CampaignInvestigationRequest):

    if len(req.samples)<2:raise HTTPException(status_code=400,detail="At least two samples are required for campaign correlation.")

    if len(req.samples)>100:raise HTTPException(status_code=400,detail="Maximum 100 samples per correlation request.")

    return correlate_campaign(req.samples)

@app.get("/api/phishing/advanced/capabilities")

def api_phishing_advanced_capabilities():

    return {"edition":"CyberLab AI Advanced Phishing v23","capabilities":["Passive URL/DNS/IP/RDAP/TLS/threat-intelligence investigation","Trained ML + XAI","Email/header forensics","IOC extraction","SPF/DKIM/DMARC result parsing from supplied headers","Reply-To and Return-Path mismatch evidence","Typosquatting and punycode triage","Evidence-grounded campaign correlation","Relationship graph","Case management and report generation"],"safety":"Defensive/passive analysis only. Correlation and similarity are evidence signals, not attacker attribution."}

# ============================================================

# CYBERLAB ATTACKBOX - isolated virtual training environment

# ============================================================

from . import attackbox_engine as _attackbox

from pydantic import BaseModel as _AttackBoxModel

class _AttackBoxStart(_AttackBoxModel):

    lab_id: str | None = None

class _AttackBoxCommand(_AttackBoxModel):

    session_id: str

    command: str

class _AttackBoxSession(_AttackBoxModel):

    session_id: str

@app.post('/api/attackbox/start')

def attackbox_start(req: _AttackBoxStart):

    try: return _attackbox.start(req.lab_id)

    except ValueError as exc: raise HTTPException(status_code=400,detail=str(exc))

@app.post('/api/attackbox/command')

def attackbox_command(req: _AttackBoxCommand):

    try: return _attackbox.execute(req.session_id,req.command)

    except ValueError as exc: raise HTTPException(status_code=400,detail=str(exc))

@app.post('/api/attackbox/status')

def attackbox_status(req: _AttackBoxSession):

    try: return _attackbox.status(req.session_id)

    except ValueError as exc: raise HTTPException(status_code=404,detail=str(exc))

@app.post('/api/attackbox/release')

def attackbox_release(req: _AttackBoxSession):

    return _attackbox.release(req.session_id)

# Custom AttackBox REST compatibility endpoints.

@app.get('/api/attackbox/{session_id}/status')

def attackbox_status_get(session_id: str):

    try:

        return _attackbox.status(session_id)

    except ValueError as exc:

        raise HTTPException(status_code=404, detail=str(exc))

@app.post('/api/attackbox/{session_id}/release')

def attackbox_release_by_id(session_id: str):

    return _attackbox.release(session_id)

# CYBERLAB AI - ADVANCED CYBER RANGE

from . import advanced_range as _advanced_range

class _RangeStart(BaseModel):

    scenario_id: str = Field(...,min_length=3,max_length=64)

    lab_id: Optional[str] = None

    seed: Optional[int] = Field(default=None,ge=0,lt=2147483648)

class _RangeAction(BaseModel):

    session_id: str = Field(...,min_length=10,max_length=100)

    event_id: str = Field(...,min_length=2,max_length=64)

class _RangeDecision(_RangeAction):

    action: str = Field(...,min_length=1,max_length=200)

class _RangeDefenseTest(BaseModel):

    session_id: str = Field(...,min_length=10,max_length=100)

    parameters: Dict[str,float] = Field(default_factory=dict)

    repeats: int = Field(default=10,ge=1,le=30)

def _range_execute(operation,*args,**kwargs):

    try:

        return operation(*args,**kwargs)

    except ValueError as exc:

        raise HTTPException(status_code=400,detail=str(exc)) from exc

@app.get('/api/range/catalog')

def range_catalog():

    return _range_execute(_advanced_range.catalog)

@app.get('/api/range/health')

def range_health():

    return _range_execute(_advanced_range.health)

@app.post('/api/range/start')

def range_start(req:_RangeStart):

    kwargs={}

    if req.seed is not None:

        kwargs['seed']=req.seed

    return _range_execute(_advanced_range.start,req.scenario_id,req.lab_id,**kwargs)

@app.get('/api/range/{session_id}/status')

def range_status(session_id:str):

    return _range_execute(_advanced_range.status,session_id)

@app.post('/api/range/inspect')

def range_inspect(req:_RangeAction):

    return _range_execute(_advanced_range.inspect,req.session_id,req.event_id)

@app.get('/api/range/{session_id}/events/{event_id}/options')

def range_options(session_id:str,event_id:str):

    return _range_execute(_advanced_range.decision_options,session_id,event_id)

@app.post('/api/range/decide')

def range_decide(req:_RangeDecision):

    return _range_execute(_advanced_range.decide,req.session_id,req.event_id,req.action)

@app.post('/api/range/contain')

def range_contain(req:_RangeAction):

    return _range_execute(_advanced_range.contain,req.session_id,req.event_id)

@app.post('/api/range/experiment')

def range_defense_test(req:_RangeDefenseTest):

    return _range_execute(_advanced_range.experiment,req.session_id,parameters=req.parameters,repeats=req.repeats)

@app.get('/api/range/{session_id}/graph')

def range_graph(session_id:str):

    return _range_execute(_advanced_range.graph,session_id)

@app.get('/api/range/{session_id}/recommendations')

def range_recommendations(session_id:str):

    return _range_execute(_advanced_range.recommendations,session_id)

@app.get('/api/range/{session_id}/report')

def range_report(session_id:str):

    return _range_execute(_advanced_range.report,session_id)

@app.post('/api/range/{session_id}/reset')

def range_reset(session_id:str):

    return _range_execute(_advanced_range.reset,session_id)

@app.delete('/api/range/{session_id}')

def range_release(session_id:str):

    return _range_execute(_advanced_range.release,session_id)

@app.get("/api/range/debug/routes")

def range_debug_routes():

    return {"routes":[{"path":route.path,"methods":sorted(route.methods or [])} for route in app.routes if route.path.startswith("/api/range/")],"engine_file":getattr(_advanced_range,"__file__","unknown"),"engine_version":getattr(_advanced_range,"ENGINE_VERSION","unknown"),"decision_options_available":callable(getattr(_advanced_range,"decision_options",None)),"experiment_available":callable(getattr(_advanced_range,"experiment",None))}

class _RangeCaseNote(BaseModel):

    session_id: str = Field(...,min_length=10,max_length=100)

    text: str = Field(...,min_length=1,max_length=1200)

    event_id: Optional[str] = None

@app.get('/api/range/{session_id}/casebook')

def range_casebook(session_id:str):

    return _range_execute(_advanced_range.casebook,session_id)

@app.post('/api/range/note')

def range_note(req:_RangeCaseNote):

    return _range_execute(_advanced_range.add_case_note,req.session_id,req.text,req.event_id)

# Mini-SIEM & Threat Hunting API (additive integration)

from .api.siem import router as siem_router

app.include_router(siem_router)

# ============================================================

# CYBERLAB AI - ADVANCED MODULE ROUTERS

# ============================================================

from .api.attack_chain import router as attack_chain_router

from .api.osint_graph import (
    router as osint_graph_router,
    search_router as osint_graph_search_router,
)

from .api.digital_twin import router as digital_twin_router

from .api.soc_copilot import router as soc_copilot_router

app.include_router(attack_chain_router)

app.include_router(osint_graph_router)

app.include_router(osint_graph_search_router)

app.include_router(digital_twin_router)

app.include_router(soc_copilot_router)


# ============================================================
# ADVANCED SOC FRONTEND ROUTES
# ============================================================
# Keep /static for existing assets; expose /js for pages that
# reference scripts using /js/<filename>.js directly.
UNIFIED_PAGE = FRONT / "unified.html"
FRONT_JS = FRONT / "js"

if FRONT_JS.is_dir():
    app.mount("/js", StaticFiles(directory=str(FRONT_JS)), name="frontend-js")

@app.get("/advanced", include_in_schema=False)
@app.get("/advanced.html", include_in_schema=False)
def advanced_frontend():
    if not UNIFIED_PAGE.is_file():
        raise HTTPException(status_code=404, detail="frontend/unified.html was not found.")
    return FileResponse(UNIFIED_PAGE)
# ============================================================
# CYBERLAB AI - RESEARCH EXPERIMENTS INTEGRATION
# ============================================================

from .api.research import router as research_router

app.include_router(research_router)

# ============================================================
# RESEARCH DASHBOARD ROUTE
# ============================================================

@app.get("/research", include_in_schema=False)
@app.get("/research.html", include_in_schema=False)
def research_frontend():
    if not UNIFIED_PAGE.is_file():
        raise HTTPException(
            status_code=404,
            detail="frontend/unified.html was not found."
        )
    return FileResponse(UNIFIED_PAGE)
