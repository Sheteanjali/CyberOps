"""
CyberLab AI
Advanced Security Operations Cyber Range
----------------------------------------
AI-Powered Cybersecurity Simulator with
OSINT-Based Phishing Detection
Features:
- Simulated incident response
- Digital forensic evidence
- MITRE ATT&CK mapping
- Attack graph generation
- Purple Team exercises
- Risk scoring
- Investigation reports
- Session management
Security:
- No host shell execution
- No external network scanning
- No real attack execution
- All incident artifacts are fictional
"""
from __future__ import annotations
import hashlib
import json
import secrets
import threading
import time
from datetime import datetime, timezone
from typing import Any
# ============================================================
# CONFIGURATION
# ============================================================
ENGINE_NAME = "CyberLab AI Advanced Cyber Range"
ENGINE_VERSION = "2.0.0"
LOCK = threading.RLock()
SESSIONS: dict[str, dict[str, Any]] = {}
SESSION_TTL = 7200
TTL = SESSION_TTL
MAX_SESSIONS = 100
SIMULATION_MODE = True
# ============================================================
# UTILITIES
# ============================================================
def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
def _hash(data: Any) -> str:
    if isinstance(data, str):
        content = data
    else:
        content = json.dumps(
            data,
            sort_keys=True,
            ensure_ascii=False
        )
    return hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()
def _cleanup_sessions() -> None:
    current = time.monotonic()
    expired = [
        sid
        for sid, session in SESSIONS.items()
        if current - session["created"] > SESSION_TTL
    ]
    for sid in expired:
        SESSIONS.pop(sid, None)
def _get(session_id: str) -> dict[str, Any]:
    session = SESSIONS.get(session_id)
    if not session:
        raise ValueError(
            "Scenario session missing or expired"
        )
    if time.monotonic() - session["created"] > SESSION_TTL:
        SESSIONS.pop(session_id, None)
        raise ValueError(
            "Scenario session missing or expired"
        )
    return session
def _event(
    timestamp: str,
    category: str,
    summary: str,
    mitre: str,
    artifact: str,
    action: str,
    severity: str = "medium",
    evidence: str = "",
) -> dict[str, str]:
    return {
        "time": timestamp,
        "category": category,
        "summary": summary,
        "mitre_technique": mitre,
        "artifact": artifact,
        "recommended_action": action,
        "severity": severity,
        "evidence": evidence or summary,
    }
# ============================================================
# SCENARIO DATABASE
# ============================================================
SCENARIOS = {
    # --------------------------------------------------------
    # SCENARIO 1: PHISHING TO BREACH
    # --------------------------------------------------------
    "phishing-breach": {
        "title": "Phishing-to-Breach",
        "module": "phishing",
        "difficulty": "Intermediate",
        "description": (
            "Investigate a simulated phishing campaign "
            "that leads to account compromise, suspicious "
            "endpoint activity and potential data exposure."
        ),
        "category": "Email Security",
        "events": [
            _event(
                "09:02",
                "email",
                "Suspicious account-verification email delivered",
                "T1566.002",
                "email_header",
                "Quarantine sender and inspect message",
                "medium",
                (
                    "From: security@account-check.example\n"
                    "Reply-To: verify@support-check.example\n"
                    "Subject: Urgent account verification\n"
                    "URL: https://account-check.example/login\n"
                    "SPF: fail\n"
                    "DKIM: none\n"
                    "DMARC: fail"
                )
            ),
            _event(
                "09:07",
                "identity",
                "Unusual login from documentation-range IP 198.51.100.44",
                "T1078",
                "auth_log",
                "Revoke active sessions and require MFA",
                "high",
                (
                    "Account: analyst@cyberlab.example\n"
                    "Source IP: 198.51.100.44\n"
                    "Authentication: Password\n"
                    "MFA: Not completed\n"
                    "Device: Unrecognized\n"
                    "Risk: High"
                )
            ),
            _event(
                "09:11",
                "endpoint",
                "Unfamiliar process launched on WS-07",
                "T1059",
                "endpoint_log",
                "Isolate WS-07",
                "high",
                (
                    "Host: WS-07\n"
                    "Process: training-script.exe\n"
                    "Parent: browser.exe\n"
                    "Execution: Unexpected\n"
                    "EDR Alert: Suspicious process chain"
                )
            ),
            _event(
                "09:16",
                "network",
                "Outbound transfer to 203.0.113.25 recorded",
                "T1041",
                "network_log",
                "Block simulated destination and preserve logs",
                "critical",
                (
                    "Source Host: WS-07\n"
                    "Destination: 203.0.113.25\n"
                    "Protocol: HTTPS\n"
                    "Transferred: 18.4 MB\n"
                    "Classification: Suspicious outbound transfer"
                )
            ),
        ],
    },
    # --------------------------------------------------------
    # SCENARIO 2: RANSOMWARE RESPONSE
    # --------------------------------------------------------
    "ransomware-response": {
        "title": "Ransomware Containment",
        "module": "ransomware",
        "difficulty": "Advanced",
        "description": (
            "Investigate simulated ransomware behavior, "
            "privileged account misuse, lateral movement "
            "and backup recovery readiness."
        ),
        "category": "Endpoint Security",
        "events": [
            _event(
                "10:01",
                "endpoint",
                "Mass file-renaming behavior detected on WS-12",
                "T1486",
                "file_log",
                "Isolate WS-12",
                "critical",
                (
                    "Host: WS-12\n"
                    "Files modified: 428\n"
                    "Time window: 45 seconds\n"
                    "Extension: .locked-demo\n"
                    "EDR Classification: Possible encryption behavior"
                )
            ),
            _event(
                "10:03",
                "identity",
                "Privileged login from unexpected workstation",
                "T1078",
                "auth_log",
                "Disable compromised account",
                "high",
                (
                    "User: backup-admin\n"
                    "Source: WS-12\n"
                    "Authentication: Successful\n"
                    "Expected Source: ADMIN-01\n"
                    "Risk: Privileged credential misuse"
                )
            ),
            _event(
                "10:08",
                "network",
                "Multiple SMB connections to peer workstations",
                "T1021.002",
                "network_log",
                "Segment affected subnet",
                "critical",
                (
                    "Source: WS-12\n"
                    "Destination Hosts: WS-13, WS-14, WS-15\n"
                    "Service: SMB\n"
                    "Port: 445\n"
                    "Behavior: Unusual lateral connectivity"
                )
            ),
            _event(
                "10:15",
                "recovery",
                "Backup integrity check has not yet been completed",
                "T1490",
                "backup_log",
                "Verify offline backup integrity",
                "high",
                (
                    "Backup Set: BACKUP-2026-10\n"
                    "Last Verification: Pending\n"
                    "Offline Copy: Available\n"
                    "Restore Test: Required"
                )
            ),
        ],
    },
    # --------------------------------------------------------
    # SCENARIO 3: CLOUD DATA EXPOSURE
    # --------------------------------------------------------
    "data-exposure": {
        "title": "Cloud Data Exposure",
        "module": "leakage",
        "difficulty": "Intermediate",
        "description": (
            "Investigate a fictional cloud storage "
            "misconfiguration and suspicious data access."
        ),
        "category": "Cloud Security",
        "events": [
            _event(
                "11:04",
                "cloud",
                "Training dataset bucket changed to public access",
                "T1537",
                "cloud_audit",
                "Revoke public sharing",
                "critical",
                (
                    "Bucket: cyberlab-training-data\n"
                    "Previous ACL: Private\n"
                    "New ACL: Public\n"
                    "Change Source: Unknown service account"
                )
            ),
            _event(
                "11:06",
                "identity",
                "Unusual service-account API access",
                "T1078",
                "auth_log",
                "Rotate service-account credentials",
                "high",
                (
                    "Principal: training-service-account\n"
                    "Operation: Storage API access\n"
                    "Source: Unrecognized client\n"
                    "Risk: Credential exposure"
                )
            ),
            _event(
                "11:12",
                "network",
                "High-volume downloads from 192.0.2.71",
                "T1537",
                "access_log",
                "Suspend access and preserve evidence",
                "critical",
                (
                    "Client IP: 192.0.2.71\n"
                    "Requests: 920\n"
                    "Downloaded: 2.1 GB\n"
                    "Result: Simulated data exposure"
                )
            ),
            _event(
                "11:18",
                "data",
                "Sensitive columns discovered in exported CSV",
                "T1005",
                "data_inventory",
                "Classify and restrict exported data",
                "high",
                (
                    "File: exported-records.csv\n"
                    "Columns: name, email, employee_id\n"
                    "Classification: Internal\n"
                    "Review: Required"
                )
            ),
        ],
    },
    # --------------------------------------------------------
    # SCENARIO 4: INSIDER THREAT
    # --------------------------------------------------------
    "insider-threat": {
        "title": "Insider Threat Investigation",
        "module": "leakage",
        "difficulty": "Advanced",
        "description": (
            "Investigate suspicious internal access "
            "and unauthorized data movement."
        ),
        "category": "Insider Risk",
        "events": [
            _event(
                "12:05",
                "identity",
                "Employee account accessed restricted documents",
                "T1213",
                "auth_log",
                "Review access privileges",
                "high",
                (
                    "Account: employee07\n"
                    "Resource: confidential-documents\n"
                    "Access: Outside normal work pattern"
                )
            ),
            _event(
                "12:11",
                "endpoint",
                "Unusual archive created on workstation",
                "T1560",
                "file_log",
                "Preserve archive evidence",
                "high",
                (
                    "Host: WS-21\n"
                    "Archive: project-data.zip\n"
                    "Size: 480 MB\n"
                    "Created: 12:11"
                )
            ),
            _event(
                "12:17",
                "network",
                "Large outbound upload detected",
                "T1048",
                "network_log",
                "Restrict suspicious transfer",
                "critical",
                (
                    "Source: WS-21\n"
                    "Destination: 203.0.113.80\n"
                    "Upload: 480 MB\n"
                    "Policy: Unauthorized destination"
                )
            ),
        ],
    },
    # --------------------------------------------------------
    # SCENARIO 5: WEB APPLICATION INCIDENT
    # --------------------------------------------------------
    "web-intrusion": {
        "title": "Web Application Intrusion",
        "module": "web",
        "difficulty": "Advanced",
        "description": (
            "Analyze fictional web application "
            "alerts, suspicious requests and "
            "unauthorized application access."
        ),
        "category": "Application Security",
        "events": [
            _event(
                "13:02",
                "web",
                "Unusual input patterns detected",
                "T1190",
                "web_access_log",
                "Review request validation",
                "medium",
                (
                    "Application: training-portal\n"
                    "Endpoint: /login\n"
                    "WAF: Suspicious input pattern\n"
                    "Source: 192.0.2.90"
                )
            ),
            _event(
                "13:06",
                "application",
                "Unexpected authentication success",
                "T1078",
                "auth_log",
                "Invalidate suspicious session",
                "high",
                (
                    "Account: demo-admin\n"
                    "Session: SIM-ADMIN-01\n"
                    "Source: Unrecognized client"
                )
            ),
            _event(
                "13:10",
                "database",
                "Abnormal database query volume",
                "T1213",
                "database_log",
                "Restrict application database access",
                "critical",
                (
                    "Database: training-db\n"
                    "Queries: 1400\n"
                    "Time Window: 60 seconds\n"
                    "Risk: Unauthorized data access"
                )
            ),
        ],
    },
    # --------------------------------------------------------
    # SCENARIO 6: SUPPLY CHAIN INCIDENT
    # --------------------------------------------------------
    "supply-chain": {
        "title": "Software Supply Chain Incident",
        "module": "malware",
        "difficulty": "Expert",
        "description": (
            "Investigate a fictional compromised "
            "software package and unexpected "
            "application behavior."
        ),
        "category": "Software Security",
        "events": [
            _event(
                "14:01",
                "software",
                "Unexpected dependency version deployed",
                "T1195.001",
                "deployment_log",
                "Pause affected deployment",
                "high",
                (
                    "Package: training-utils\n"
                    "Expected Version: 2.4.1\n"
                    "Detected Version: 2.4.2\n"
                    "Verification: Pending"
                )
            ),
            _event(
                "14:05",
                "endpoint",
                "New background process detected",
                "T1059",
                "endpoint_log",
                "Isolate affected build runner",
                "critical",
                (
                    "Host: BUILD-01\n"
                    "Process: update-helper-demo\n"
                    "Publisher: Unknown\n"
                    "Risk: Suspicious execution"
                )
            ),
            _event(
                "14:12",
                "network",
                "Unexpected outbound connection",
                "T1071.001",
                "network_log",
                "Block simulated outbound destination",
                "high",
                (
                    "Source: BUILD-01\n"
                    "Destination: 198.51.100.90\n"
                    "Protocol: HTTPS\n"
                    "Behavior: Unexpected communication"
                )
            ),
        ],
    },
}
# ============================================================
# SCENARIO CATALOG
# ============================================================
def catalog() -> dict[str, Any]:
    scenarios = []
    for scenario_id, scenario in SCENARIOS.items():
        scenarios.append({
            "id": scenario_id,
            "title": scenario["title"],
            "module": scenario["module"],
            "difficulty": scenario["difficulty"],
            "category": scenario["category"],
            "description": scenario["description"],
            "events": len(scenario["events"]),
        })
    return {
        "name": "CyberLab AI",
        "engine": ENGINE_NAME,
        "version": ENGINE_VERSION,
        "simulation": True,
        "total_scenarios": len(scenarios),
        "scenarios": scenarios,
    }
# ============================================================
# LAB VALIDATION
# ============================================================
def _validate_lab(
    scenario_id: str,
    lab_id: str | None
) -> None:
    if not lab_id:
        return
    try:
        from .lab_engine import parse_lab_id
    except ImportError as exc:
        raise ValueError(
            "Lab engine is unavailable"
        ) from exc
    try:
        lab = parse_lab_id(lab_id)
    except Exception as exc:
        raise ValueError(
            "Invalid lab ID"
        ) from exc
    if not isinstance(lab, dict):
        raise ValueError("Invalid lab metadata")
    expected_module = SCENARIOS[
        scenario_id
    ]["module"]
    if lab.get("module") != expected_module:
        raise ValueError(
            "Lab module does not match scenario"
        )
# ============================================================
# START INVESTIGATION SESSION
# ============================================================
def start(
    scenario_id: str,
    lab_id: str | None = None
) -> dict[str, Any]:
    if scenario_id not in SCENARIOS:
        raise ValueError("Unknown scenario")
    _validate_lab(scenario_id, lab_id)
    with LOCK:
        _cleanup_sessions()
        if len(SESSIONS) >= MAX_SESSIONS:
            raise ValueError(
                "Scenario capacity reached"
            )
        session_id = secrets.token_urlsafe(24)
        SESSIONS[session_id] = {
            "created": time.monotonic(),
            "scenario": scenario_id,
            "lab_id": lab_id,
            "inspected": set(),
            "contained": set(),
            "notes": [],
            "started": _now(),
            "action_log": [],
        }
        return status(session_id)
# ============================================================
# EVENT MANAGEMENT
# ============================================================
def _events(
    session: dict[str, Any]
) -> list[dict[str, Any]]:
    scenario = SCENARIOS[session["scenario"]]
    events = []
    for index, event in enumerate(
        scenario["events"]
    ):
        events.append({
            "id": f"E{index + 1}",
            "time": event["time"],
            "category": event["category"],
            "summary": event["summary"],
            "mitre_technique": event["mitre_technique"],
            "artifact": event["artifact"],
            "severity": event["severity"],
            "investigated": (
                index in session["inspected"]
            ),
            "contained": (
                index in session["contained"]
            ),
        })
    return events
def _idx(
    session: dict[str, Any],
    event_id: str
) -> int:
    if (
        not isinstance(event_id, str)
        or not event_id.startswith("E")
        or not event_id[1:].isdigit()
    ):
        raise ValueError("Invalid event ID")
    index = int(event_id[1:]) - 1
    events = SCENARIOS[
        session["scenario"]
    ]["events"]
    if index < 0 or index >= len(events):
        raise ValueError("Event not found")
    return index
# ============================================================
# SCORING ENGINE
# ============================================================
def _calculate_score(
    session: dict[str, Any]
) -> int:
    total = len(
        SCENARIOS[
            session["scenario"]
        ]["events"]
    )
    if total == 0:
        return 0
    inspected = len(session["inspected"])
    contained = len(session["contained"])
    inspection_score = (
        inspected / total
    ) * 50
    containment_score = (
        contained / total
    ) * 50
    return round(
        inspection_score + containment_score
    )
def _risk_level(
    events: list[dict[str, Any]]
) -> str:
    unresolved = [
        event
        for event in events
        if not event["contained"]
    ]
    if not unresolved:
        return "resolved"
    if any(
        event["severity"] == "critical"
        for event in unresolved
    ):
        return "critical"
    if any(
        event["severity"] == "high"
        for event in unresolved
    ):
        return "high"
    return "medium"
# ============================================================
# INVESTIGATION STATUS
# ============================================================
def status(session_id: str) -> dict[str, Any]:
    with LOCK:
        session = _get(session_id)
        scenario = SCENARIOS[
            session["scenario"]
        ]
        events = _events(session)
        total = len(events)
        completed_steps = (
            len(session["inspected"])
            + len(session["contained"])
        )
        total_steps = total * 2
        progress = (
            round(
                completed_steps / total_steps * 100
            )
            if total_steps
            else 0
        )
        return {
            "session_id": session_id,
            "scenario_id": session["scenario"],
            "title": scenario["title"],
            "description": scenario["description"],
            "difficulty": scenario["difficulty"],
            "category": scenario["category"],
            "lab_id": session["lab_id"],
            "events": events,
            "progress": progress,
            "score": _calculate_score(session),
            "risk_level": _risk_level(events),
            "inspected_count": len(
                session["inspected"]
            ),
            "contained_count": len(
                session["contained"]
            ),
            "total_events": total,
            "simulation": True,
            "started_at": session["started"],
            "engine_version": ENGINE_VERSION,
        }
# ============================================================
# FORENSIC EVIDENCE INSPECTION
# ============================================================
def inspect(
    session_id: str,
    event_id: str
) -> dict[str, Any]:
    with LOCK:
        session = _get(session_id)
        index = _idx(session, event_id)
        event = SCENARIOS[
            session["scenario"]
        ]["events"][index]
        session["inspected"].add(index)
        artifact_data = {
            "scenario": session["scenario"],
            "event_id": event_id,
            "artifact": event["artifact"],
            "evidence": event["evidence"],
        }
        evidence_hash = _hash(artifact_data)
        session["action_log"].append({
            "timestamp": _now(),
            "type": "inspect",
            "event_id": event_id,
        })
        return {
            "event_id": event_id,
            "artifact_type": event["artifact"],
            "evidence": event["evidence"],
            "mitre_technique": (
                event["mitre_technique"]
            ),
            "severity": event["severity"],
            "sha256": evidence_hash,
            "fictional": True,
            "status": status(session_id),
        }
# ============================================================
# BLUE TEAM CONTAINMENT
# ============================================================
def contain(
    session_id: str,
    event_id: str
) -> dict[str, Any]:
    with LOCK:
        session = _get(session_id)
        index = _idx(session, event_id)
        if index not in session["inspected"]:
            raise ValueError(
                "Inspect evidence before containment"
            )
        event = SCENARIOS[
            session["scenario"]
        ]["events"][index]
        session["contained"].add(index)
        session["action_log"].append({
            "timestamp": _now(),
            "type": "contain",
            "event_id": event_id,
            "action": event["recommended_action"],
        })
        return {
            "event_id": event_id,
            "action": event["recommended_action"],
            "outcome": (
                "Simulated containment applied"
            ),
            "status": status(session_id),
        }
# ============================================================
# ATTACK GRAPH
# ============================================================
def graph(session_id: str) -> dict[str, Any]:
    with LOCK:
        session = _get(session_id)
        events = _events(session)
        nodes = []
        for event in events:
            nodes.append({
                "id": event["id"],
                "label": event["category"],
                "description": event["summary"],
                "mitre": event["mitre_technique"],
                "severity": event["severity"],
                "investigated": event["investigated"],
                "contained": event["contained"],
            })
        edges = []
        for index in range(len(events) - 1):
            edges.append({
                "source": events[index]["id"],
                "target": events[index + 1]["id"],
                "relation": "scenario_sequence",
            })
        return {
            "scenario_id": session["scenario"],
            "nodes": nodes,
            "edges": edges,
            "simulation": True,
        }
# ============================================================
# SOC RECOMMENDATIONS
# ============================================================
def recommendations(
    session_id: str
) -> dict[str, Any]:
    with LOCK:
        session = _get(session_id)
        scenario = SCENARIOS[
            session["scenario"]
        ]
        actions = []
        for index, event in enumerate(
            scenario["events"]
        ):
            if index not in session["inspected"]:
                actions.append({
                    "priority": event["severity"],
                    "event_id": f"E{index + 1}",
                    "action": "Inspect evidence",
                    "reason": event["summary"],
                })
            elif index not in session["contained"]:
                actions.append({
                    "priority": event["severity"],
                    "event_id": f"E{index + 1}",
                    "action": event["recommended_action"],
                    "reason": (
                        "Evidence inspected; "
                        "containment pending"
                    ),
                })
        return {
            "scenario_id": session["scenario"],
            "recommendations": actions,
            "total": len(actions),
            "simulation": True,
            "recommendation_engine": (
                "Rule-based evidence workflow"
            ),
        }
# ============================================================
# INVESTIGATION REPORT
# ============================================================
def report(session_id: str) -> dict[str, Any]:
    with LOCK:
        session = _get(session_id)
        result = status(session_id)
        events = result["events"]
        investigated = [
            event
            for event in events
            if event["investigated"]
        ]
        contained = [
            event
            for event in events
            if event["contained"]
        ]
        missed = [
            event["id"]
            for event in events
            if not event["investigated"]
        ]
        unresolved = [
            event["id"]
            for event in events
            if not event["contained"]
        ]
        return {
            "project": "CyberLab AI",
            "title": result["title"],
            "scenario_id": session["scenario"],
            "generated_at": _now(),
            "case_type": (
                "fictional training simulation"
            ),
            "score": result["score"],
            "progress": result["progress"],
            "risk_level": result["risk_level"],
            "investigated": len(investigated),
            "contained": len(contained),
            "total_events": len(events),
            "findings": investigated,
            "missed": missed,
            "unresolved": unresolved,
            "action_log": list(
                session["action_log"]
            ),
            "recommendations": (
                recommendations(session_id)[
                    "recommendations"
                ]
            ),
            "recommendation": (
                "Investigate each artifact and "
                "apply containment only after "
                "evidence review."
            ),
            "real_world_actions": False,
            "simulation": True,
            "engine_version": ENGINE_VERSION,
        }
# ============================================================
# SESSION RESET
# ============================================================
def reset(session_id: str) -> dict[str, Any]:
    with LOCK:
        session = _get(session_id)
        session["inspected"].clear()
        session["contained"].clear()
        session["notes"].clear()
        session["action_log"].clear()
        session["started"] = _now()
        session["created"] = time.monotonic()
        return status(session_id)
# ============================================================
# SESSION RELEASE
# ============================================================
def release(session_id: str) -> dict[str, Any]:
    with LOCK:
        _get(session_id)
        SESSIONS.pop(session_id, None)
        return {
            "success": True,
            "message": "Scenario session released",
            "simulation": True,
        }
# ============================================================
# ENGINE HEALTH
# ============================================================
def health() -> dict[str, Any]:
    with LOCK:
        _cleanup_sessions()
        return {
            "status": "ok",
            "engine": ENGINE_NAME,
            "version": ENGINE_VERSION,
            "active_sessions": len(SESSIONS),
            "maximum_sessions": MAX_SESSIONS,
            "session_ttl_seconds": SESSION_TTL,
            "total_scenarios": len(SCENARIOS),
            "simulation": True,
            "host_shell_execution": False,
            "external_network_operations": False,
        }

# ============================================================
# CYBERLAB AI - ADVANCED CYBER RANGE ENGINE v3.2
# ============================================================
# Preserves existing scenarios, forensic inspection,
# attack graphs, MITRE mapping, and session management.
#
# Adds:
# - Validated defense decisions
# - Deterministic purple-team experiments
# - Analyst casebook and investigation notes
# - Improved session statistics
# - Structured investigation reports
# - Defensive workflow scoring
#
# All operations are fictional and simulation-only.
# ============================================================

import math
import random
import statistics

ENGINE_VERSION = "3.2.0"

MAX_CASE_NOTES = 200
MAX_EXPERIMENTS = 100

DEFENSE_DEFAULTS = {
    "response_delay": 5.0,
    "control_effectiveness": 0.85,
    "detection_sensitivity": 0.60,
}

DEFENSE_RANGES = {
    "response_delay": (0.0, 120.0),
    "control_effectiveness": (0.0, 1.0),
    "detection_sensitivity": (0.0, 1.0),
}

CONTROL_CHOICES = {
    scenario_id: list(
        dict.fromkeys(
            event["recommended_action"]
            for event in scenario["events"]
        )
    )
    for scenario_id, scenario in SCENARIOS.items()
}


# ============================================================
# SESSION UTILITIES
# ============================================================

def _upgrade_session(session):
    session.setdefault("decisions", {})
    session.setdefault("experiments", [])
    session.setdefault("notes", [])
    session.setdefault("action_log", [])

    if "seed" not in session:
        session["seed"] = secrets.randbelow(2**31)

    return session


def _validate_seed(seed):
    if seed is None:
        return secrets.randbelow(2**31)

    if (
        isinstance(seed, bool)
        or not isinstance(seed, int)
        or not 0 <= seed < 2**31
    ):
        raise ValueError(
            "Seed must be an integer between 0 and 2147483647"
        )

    return seed


def _validate_session_id(session_id):
    if (
        not isinstance(session_id, str)
        or not session_id
        or len(session_id) > 128
    ):
        raise ValueError("Invalid session ID")

    return session_id


def _get_upgraded_session(session_id):
    _validate_session_id(session_id)
    return _upgrade_session(_get(session_id))


def _record_action(session, action_type, **details):
    entry = {
        "timestamp": _now(),
        "type": action_type,
        **details,
    }

    session["action_log"].append(entry)
    return entry


# ============================================================
# START SIMULATION
# ============================================================

def start(scenario_id, lab_id=None, seed=None):
    if scenario_id not in SCENARIOS:
        raise ValueError("Unknown scenario")

    _validate_lab(scenario_id, lab_id)

    validated_seed = _validate_seed(seed)

    with LOCK:
        _cleanup_sessions()

        if len(SESSIONS) >= MAX_SESSIONS:
            raise ValueError("Scenario capacity reached")

        session_id = secrets.token_urlsafe(24)

        SESSIONS[session_id] = {
            "created": time.monotonic(),
            "scenario": scenario_id,
            "lab_id": lab_id,
            "inspected": set(),
            "contained": set(),
            "decisions": {},
            "experiments": [],
            "notes": [],
            "started": _now(),
            "action_log": [],
            "seed": validated_seed,
        }

        _record_action(
            SESSIONS[session_id],
            "session_started",
            scenario_id=scenario_id,
        )

        return status(session_id)


# ============================================================
# SESSION STATUS AND SCORING
# ============================================================

def status(session_id):
    with LOCK:
        session = _get_upgraded_session(session_id)

        scenario = SCENARIOS[session["scenario"]]
        events = _events(session)

        total = len(events)
        inspected = len(session["inspected"])
        contained = len(session["contained"])

        correct_decisions = sum(
            1
            for index, action in session["decisions"].items()
            if (
                0 <= index < total
                and action
                == scenario["events"][index][
                    "recommended_action"
                ]
            )
        )

        if total:
            score = round(
                35 * inspected / total
                + 30 * correct_decisions / total
                + 35 * contained / total
            )

            progress = round(
                100 * (inspected + contained)
                / (2 * total)
            )
        else:
            score = 0
            progress = 0

        unresolved = total - contained

        return {
            "session_id": session_id,
            "scenario_id": session["scenario"],
            "title": scenario["title"],
            "description": scenario["description"],
            "difficulty": scenario["difficulty"],
            "category": scenario["category"],
            "lab_id": session["lab_id"],
            "events": events,
            "progress": progress,
            "score": score,
            "risk_level": _risk_level(events),
            "inspected_count": inspected,
            "contained_count": contained,
            "correct_decisions": correct_decisions,
            "unresolved_count": unresolved,
            "total_events": total,
            "experiment_count": len(session["experiments"]),
            "note_count": len(session["notes"]),
            "seed": session["seed"],
            "simulation": True,
            "started_at": session["started"],
            "engine_version": ENGINE_VERSION,
        }


# ============================================================
# DEFENSIVE CONTROL OPTIONS
# ============================================================

def decision_options(session_id, event_id):
    with LOCK:
        session = _get_upgraded_session(session_id)

        index = _idx(session, event_id)
        scenario_id = session["scenario"]

        return {
            "event_id": event_id,
            "options": list(
                CONTROL_CHOICES[scenario_id]
            ),
            "inspected": (
                index in session["inspected"]
            ),
            "contained": (
                index in session["contained"]
            ),
            "selected_action": (
                session["decisions"].get(index)
            ),
            "guidance": (
                "Inspect the evidence and select the "
                "most suitable defensive control."
            ),
            "simulation": True,
        }


# ============================================================
# BLUE TEAM DECISION
# ============================================================

def decide(session_id, event_id, action):
    with LOCK:
        session = _get_upgraded_session(session_id)

        index = _idx(session, event_id)

        if index not in session["inspected"]:
            raise ValueError(
                "Inspect evidence before choosing a control"
            )

        if index in session["contained"]:
            raise ValueError("Event already contained")

        if not isinstance(action, str):
            raise ValueError("Invalid defensive action")

        action = action.strip()

        scenario_id = session["scenario"]

        if action not in CONTROL_CHOICES[scenario_id]:
            raise ValueError(
                "Unsupported security control"
            )

        event = SCENARIOS[
            scenario_id
        ]["events"][index]

        expected = event["recommended_action"]

        correct = action == expected

        session["decisions"][index] = action

        _record_action(
            session,
            "decision",
            event_id=event_id,
            action=action,
            correct=correct,
        )

        return {
            "event_id": event_id,
            "selected_action": action,
            "matches_recommendation": correct,
            "message": (
                "Suitable defensive control selected."
                if correct
                else (
                    "This control does not match the "
                    "recommended response. Review the "
                    "evidence and choose another."
                )
            ),
            "status": status(session_id),
            "simulation": True,
        }


# ============================================================
# SIMULATED CONTAINMENT
# ============================================================

def contain(session_id, event_id):
    with LOCK:
        session = _get_upgraded_session(session_id)

        index = _idx(session, event_id)

        if index not in session["inspected"]:
            raise ValueError(
                "Inspect evidence before containment"
            )

        if index in session["contained"]:
            return {
                "event_id": event_id,
                "outcome": "Already contained",
                "status": status(session_id),
                "simulation": True,
            }

        selected = session["decisions"].get(index)

        if selected is None:
            raise ValueError(
                "Choose a defensive control first"
            )

        event = SCENARIOS[
            session["scenario"]
        ]["events"][index]

        expected = event["recommended_action"]

        if selected != expected:
            raise ValueError(
                "Selected control is unsuitable. "
                "Choose another defensive action."
            )

        session["contained"].add(index)

        _record_action(
            session,
            "contain",
            event_id=event_id,
            action=selected,
            outcome="simulated_success",
        )

        return {
            "event_id": event_id,
            "action": selected,
            "outcome": (
                "Simulated containment successful"
            ),
            "status": status(session_id),
            "simulation": True,
        }


# ============================================================
# DEFENSE PARAMETER VALIDATION
# ============================================================

def _validate_defense_parameters(parameters):
    if parameters is None:
        parameters = {}

    if not isinstance(parameters, dict):
        raise ValueError(
            "Defense parameters must be a dictionary"
        )

    unknown = (
        set(parameters)
        - set(DEFENSE_DEFAULTS)
    )

    if unknown:
        raise ValueError(
            "Unknown defense setting: "
            + ", ".join(sorted(unknown))
        )

    policy = dict(DEFENSE_DEFAULTS)
    policy.update(parameters)

    for key, value in policy.items():
        minimum, maximum = DEFENSE_RANGES[key]

        if (
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or not minimum <= value <= maximum
        ):
            raise ValueError(
                f"Invalid setting: {key}"
            )

        policy[key] = float(value)

    return policy


# ============================================================
# SYNTHETIC DEFENSE SIMULATOR
# ============================================================

def _simulate_defense(events, seed, policy):
    rng = random.Random(seed)

    delay = policy["response_delay"]
    effectiveness = policy["control_effectiveness"]
    threshold = policy["detection_sensitivity"]

    severity_signal = {
        "info": 0.10,
        "low": 0.25,
        "medium": 0.45,
        "high": 0.70,
        "critical": 0.90,
    }

    severity_impact = {
        "info": 1,
        "low": 5,
        "medium": 12,
        "high": 28,
        "critical": 48,
    }

    impact = 0.0
    operational_cost = 0.0
    detected = 0
    false_positives = 0

    timeline = []

    for index, event in enumerate(events):
        severity = event["severity"]

        minute = index * 5

        signal = max(
            0.0,
            min(
                1.0,
                severity_signal[severity]
                + rng.uniform(-0.22, 0.12),
            ),
        )

        alert = signal >= threshold

        if alert:
            detected += 1

        mitigation = (
            effectiveness
            if alert and minute >= delay
            else 0.0
        )

        damage = (
            severity_impact[severity]
            * (1.0 - mitigation)
            * rng.uniform(0.85, 1.15)
        )

        impact += damage
        operational_cost += mitigation * 7

        timeline.append({
            "event_id": f"E{index + 1}",
            "minute": minute,
            "detected": alert,
            "control_applied": mitigation > 0,
            "residual_impact": round(damage, 3),
        })

    # Fictional benign signals used to estimate
    # simulated false-positive behavior.
    for _ in range(12):
        signal = rng.betavariate(2, 6)

        if signal >= threshold:
            false_positives += 1

    operational_cost += false_positives * 2

    return {
        "residual_impact": round(impact, 3),
        "operational_cost": round(
            operational_cost, 3
        ),
        "detected_threat_events": detected,
        "false_positive_alerts": false_positives,
        "timeline": timeline,
    }


# ============================================================
# PURPLE TEAM EXPERIMENT
# ============================================================

def experiment(
    session_id,
    parameters=None,
    repeats=10,
):
    with LOCK:
        session = _get_upgraded_session(session_id)

        if (
            isinstance(repeats, bool)
            or not isinstance(repeats, int)
            or not 1 <= repeats <= 30
        ):
            raise ValueError(
                "Simulation runs must be between 1 and 30"
            )

        if len(session["experiments"]) >= MAX_EXPERIMENTS:
            raise ValueError(
                "Experiment history limit reached"
            )

        candidate = _validate_defense_parameters(
            parameters
        )

        baseline = {
            "response_delay": 120.0,
            "control_effectiveness": 0.0,
            "detection_sensitivity": 0.60,
        }

        events = SCENARIOS[
            session["scenario"]
        ]["events"]

        baseline_results = []
        candidate_results = []

        for index in range(repeats):
            trial_seed = session["seed"] + index

            baseline_results.append(
                _simulate_defense(
                    events,
                    trial_seed,
                    baseline,
                )
            )

            candidate_results.append(
                _simulate_defense(
                    events,
                    trial_seed,
                    candidate,
                )
            )

        metric_names = (
            "residual_impact",
            "operational_cost",
            "detected_threat_events",
            "false_positive_alerts",
        )

        metrics = {}

        for name in metric_names:
            baseline_values = [
                result[name]
                for result in baseline_results
            ]

            candidate_values = [
                result[name]
                for result in candidate_results
            ]

            differences = [
                trial - base
                for base, trial in zip(
                    baseline_values,
                    candidate_values,
                )
            ]

            metrics[name] = {
                "baseline_mean": round(
                    statistics.mean(
                        baseline_values
                    ),
                    3,
                ),
                "candidate_mean": round(
                    statistics.mean(
                        candidate_values
                    ),
                    3,
                ),
                "paired_difference_mean": round(
                    statistics.mean(
                        differences
                    ),
                    3,
                ),
            }

        outcome = {
            "platform": "CyberLab AI",
            "scenario_id": session["scenario"],
            "seed": session["seed"],
            "repeats": repeats,
            "parameters": candidate,
            "baseline": baseline,
            "metrics": metrics,
            "example_trial": candidate_results[0],
            "simulation": True,
            "limitations": (
                "Results are generated using a "
                "seeded synthetic risk model. "
                "They do not demonstrate real-world "
                "security-control effectiveness."
            ),
        }

        session["experiments"].append({
            "timestamp": _now(),
            "parameters": candidate,
            "repeats": repeats,
            "metrics": metrics,
        })

        _record_action(
            session,
            "defense_experiment",
            repeats=repeats,
            parameters=candidate,
        )

        return outcome


# ============================================================
# SOC RECOMMENDATIONS
# ============================================================

def recommendations(session_id):
    with LOCK:
        session = _get_upgraded_session(session_id)

        scenario = SCENARIOS[
            session["scenario"]
        ]

        actions = []

        for index, event in enumerate(
            scenario["events"]
        ):
            event_id = f"E{index + 1}"

            if index in session["contained"]:
                continue

            if index not in session["inspected"]:
                action = "Inspect evidence"
                reason = event["summary"]

            elif index not in session["decisions"]:
                action = "Select defensive control"
                reason = (
                    "Evidence inspected; "
                    "defensive decision pending"
                )

            elif (
                session["decisions"][index]
                != event["recommended_action"]
            ):
                action = "Review defensive decision"
                reason = (
                    "Selected control does not match "
                    "the recommended response"
                )

            else:
                action = event["recommended_action"]
                reason = (
                    "Correct control selected; "
                    "simulated containment pending"
                )

            actions.append({
                "priority": event["severity"],
                "event_id": event_id,
                "action": action,
                "reason": reason,
            })

        return {
            "scenario_id": session["scenario"],
            "recommendations": actions,
            "total": len(actions),
            "simulation": True,
            "recommendation_engine": (
                "Rule-based evidence workflow"
            ),
        }


# ============================================================
# SOC ANALYST CASEBOOK
# ============================================================

def casebook(session_id):
    with LOCK:
        session = _get_upgraded_session(session_id)

        return {
            "session_id": session_id,
            "notes": list(session["notes"]),
            "activity": list(session["action_log"]),
            "experiments": list(
                session["experiments"]
            ),
            "simulation": True,
        }


def add_case_note(
    session_id,
    text,
    event_id=None,
):
    if (
        not isinstance(text, str)
        or not 1 <= len(text.strip()) <= 1200
    ):
        raise ValueError(
            "Note must contain 1 to 1200 characters"
        )

    with LOCK:
        session = _get_upgraded_session(session_id)

        if len(session["notes"]) >= MAX_CASE_NOTES:
            raise ValueError(
                "Casebook note limit reached"
            )

        if event_id is not None:
            _idx(session, event_id)

        note = {
            "id": secrets.token_hex(6),
            "time": _now(),
            "event_id": event_id,
            "text": text.strip(),
        }

        session["notes"].append(note)

        _record_action(
            session,
            "case_note",
            event_id=event_id,
            note_id=note["id"],
        )

        return {
            "note": note,
            "count": len(session["notes"]),
            "simulation": True,
        }


# ============================================================
# INVESTIGATION REPORT
# ============================================================

def report(session_id):
    with LOCK:
        session = _get_upgraded_session(session_id)

        current = status(session_id)

        scenario = SCENARIOS[
            session["scenario"]
        ]

        findings = [
            event
            for event in current["events"]
            if event["investigated"]
        ]

        unresolved_events = [
            event
            for event in current["events"]
            if not event["contained"]
        ]

        defensive_actions = []

        for index, action in sorted(
            session["decisions"].items()
        ):
            expected = scenario[
                "events"
            ][index]["recommended_action"]

            defensive_actions.append({
                "event_id": f"E{index + 1}",
                "selected_action": action,
                "correct": action == expected,
            })

        return {
            "platform": "CyberLab AI",
            "report_type": (
                "Incident Response Report"
            ),
            "scenario": scenario["title"],
            "scenario_id": session["scenario"],
            "session_id": session_id,
            "generated_at": _now(),
            "simulation": True,
            "performance": {
                "score": current["score"],
                "progress": current["progress"],
                "risk_level": (
                    current["risk_level"]
                ),
                "total_events": (
                    current["total_events"]
                ),
                "investigated": (
                    current["inspected_count"]
                ),
                "contained": (
                    current["contained_count"]
                ),
                "correct_decisions": (
                    current["correct_decisions"]
                ),
                "unresolved": (
                    current["unresolved_count"]
                ),
            },
            "findings": findings,
            "unresolved_events": unresolved_events,
            "defensive_actions": defensive_actions,
            "defense_tests": list(
                session["experiments"]
            ),
            "activity_log": list(
                session["action_log"]
            ),
            "analyst_notes": list(
                session["notes"]
            ),
            "recommendations": recommendations(
                session_id
            )["recommendations"],
            "environment": (
                "Synthetic cybersecurity simulator"
            ),
            "real_world_actions": False,
            "engine_version": ENGINE_VERSION,
        }


# ============================================================
# RESET SESSION
# ============================================================

def reset(session_id):
    with LOCK:
        session = _get_upgraded_session(session_id)

        session["inspected"].clear()
        session["contained"].clear()
        session["decisions"].clear()
        session["experiments"].clear()
        session["notes"].clear()
        session["action_log"].clear()

        session["started"] = _now()
        session["created"] = time.monotonic()

        _record_action(
            session,
            "session_reset",
        )

        return status(session_id)


# ============================================================
# RELEASE SESSION
# ============================================================

def release(session_id):
    with LOCK:
        _get_upgraded_session(session_id)

        SESSIONS.pop(session_id, None)

        return {
            "success": True,
            "message": (
                "Scenario session released"
            ),
            "simulation": True,
        }


# ============================================================
# ENGINE HEALTH
# ============================================================

def health():
    with LOCK:
        _cleanup_sessions()

        return {
            "status": "ok",
            "engine": ENGINE_NAME,
            "version": ENGINE_VERSION,
            "active_sessions": len(SESSIONS),
            "maximum_sessions": MAX_SESSIONS,
            "session_ttl_seconds": SESSION_TTL,
            "total_scenarios": len(SCENARIOS),
            "available_scenarios": list(
                SCENARIOS.keys()
            ),
            "simulation": True,
            "host_shell_execution": False,
            "external_network_operations": False,
            "real_attack_execution": False,
            "features": [
                "scenario_investigation",
                "forensic_evidence",
                "mitre_attack_mapping",
                "defensive_decisions",
                "simulated_containment",
                "attack_graph",
                "purple_team_experiments",
                "analyst_casebook",
                "investigation_reports",
                "session_management",
            ],
        }


# ============================================================
# END OF CYBERLAB AI ADVANCED RANGE ENGINE v3.2
# ============================================================
