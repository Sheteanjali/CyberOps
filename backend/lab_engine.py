# ============================================================
# File Name: lab_engine.py
# Project: AI-Powered Cybersecurity Simulator with
#          OSINT-Based Phishing Detection
#
# Description:
# Safe TryHackMe-inspired practical lab engine for CyberLab AI.
# Provides 10 labs per major module, Easy/Moderate/Hard levels,
# temporary sessions, fictional RFC1918 target identifiers,
# allowlisted CyberBox actions, objective tracking, hints,
# session-specific CTF flags, server-side validation, a dynamic
# 110-room catalog, per-lab scenarios and difficulty-aware objectives.
#
# IMPORTANT:
# The engine never executes shell commands and never sends
# traffic to the displayed target IP. Targets are fictional
# identifiers used only for the isolated training experience.
# ============================================================

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from datetime import datetime, timezone
from typing import Any, Dict
from uuid import uuid4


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


# Ten distinct scenarios are generated for every major module.
# Difficulty distribution: 3 Easy + 4 Moderate + 3 Hard.
LAB_SCENARIO_NAMES = {
    "phishing": [
        "Suspicious Login Alert", "Invoice Lure", "Password Reset Lure",
        "Executive Impersonation", "Cloud Share Lure", "Delivery Notice",
        "OAuth Consent Lure", "Multi-Indicator Spear Phish",
        "Lookalike Domain Campaign", "Advanced Phishing Correlation",
    ],
    "investigator": [
        "URL Lexical Review", "DNS Footprint", "Domain Registration",
        "TLS Certificate Review", "IP Hosting Context", "Redirect Evidence",
        "Reputation Correlation", "Multi-Source OSINT",
        "Conflicting Evidence Case", "Full Investigation Case",
    ],
    "xss": [
        "Reflected Output Context", "HTML Encoding", "Attribute Context",
        "Stored Comment Scenario", "DOM Sink Review", "Sanitization Review",
        "CSP Evidence", "Multi-Context XSS", "Defense-in-Depth Review",
        "Advanced XSS Triage",
    ],
    "sqli": [
        "Unsafe Login Query", "Parameterized Login", "Search Query Review",
        "Numeric Parameter Case", "Error Evidence", "ORM Query Review",
        "Prepared Statement Audit", "Multi-Parameter Case",
        "Blind-Indicator Analysis", "Advanced SQLi Defense",
    ],
    "password": [
        "Length Audit", "Common Pattern Audit", "Passphrase Review",
        "Reuse Risk", "Entropy Comparison", "MFA Impact",
        "Policy Review", "Credential Stuffing Defense",
        "Enterprise Password Audit", "Advanced Credential Defense",
    ],
    "malware": [
        "Hash Triage", "Metadata Review", "String Evidence",
        "Suspicious File Case", "Static IOC Review", "Persistence Clues",
        "Network IOC Correlation", "Multi-Artifact Triage",
        "Incident Evidence Chain", "Advanced Static Malware Triage",
    ],
    "virus": [
        "Single Host Spread", "Isolation Exercise", "Patch Impact",
        "Segmented Network", "Propagation Timeline", "Quarantine Decision",
        "Exposure Mapping", "Multi-Segment Containment",
        "Rapid Spread Response", "Advanced Containment Strategy",
    ],
    "ransomware": [
        "Initial Alert", "Endpoint Isolation", "Backup Verification",
        "Evidence Preservation", "Scope Assessment", "Recovery Planning",
        "IOC Correlation", "Multi-Host Incident",
        "Business Impact Response", "Advanced Ransomware IR",
    ],
    "social": [
        "Urgency Cue", "Authority Cue", "Reward Lure",
        "Helpdesk Impersonation", "Vendor Request", "Callback Verification",
        "MFA Fatigue Scenario", "Multi-Cue Pretext",
        "Executive Fraud Scenario", "Advanced Human-Layer Defense",
    ],
    "weak": [
        "Default Credential Risk", "Password Reuse", "Predictable Pattern",
        "Shared Account Risk", "Lockout Policy", "MFA Control",
        "Credential Exposure", "Multi-Account Audit",
        "Enterprise Credential Case", "Advanced Weak-Credential Defense",
    ],
    "leakage": [
        "Public Share", "PII Exposure", "Email Attachment",
        "Cloud Permission", "Log Data Exposure", "Source Code Secret",
        "DLP Policy Review", "Multi-Source Leakage",
        "Sensitive Dataset Case", "Advanced Data Exposure Response",
    ],
}


def build_lab_catalog() -> Dict[str, list]:
    """Build the complete 110-room public catalog."""
    catalog: Dict[str, list] = {}

    for module, module_title in LAB_MODULES.items():
        rooms = []

        for number in range(1, 11):
            difficulty = (
                "Easy" if number <= 3
                else "Moderate" if number <= 7
                else "Hard"
            )
            xp = (
                80 + number * 20
                + (
                    0 if difficulty == "Easy"
                    else 40 if difficulty == "Moderate"
                    else 100
                )
            )

            scenario = LAB_SCENARIO_NAMES[module][number - 1]

            rooms.append({
                "lab_id": f"{module}-{number:02d}",
                "module": module,
                "module_title": module_title,
                "number": number,
                "title": scenario,
                "difficulty": difficulty,
                "xp": xp,
                "target_ip": fictional_target(module, number),
                "objectives": [
                    "Read the case briefing.",
                    "Load the isolated target context.",
                    "Collect and correlate the required evidence.",
                    "Recover the final evidence artifact and submit its flag.",
                ],
            })

        catalog[module] = rooms

    return catalog


LAB_EVIDENCE = {
    "phishing": (
        "Mail evidence shows urgency, sender/domain inconsistency "
        "and a sensitive-action request requiring verification."
    ),
    "investigator": (
        "Correlate URL, DNS, RDAP, TLS, IP and reputation evidence. "
        "The live OSINT investigator remains available through /api/analyze."
    ),
    "xss": (
        "The isolated trace shows untrusted input reaching an output "
        "context. Context-aware output encoding is the key defense."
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


ALLOWED_COMMANDS = {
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


def parse_lab_id(lab_id: str) -> Dict[str, Any]:
    cleaned = str(lab_id or "").strip().lower()

    if "-" not in cleaned:
        raise ValueError(
            "Invalid lab id. Expected module-01 through module-10."
        )

    module, number_text = cleaned.rsplit("-", 1)

    if module not in LAB_MODULES:
        raise ValueError(f"Unsupported lab module: {module}")

    try:
        number = int(number_text)
    except ValueError as exc:
        raise ValueError("Lab number must be between 01 and 10.") from exc

    if not 1 <= number <= 10:
        raise ValueError("Lab number must be between 01 and 10.")

    difficulty = (
        "Easy" if number <= 3
        else "Moderate" if number <= 7
        else "Hard"
    )

    xp = (
        80 + number * 20
        + (
            0 if difficulty == "Easy"
            else 40 if difficulty == "Moderate"
            else 100
        )
    )

    return {
        "lab_id": cleaned,
        "module": module,
        "number": number,
        "difficulty": difficulty,
        "title": LAB_SCENARIO_NAMES[module][number - 1],
        "xp": xp,
    }


def fictional_target(module: str, number: int) -> str:
    """Return a stable fictional RFC1918-style lab identifier."""
    second = (len(module) * 7 + number) % 200 + 10
    third = (number * 13) % 240 + 10
    fourth = (number * 29) % 240 + 10
    return f"10.{second}.{third}.{fourth}"


def _flag_digest(session_id: str, flag: str) -> str:
    return hmac.new(
        LAB_SECRET,
        f"{session_id}|{flag}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def _create_flag(session_id: str, lab_id: str) -> str:
    random_part = secrets.token_hex(12).upper()

    proof = hmac.new(
        LAB_SECRET,
        f"{session_id}|{lab_id}|{random_part}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()[:12].upper()

    return f"FLAG{{{random_part}{proof}}}"


def cleanup_sessions() -> None:
    now = time.time()

    expired = [
        session_id
        for session_id, session in LAB_SESSIONS.items()
        if now - float(session.get("created_epoch", now))
        > LAB_SESSION_TTL_SECONDS
    ]

    for session_id in expired:
        LAB_SESSIONS.pop(session_id, None)


def get_session(session_id: str) -> Dict[str, Any]:
    cleanup_sessions()

    session = LAB_SESSIONS.get(str(session_id or "").strip())

    if not session:
        raise ValueError(
            "Lab session not found or expired. Start the lab again."
        )

    return session


def public_tasks(session: Dict[str, Any]) -> Dict[str, bool]:
    return {
        key: bool(value)
        for key, value in session["tasks"].items()
    }


def start_session(lab_id: str) -> Dict[str, Any]:
    cleanup_sessions()
    lab = parse_lab_id(lab_id)

    session_id = "LAB-" + uuid4().hex[:16].upper()
    artifact = "evidence-" + secrets.token_hex(5) + ".txt"
    flag = _create_flag(session_id, lab["lab_id"])

    session = {
        **lab,
        "session_id": session_id,
        "target_ip": fictional_target(lab["module"], lab["number"]),
        "artifact": artifact,
        "flag_plaintext": flag,
        "flag_digest": _flag_digest(session_id, flag),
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
        "started_at": datetime.now(timezone.utc).isoformat(),
    }

    LAB_SESSIONS[session_id] = session

    return {
        "session_id": session_id,
        "lab_id": lab["lab_id"],
        "title": lab["title"],
        "difficulty": lab["difficulty"],
        "xp": lab["xp"],
        "target_ip": session["target_ip"],
        "tasks": public_tasks(session),
        "started_at": session["started_at"],
        "expires_in_seconds": LAB_SESSION_TTL_SECONDS,
        "safety": {
            "isolated_training": True,
            "fictional_target": True,
            "network_attack_performed": False,
        },
    }


def _hint(session: Dict[str, Any]) -> str:
    session["hints_used"] += 1

    if session["difficulty"] == "Hard":
        return (
            "Conceptual hint: compare evidence state before and after "
            "each investigation action and build the chain yourself."
        )

    if session["difficulty"] == "Moderate":
        return (
            "Hint: establish target context, collect evidence, correlate "
            "it, then inspect the newly unlocked artifact."
        )

    return (
        "Hint: briefing -> target -> inspect -> evidence -> "
        "files -> cat <final-artifact>"
    )


def execute_command(session_id: str, command: str) -> Dict[str, Any]:
    """
    Interpret one allowlisted CyberBox command.

    No subprocess, shell, socket, scanner or external target is used.
    """
    session = get_session(session_id)
    raw = " ".join(str(command or "").strip().split())

    if not raw:
        output = "Enter a command. Type help."
        return _command_response(session, output)

    parts = raw.split(" ")
    cmd = parts[0].lower()
    args = parts[1:]

    if cmd not in ALLOWED_COMMANDS:
        output = (
            "Command unavailable in this isolated CyberBox. "
            "Type help for safe training commands."
        )
        return _command_response(session, output)

    if cmd == "help":
        output = "\n".join([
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
            "No command is executed on the host OS or target IP.",
        ])

    elif cmd == "briefing":
        session["tasks"]["briefing"] = True
        output = "\n".join([
            session["title"],
            f"Difficulty: {session['difficulty']}",
            f"Target: {session['target_ip']}",
            "Mission: collect evidence, correlate findings and recover "
            "the final evidence artifact.",
        ])

    elif cmd == "status":
        completed = sum(bool(v) for v in session["tasks"].values())
        output = "\n".join([
            f"Session: {session['session_id']}",
            f"Target: {session['target_ip']}",
            f"Objectives: {completed}/{len(session['tasks'])}",
            f"Hints used: {session['hints_used']}",
        ])

    elif cmd == "target":
        session["tasks"]["target"] = True
        output = "\n".join([
            f"TARGET {session['target_ip']}",
            "STATUS: ONLINE (ISOLATED TRAINING)",
            "SCOPE: fictional/local training evidence only",
            "Next: inspect",
        ])

    elif cmd in {"inspect", "logs"}:
        if not session["tasks"]["target"]:
            output = "Target context not loaded. Run: target"
        else:
            session["tasks"]["evidence"] = True
            output = "\n".join([
                "EVIDENCE ACQUIRED",
                f"Scenario: {session['title']}",
                LAB_EVIDENCE[session["module"]],
                (
                    "Difficulty requires "
                    + (
                        "guided evidence identification."
                        if session["difficulty"] == "Easy"
                        else "independent evidence correlation."
                        if session["difficulty"] == "Moderate"
                        else "multi-step evidence reasoning with minimal guidance."
                    )
                ),
                "Next: evidence",
            ])

    elif cmd == "evidence":
        if not session["tasks"]["evidence"]:
            output = "No correlated evidence yet. Run inspect or logs first."
        else:
            session["tasks"]["artifact"] = True
            output = "\n".join([
                "Evidence correlation complete.",
                f"Final artifact discovered: {session['artifact']}",
                f"Use: cat {session['artifact']}",
            ])

    elif cmd == "files":
        files = ["briefing.txt", "target.txt"]
        files.append(
            session["artifact"]
            if session["tasks"]["artifact"]
            else "[final-artifact-locked]"
        )
        output = "\n".join(files)

    elif cmd == "cat":
        if not args:
            output = "Usage: cat <file>"
        else:
            filename = " ".join(args)

            if filename == "briefing.txt":
                session["tasks"]["briefing"] = True
                output = (
                    f"{session['title']}\n"
                    f"Difficulty: {session['difficulty']}"
                )

            elif filename == "target.txt":
                session["tasks"]["target"] = True
                output = (
                    f"Target: {session['target_ip']}\n"
                    "Scope: isolated fictional training target"
                )

            elif (
                session["tasks"]["artifact"]
                and filename == session["artifact"]
            ):
                session["flag_revealed"] = True
                output = "\n".join([
                    "FINAL EVIDENCE ARTIFACT",
                    "Required investigation stages completed.",
                    f"Flag: {session['flag_plaintext']}",
                    "Submit this flag in the room.",
                ])
            else:
                output = "File unavailable or still locked."

    elif cmd == "hint":
        output = _hint(session)

    else:
        output = "Command unavailable."

    return _command_response(session, output)


def _command_response(
    session: Dict[str, Any],
    output: str,
) -> Dict[str, Any]:
    return {
        "session_id": session["session_id"],
        "output": output,
        "tasks": public_tasks(session),
        "hints_used": session["hints_used"],
        "flag_revealed": session["flag_revealed"],
    }


def validate_flag(session_id: str, flag: str) -> Dict[str, Any]:
    session = get_session(session_id)
    session["attempts"] += 1

    supplied_digest = _flag_digest(
        session["session_id"],
        str(flag or "").strip(),
    )

    valid = (
        session["flag_revealed"]
        and session["tasks"]["artifact"]
        and hmac.compare_digest(
            supplied_digest,
            session["flag_digest"],
        )
    )

    if not valid:
        return {
            "valid": False,
            "completed": False,
            "attempts": session["attempts"],
            "message": (
                "Incorrect flag or required objectives are incomplete."
            ),
        }

    first_completion = not session["completed"]
    session["completed"] = True

    hint_penalty = min(
        session["xp"] // 2,
        session["hints_used"] * 10,
    )

    awarded_xp = (
        max(10, session["xp"] - hint_penalty)
        if first_completion
        else 0
    )

    return {
        "valid": True,
        "completed": True,
        "first_completion": first_completion,
        "awarded_xp": awarded_xp,
        "base_xp": session["xp"],
        "hint_penalty": hint_penalty,
        "hints_used": session["hints_used"],
        "attempts": session["attempts"],
        "message": "Flag accepted. Lab completed.",
    }


def session_status(session_id: str) -> Dict[str, Any]:
    session = get_session(session_id)

    remaining = max(
        0,
        int(
            LAB_SESSION_TTL_SECONDS
            - (time.time() - session["created_epoch"])
        ),
    )

    return {
        "session_id": session["session_id"],
        "lab_id": session["lab_id"],
        "title": session["title"],
        "difficulty": session["difficulty"],
        "target_ip": session["target_ip"],
        "tasks": public_tasks(session),
        "hints_used": session["hints_used"],
        "attempts": session["attempts"],
        "completed": session["completed"],
        "flag_revealed": session["flag_revealed"],
        "expires_in_seconds": remaining,
    }

def catalog() -> Dict[str, Any]:
    """Return public metadata for all 110 practical rooms."""
    rooms = build_lab_catalog()
    return {
        "version": "5.1.0",
        "module_count": len(rooms),
        "labs_per_module": 10,
        "total_labs": sum(len(items) for items in rooms.values()),
        "difficulty_distribution": {
            "Easy": 3,
            "Moderate": 4,
            "Hard": 3,
        },
        "modules": rooms,
        "safety": {
            "isolated_training": True,
            "fictional_targets": True,
            "shell_execution": False,
            "external_network_actions": False,
        },
    }


def public_session(session_id: str) -> Dict[str, Any]:
    """
    Return safe public session state without exposing the hidden flag
    or its server-side digest.
    """
    return session_status(session_id)

