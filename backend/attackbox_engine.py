
"""
CyberLab AI - Stateful AttackBox Training Emulator
==================================================

Version: 2.1.0

Features:
- Fully simulated cybersecurity terminal
- Isolated, in-memory virtual filesystem
- Phishing, malware, SOC and SIEM training fixtures
- Simulated Linux terminal commands
- Defensive artifact investigation
- Event feed for SIEM integration
- Session expiration and resource limits
- No subprocess, host filesystem or network access

Existing public API:
    start(lab_id=None)
    execute(sid, command)
    status(sid)
    events(sid, limit=50)
    release(sid)

All artifacts and operations are simulated.
"""

from __future__ import annotations

import hashlib
import json
import posixpath
import re
import secrets
import shlex
import threading
import time

from datetime import datetime, timezone
from typing import Any


ENGINE_VERSION = "2.1.0"

_LOCK = threading.RLock()
_SESSIONS: dict[str, dict] = {}

_TTL = 7200
_MAX_SESSIONS = 100
_MAX_COMMAND = 512
_MAX_FILE = 8192
_MAX_FILES = 150
_MAX_DIRS = 150
_MAX_EVENTS = 250
_MAX_HISTORY = 50
_MAX_OUTPUT = 16000

_HOME = "/home/analyst"

_BASE_DIRS = {
    "/",
    "/home",
    _HOME,
    f"{_HOME}/cases",
    "/etc",
    "/var",
    "/var/log",
    "/tmp",
}

SUPPORTED_COMMANDS = (
    "help", "pwd", "ls", "cd", "cat", "head",
    "grep", "find", "echo", "whoami", "hostname",
    "uname", "date", "history", "clear", "reset",
    "mkdir", "touch", "write", "append", "rm",
    "cp", "mv", "wc", "sha256sum", "ps",
    "netstat", "alerts", "events", "investigate",
    "ip", "ifconfig", "nmap",
)


# ============================================================
# TRAINING FIXTURES
# ============================================================

def _seed(lab_id=None) -> dict[str, str]:
    """
    Create a fresh fictional filesystem.

    Documentation-only IP addresses and .example
    domains are used in training fixtures.
    """

    files = {
        "/etc/hostname":
            "cyberlab-attackbox\n",

        "/etc/os-release":
            'NAME="CyberLab Training OS"\n'
            "ID=cyberlab\n",

        f"{_HOME}/README.txt":
            "CyberLab simulated AttackBox.\n"
            "Type help to view available commands.\n"
            "All artifacts are fictional.\n",

        f"{_HOME}/cases/phishing-email.txt":
            "Subject: Urgent account verification\n"
            "From: alerts@micros0ft-auth.example\n"
            "Reply-To: security@account-recovery.example\n"
            "URL: https://login-microsoft365-security.example/verify\n",

        f"{_HOME}/cases/web-access.log":
            "192.0.2.10 GET /index.html 200\n"
            "198.51.100.23 POST /login 401\n"
            "198.51.100.23 POST /login 401\n",

        f"{_HOME}/cases/incident.json":
            json.dumps({
                "case": "CL-001",
                "severity": "medium",
                "source": "training",
                "status": "open",
                "simulated": True,
            }, indent=2) + "\n",

        f"{_HOME}/notes.txt":
            "Inspect sender domains and verify "
            "URLs independently.\n",

        "/var/log/auth.log":
            "Oct 21 10:01:00 lab sshd: "
            "Failed password for analyst "
            "from 198.51.100.23\n",
    }

    lab = str(lab_id or "").lower()

    if "malware" in lab or "ransom" in lab:
        files[f"{_HOME}/cases/processes.txt"] = (
            "PID 101 explorer.exe normal\n"
            "PID 427 update-checker.exe "
            "suspicious simulated\n"
        )

        files[f"{_HOME}/cases/malware-indicators.txt"] = (
            "SHA256: DEMO-NOT-A-REAL-HASH\n"
            "Outbound: 203.0.113.20 "
            "(documentation-only address)\n"
            "Persistence: simulated startup task\n"
        )

    elif "phish" in lab:
        files[f"{_HOME}/cases/mail-headers.txt"] = (
            "Authentication-Results: dmarc=fail\n"
            "Reply-To: security@account-recovery.example\n"
        )

    elif "soc" in lab or "siem" in lab:
        files[f"{_HOME}/cases/alerts.json"] = (
            json.dumps([{
                "id": "AL-001",
                "severity": "high",
                "type": "repeated_failed_login",
                "simulated": True,
            }], indent=2) + "\n"
        )

    return files


# ============================================================
# SESSION MANAGEMENT
# ============================================================

def _now() -> str:
    return datetime.now(
        timezone.utc
    ).isoformat()


def _validate_session_id(sid: Any) -> str:
    if (
        not isinstance(sid, str)
        or not sid.strip()
        or len(sid) > 128
    ):
        raise ValueError("Invalid AttackBox session ID")

    return sid


def _clean() -> None:
    now = time.monotonic()

    for sid, session in list(_SESSIONS.items()):
        if now - session["last_seen"] > _TTL:
            _SESSIONS.pop(sid, None)


def _session(sid: str) -> dict:
    _validate_session_id(sid)
    _clean()

    session = _SESSIONS.get(sid)

    if session is None:
        raise ValueError(
            "AttackBox session not found or expired"
        )

    session["last_seen"] = time.monotonic()
    return session


def _event(session, kind, **details):
    session["event_sequence"] += 1

    event = {
        "id": session["event_sequence"],
        "timestamp": _now(),
        "type": kind,
        "source": "attackbox",
        "lab_id": session["lab_id"],
        "simulated": True,
        "details": details,
    }

    session["events"].append(event)
    session["events"] = session["events"][-_MAX_EVENTS:]

    return event


def start(lab_id=None):
    """
    Create an isolated simulated terminal session.
    """

    if lab_id is not None:
        if not isinstance(lab_id, str):
            raise ValueError("Lab ID must be text")

        lab_id = lab_id.strip()

        if len(lab_id) > 128:
            raise ValueError("Lab ID is too long")

        lab_id = lab_id or None

    with _LOCK:
        _clean()

        if len(_SESSIONS) >= _MAX_SESSIONS:
            raise ValueError(
                "AttackBox session limit reached"
            )

        sid = secrets.token_urlsafe(24)
        now = time.monotonic()

        session = {
            "created": now,
            "last_seen": now,
            "cwd": _HOME,
            "files": _seed(lab_id),
            "dirs": set(_BASE_DIRS),
            "history": [],
            "events": [],
            "event_sequence": 0,
            "lab_id": lab_id,
            "actions": 0,
        }

        _SESSIONS[sid] = session
        _event(session, "session_started")

        return {
            "session_id": sid,
            "cwd": _HOME,
            "mode": "simulated",
            "isolation": "in-memory",
            "lab_id": lab_id,
            "message": (
                "AttackBox ready. No host commands "
                "or external network access."
            ),
        }


# ============================================================
# VIRTUAL FILESYSTEM
# ============================================================

def _path(session, path):
    """
    Resolve paths only within the virtual filesystem.
    """

    if not path:
        return session["cwd"]

    if path == "~":
        return _HOME

    if path.startswith("~/"):
        path = _HOME + path[1:]

    return posixpath.normpath(
        posixpath.join(session["cwd"], path)
    )


def _ls(session, path):
    target = _path(session, path)

    if target in session["files"]:
        return posixpath.basename(target)

    if target not in session["dirs"]:
        return (
            "ls: no such file or directory: "
            + path
        )

    prefix = target.rstrip("/") + "/"

    entries = {
        value[len(prefix):].split("/")[0]
        for value in (
            list(session["files"])
            + list(session["dirs"])
        )
        if value.startswith(prefix)
    }

    return "  ".join(sorted(entries))


def _write(session, path, data, append=False):
    target = _path(session, path)

    if posixpath.dirname(target) not in session["dirs"]:
        return "write: parent directory not found"

    if target in session["dirs"]:
        return "write: target is a directory"

    if (
        target not in session["files"]
        and len(session["files"]) >= _MAX_FILES
    ):
        return "write: training file limit reached"

    previous = (
        session["files"].get(target, "")
        if append else ""
    )

    new_content = previous + data

    if len(new_content.encode("utf-8")) > _MAX_FILE:
        return "write: training file size limit reached"

    session["files"][target] = new_content

    _event(
        session,
        "file_written",
        path=target,
        bytes=len(new_content.encode("utf-8")),
    )

    return ""


def _remove(session, path):
    target = _path(session, path)

    if target not in session["files"]:
        return (
            "rm: file not found "
            "(directories cannot be removed)"
        )

    del session["files"][target]

    _event(
        session,
        "file_deleted",
        path=target,
    )

    return ""


# ============================================================
# DEFENSIVE INVESTIGATION
# ============================================================

def _investigate(session, path):
    target = _path(session, path)
    content = session["files"].get(target)

    if content is None:
        return "investigate: file not found"

    patterns = [
        (
            "failed authentication",
            r"\b401\b|failed password|dmarc=fail",
        ),
        (
            "credential lure",
            r"verify|urgent|login",
        ),
        (
            "suspicious process",
            r"update-checker|persistence",
        ),
    ]

    findings = [
        label
        for label, pattern in patterns
        if re.search(pattern, content, re.I)
    ]

    _event(
        session,
        "investigation_completed",
        path=target,
        findings=findings,
    )

    result = (
        ", ".join(findings)
        if findings
        else "no known training indicators"
    )

    return (
        "Simulated artifact analysis: "
        + result
        + "\nThis is heuristic training analysis, "
        "not a real-world verdict."
    )


# ============================================================
# TERMINAL EXECUTION
# ============================================================

def execute(sid, command):
    """
    Interpret supported commands entirely in memory.

    Never invokes:
        subprocess
        os.system
        sockets
        host filesystem
        real network scanning
    """

    if not isinstance(command, str):
        raise ValueError("Command must be text")

    if len(command) > _MAX_COMMAND:
        raise ValueError("Invalid command length")

    if any(
        character in command
        for character in ("\x00", "\n", "\r")
    ):
        raise ValueError(
            "Multiline commands are not supported"
        )

    with _LOCK:
        session = _session(sid)

        try:
            args = shlex.split(command)
        except ValueError:
            return {
                "output": "Syntax error: unmatched quote",
                "cwd": session["cwd"],
                "mode": "simulated",
            }

        if not args:
            return {
                "output": "",
                "cwd": session["cwd"],
                "mode": "simulated",
            }

        cmd = args[0]
        argv = args[1:]

        session["history"].append(command)
        session["history"] = session[
            "history"
        ][-_MAX_HISTORY:]

        session["actions"] += 1

        _event(
            session,
            "command_executed",
            command=cmd,
        )

        output = ""

        if cmd == "help":
            output = (
                "Available: "
                + ", ".join(SUPPORTED_COMMANDS)
                + "\nAll commands are simulated."
            )

        elif cmd == "pwd":
            output = session["cwd"]

        elif cmd == "whoami":
            output = "analyst"

        elif cmd == "hostname":
            output = "cyberlab-attackbox"

        elif cmd == "uname":
            output = (
                "CyberLab Training OS (simulated)"
            )

        elif cmd == "date":
            output = datetime.now(
                timezone.utc
            ).strftime("%Y-%m-%d %H:%M:%S UTC")

        elif cmd == "history":
            output = "\n".join(
                f"{index + 1}  {item}"
                for index, item in enumerate(
                    session["history"]
                )
            )

        elif cmd == "clear":
            output = ""

        elif cmd == "reset":
            session["files"] = _seed(
                session["lab_id"]
            )
            session["dirs"] = set(_BASE_DIRS)
            session["cwd"] = _HOME

            _event(
                session,
                "filesystem_reset",
            )

            output = "Training filesystem reset."

        elif cmd == "echo":
            output = " ".join(argv)

        elif cmd == "ls":
            target = (
                argv[-1]
                if argv and not argv[-1].startswith("-")
                else "."
            )

            output = _ls(session, target)

        elif cmd == "cd":
            target_arg = argv[0] if argv else "~"
            target = _path(session, target_arg)

            if target in session["dirs"]:
                session["cwd"] = target
            else:
                output = (
                    "cd: no such directory: "
                    + target_arg
                )

        elif cmd in ("cat", "head"):
            if not argv:
                output = f"{cmd}: missing file operand"
            else:
                target = _path(session, argv[-1])
                content = session["files"].get(
                    target
                )

                if content is None:
                    output = f"{cmd}: file not found"
                else:
                    output = (
                        "\n".join(
                            content.splitlines()[:10]
                        )
                        if cmd == "head"
                        else content.rstrip("\n")
                    )

                    _event(
                        session,
                        "artifact_inspected",
                        path=target,
                    )

        elif cmd == "grep":
            if len(argv) < 2:
                output = "Usage: grep PATTERN FILE"
            else:
                target = _path(session, argv[-1])
                content = session["files"].get(
                    target
                )

                if content is None:
                    output = "grep: file not found"
                else:
                    output = "\n".join(
                        line
                        for line in content.splitlines()
                        if argv[0].lower()
                        in line.lower()
                    )

                    _event(
                        session,
                        "artifact_inspected",
                        path=target,
                    )

        elif cmd == "find":
            target = _path(
                session,
                argv[0] if argv else ".",
            )

            output = "\n".join(sorted(
                path
                for path in (
                    list(session["dirs"])
                    + list(session["files"])
                )
                if (
                    path == target
                    or path.startswith(
                        target.rstrip("/") + "/"
                    )
                )
            ))

        elif cmd == "mkdir":
            if len(argv) != 1:
                output = "Usage: mkdir DIRECTORY"
            else:
                target = _path(session, argv[0])

                if (
                    target in session["dirs"]
                    or target in session["files"]
                ):
                    output = "mkdir: path already exists"

                elif posixpath.dirname(
                    target
                ) not in session["dirs"]:
                    output = (
                        "mkdir: parent directory not found"
                    )

                elif len(session["dirs"]) >= _MAX_DIRS:
                    output = (
                        "mkdir: directory limit reached"
                    )

                else:
                    session["dirs"].add(target)

                    _event(
                        session,
                        "directory_created",
                        path=target,
                    )

        elif cmd == "touch":
            if len(argv) != 1:
                output = "Usage: touch FILE"
            elif _path(
                session, argv[0]
            ) not in session["files"]:
                output = _write(
                    session,
                    argv[0],
                    "",
                )

        elif cmd in ("write", "append"):
            if len(argv) < 2:
                output = f"Usage: {cmd} FILE TEXT"
            else:
                output = _write(
                    session,
                    argv[0],
                    " ".join(argv[1:]) + "\n",
                    append=(cmd == "append"),
                )

        elif cmd == "rm":
            if len(argv) != 1:
                output = "Usage: rm FILE"
            else:
                output = _remove(
                    session,
                    argv[0],
                )

        elif cmd in ("cp", "mv"):
            if len(argv) != 2:
                output = (
                    f"Usage: {cmd} SOURCE DESTINATION"
                )
            else:
                source = _path(session, argv[0])
                destination = _path(
                    session, argv[1]
                )

                if source not in session["files"]:
                    output = (
                        f"{cmd}: source file not found"
                    )

                elif source == destination:
                    output = ""

                else:
                    output = _write(
                        session,
                        argv[1],
                        session["files"][source],
                    )

                    if not output and cmd == "mv":
                        del session["files"][source]

                        _event(
                            session,
                            "file_moved",
                            source=source,
                            destination=destination,
                        )

        elif cmd == "wc":
            if (
                len(argv) != 1
                or _path(
                    session, argv[0]
                ) not in session["files"]
            ):
                output = (
                    "Usage: wc FILE "
                    "(existing file required)"
                )
            else:
                content = session["files"][
                    _path(session, argv[0])
                ]

                output = (
                    f"{len(content.splitlines())} "
                    f"{len(content.split())} "
                    f"{len(content.encode('utf-8'))} "
                    f"{argv[0]}"
                )

        elif cmd == "sha256sum":
            if (
                len(argv) != 1
                or _path(
                    session, argv[0]
                ) not in session["files"]
            ):
                output = (
                    "Usage: sha256sum FILE "
                    "(existing file required)"
                )
            else:
                content = session["files"][
                    _path(session, argv[0])
                ]

                digest = hashlib.sha256(
                    content.encode("utf-8")
                ).hexdigest()

                output = digest + "  " + argv[0]

        elif cmd == "ps":
            output = (
                "PID USER COMMAND\n"
                "1 root init (simulated)\n"
                "101 analyst lab-monitor (simulated)"
            )

            lab = str(
                session["lab_id"] or ""
            ).lower()

            if "malware" in lab or "ransom" in lab:
                output += (
                    "\n427 analyst update-checker.exe "
                    "(simulated suspicious process)"
                )

        elif cmd == "netstat":
            output = (
                "Proto Local Address Remote Address State\n"
                "tcp 10.0.0.10:443 "
                "203.0.113.20:443 ESTABLISHED "
                "(synthetic fixture)"
            )

        elif cmd == "alerts":
            output = "\n".join(
                f"{event['timestamp']} "
                f"{event['type']}"
                for event in session["events"]
                if event["type"] != "command_executed"
            )[-8000:] or "No alerts recorded."

        elif cmd == "events":
            output = json.dumps(
                session["events"][-15:],
                indent=2,
            )

        elif cmd == "investigate":
            if not argv:
                output = "Usage: investigate FILE"
            else:
                output = _investigate(
                    session,
                    argv[0],
                )

        elif cmd in ("ip", "ifconfig"):
            output = (
                "Network interfaces are simulated. "
                "No host or guest IP is exposed.\n"
                "lo 127.0.0.1/8 (training fixture)"
            )

        elif cmd == "nmap":
            output = (
                "nmap: live scanning disabled. "
                "Only fictional training artifacts "
                "are available."
            )

        else:
            output = (
                f"{cmd}: unsupported simulated command "
                "(type help)"
            )

        return {
            "output": output[:_MAX_OUTPUT],
            "cwd": session["cwd"],
            "mode": "simulated",
        }


# ============================================================
# SESSION STATUS
# ============================================================

def status(sid):
    """
    Return safe session statistics.
    """

    with _LOCK:
        session = _session(sid)

        return {
            "cwd": session["cwd"],
            "mode": "simulated",
            "files": len(session["files"]),
            "lab_id": session["lab_id"],
            "actions": session["actions"],
            "event_count": len(session["events"]),
            "recent_events": list(
                session["events"][-10:]
            ),
            "engine_version": ENGINE_VERSION,
        }


# ============================================================
# SIEM EVENT FEED
# ============================================================

def events(sid, limit=50):
    """
    Read-only simulated event feed.

    Events remain in memory. This function does not
    automatically write to the SIEM database.
    """

    if isinstance(limit, bool):
        raise ValueError("Invalid event limit")

    try:
        limit = int(limit)
    except (ValueError, TypeError, OverflowError):
        raise ValueError("Invalid event limit")

    limit = max(
        1,
        min(limit, _MAX_EVENTS),
    )

    with _LOCK:
        session = _session(sid)

        return {
            "events": list(
                session["events"][-limit:]
            ),
            "count": len(session["events"]),
            "simulated": True,
        }


# ============================================================
# RELEASE SESSION
# ============================================================

def release(sid):
    """
    Release a simulated AttackBox session.
    """

    _validate_session_id(sid)

    with _LOCK:
        return {
            "released": (
                _SESSIONS.pop(sid, None)
                is not None
            )
        }


# ============================================================
# OPTIONAL ENGINE HEALTH
# ============================================================

def health():
    """
    Report AttackBox engine capabilities.
    """

    with _LOCK:
        _clean()

        return {
            "status": "ok",
            "engine": "CyberLab AttackBox",
            "version": ENGINE_VERSION,
            "active_sessions": len(_SESSIONS),
            "maximum_sessions": _MAX_SESSIONS,
            "session_ttl_seconds": _TTL,
            "supported_commands": list(
                SUPPORTED_COMMANDS
            ),
            "simulation": True,
            "host_command_execution": False,
            "external_network_access": False,
            "host_filesystem_access": False,
        }
