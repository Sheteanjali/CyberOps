
"""
CyberLab AI - Advanced SOC Copilot Engine
==========================================
File: backend/services/copilot_engine.py
Version: 2.2.0

Evidence-grounded, deterministic SOC investigation assistant.

Features:
- Numeric and string investigation case IDs
- Natural-language question classification
- Evidence-backed case summaries
- Chronological event timelines
- MITRE ATT&CK mapping interpretation
- IP, username and hostname extraction
- Heuristic investigation priority
- Attack-chain relationship interpretation
- Defensive investigation recommendations
- Direct and correlated evidence references
- Synthetic training event identification
- Evidence coverage and uncertainty reporting
- Strict graph validation and bounded output

No external LLM is required.
No real security actions are executed.
No investigation evidence is fabricated.

Compatible with:
    backend/api/soc_copilot.py
    backend/services/correlation.py
"""

from __future__ import annotations

import ipaddress
import logging
import math
import json
import os
import re

from collections import Counter
from datetime import datetime, timezone
from typing import Any

import requests

from ..services.correlation import build_chain


ENGINE_VERSION = "2.2.0"

MAX_EVIDENCE_IDS = 50
MAX_TIMELINE_EVENTS = 30
MAX_INDICATORS = 50
MAX_CASE_ID_LENGTH = 128
MAX_QUESTION_LENGTH = 1000
MAX_GRAPH_NODES = 500
MAX_GRAPH_EDGES = 1000

CASE_ID_PATTERN = re.compile(
    r"^[A-Za-z0-9_-]+$"
)

logger = logging.getLogger(__name__)


# ============================================================
# QUESTION CLASSIFICATION
# ============================================================

QUESTION_KEYWORDS = {
    "attack_chain": [
        "attack chain",
        "attack sequence",
        "attack path",
        "attack stages",
        "kill chain",
        "reconstruct the attack",
        "how did the attack",
        "related events",
        "event correlation",
    ],
    "timeline": [
        "timeline",
        "chronological",
        "chronology",
        "sequence of events",
        "when did",
        "event order",
        "order of events",
        "first event",
        "last event",
    ],
    "mitre": [
        "mitre",
        "att&ck",
        "technique",
        "techniques",
        "tactic",
        "tactics",
    ],
    "indicators": [
        "indicator",
        "indicators",
        "ioc",
        "iocs",
        "ip address",
        "ip addresses",
        "hostname",
        "hostnames",
        "username",
        "usernames",
        "domain",
        "artifact",
    ],
    "risk": [
        "risk",
        "severity",
        "critical",
        "impact",
        "dangerous",
        "priority",
        "how serious",
    ],
    "recommendations": [
        "recommend",
        "contain",
        "mitigate",
        "respond",
        "remediate",
        "next steps",
        "what should",
        "defensive",
        "what do we do",
    ],
    "evidence": [
        "evidence",
        "proof",
        "support",
        "source log",
        "event id",
        "verify",
        "confidence",
        "corroborate",
    ],
    "summary": [
        "summary",
        "summarize",
        "overview",
        "what happened",
        "explain",
        "describe",
        "investigate",
    ],
}


def classify_question(question: str) -> str:
    """
    Classify a question using bounded keyword matching.

    Phrase matching uses word boundaries to avoid
    accidental matches such as 'risk' inside another
    unrelated word.
    """

    text = " ".join(
        str(question or "").casefold().split()
    )

    matches = []

    for category, keywords in QUESTION_KEYWORDS.items():
        for keyword in keywords:
            pattern = (
                r"(?<!\\w)"
                + re.escape(keyword)
                + r"(?!\\w)"
            )

            if re.search(pattern, text):
                matches.append(
                    (len(keyword), category)
                )

    if not matches:
        return "summary"

    matches.sort(
        key=lambda item: item[0],
        reverse=True,
    )

    return matches[0][1]


# ============================================================
# INPUT VALIDATION
# ============================================================

def validate_case_id(case_id: Any) -> str:
    """
    Support integer and string investigation IDs.

    Examples:
        1
        "12"
        "CASE-20261021-ABC12345"
    """

    if (
        isinstance(case_id, bool)
        or not isinstance(case_id, (str, int))
    ):
        raise ValueError(
            "Investigation case ID must be a "
            "string or integer."
        )

    normalized = str(case_id).strip()

    if not normalized:
        raise ValueError(
            "Investigation case ID is required."
        )

    if len(normalized) > MAX_CASE_ID_LENGTH:
        raise ValueError(
            "Investigation case ID is too long."
        )

    if not CASE_ID_PATTERN.fullmatch(normalized):
        raise ValueError(
            "Investigation case ID contains "
            "unsupported characters."
        )

    return normalized


def validate_question(question: Any) -> str:
    if not isinstance(question, str):
        raise ValueError(
            "Investigation question must be text."
        )

    normalized = question.strip()

    if not 3 <= len(normalized) <= MAX_QUESTION_LENGTH:
        raise ValueError(
            "Investigation question must contain "
            "3 to 1000 characters."
        )

    if any(
        ord(character) < 32
        and character not in "\n\t"
        for character in normalized
    ):
        raise ValueError(
            "Investigation question contains "
            "invalid control characters."
        )

    return normalized


# ============================================================
# CORRELATION GRAPH VALIDATION
# ============================================================

def validate_chain(chain: Any) -> dict:
    """
    Validate correlation-engine output without
    inventing missing evidence.
    """

    if not isinstance(chain, dict):
        raise ValueError(
            "Correlation engine returned an "
            "invalid response."
        )

    nodes = chain.get("nodes")
    edges = chain.get("edges")

    if not isinstance(nodes, list):
        raise ValueError(
            "Correlation response has invalid nodes."
        )

    if not isinstance(edges, list):
        raise ValueError(
            "Correlation response has invalid edges."
        )

    if len(nodes) > MAX_GRAPH_NODES:
        raise ValueError(
            "Investigation contains too many graph nodes."
        )

    if len(edges) > MAX_GRAPH_EDGES:
        raise ValueError(
            "Investigation contains too many graph edges."
        )

    if not all(
        isinstance(node, dict)
        for node in nodes
    ):
        raise ValueError(
            "Correlation graph contains invalid nodes."
        )

    if not all(
        isinstance(edge, dict)
        for edge in edges
    ):
        raise ValueError(
            "Correlation graph contains invalid edges."
        )

    node_ids = []

    for node in nodes:
        node_id = node.get("id")

        if (
            node_id is None
            or isinstance(node_id, bool)
            or not isinstance(node_id, (str, int))
        ):
            raise ValueError(
                "Correlation node has an invalid event ID."
            )

        node_ids.append(str(node_id))

    if len(set(node_ids)) != len(node_ids):
        raise ValueError(
            "Correlation graph contains duplicate event IDs."
        )

    known_ids = set(node_ids)

    for edge in edges:
        source = edge.get("source")
        target = edge.get("target")

        if (
            source is None
            or target is None
            or str(source) not in known_ids
            or str(target) not in known_ids
        ):
            raise ValueError(
                "Correlation edge references an "
                "unknown event."
            )

        if str(source) == str(target):
            raise ValueError(
                "Correlation graph contains a self-edge."
            )

        if edge.get("causal") is True:
            raise ValueError(
                "Deterministic correlation cannot "
                "confirm a causal attack relationship."
            )

    return chain


# ============================================================
# TIMESTAMP HELPERS
# ============================================================

def normalize_timestamp(value: Any):
    """
    Convert supported timestamps to UTC.

    Naive timestamps are interpreted as UTC.
    Invalid timestamps return None.
    """

    if value is None or value == "":
        return None

    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(
                str(value).replace("Z", "+00:00")
            )
        except (
            ValueError,
            TypeError,
            OverflowError,
        ):
            return None

    if dt.tzinfo is None:
        dt = dt.replace(
            tzinfo=timezone.utc
        )

    return dt.astimezone(
        timezone.utc
    )


def ordered_nodes(nodes: list[dict]) -> list[dict]:
    maximum = datetime.max.replace(
        tzinfo=timezone.utc
    )

    return sorted(
        nodes,
        key=lambda node: (
            normalize_timestamp(
                node.get("timestamp")
            ) or maximum,
            str(node.get("id", "")),
        ),
    )


# ============================================================
# EVIDENCE HELPERS
# ============================================================

def unique_values(
    nodes: list[dict],
    field: str,
) -> list[str]:
    values = set()

    for node in nodes:
        value = node.get(field)

        if value is None:
            continue

        normalized = str(value).strip()

        if normalized:
            values.add(normalized)

    return sorted(values)


def get_event_types(nodes: list[dict]) -> dict:
    counts = Counter(
        str(node.get("label") or "unknown")
        for node in nodes
    )

    return dict(
        sorted(counts.items())
    )


def get_techniques(nodes: list[dict]) -> list[dict]:
    """
    Extract only ATT&CK mappings already
    provided by the correlation engine.
    """

    techniques = {}

    for node in nodes:
        technique = node.get(
            "mitre_technique"
        )

        if not technique:
            continue

        technique = str(technique)

        if technique not in techniques:
            techniques[technique] = {
                "technique": technique,
                "tactic": node.get(
                    "mitre_tactic"
                ),
                "status": "investigation_hypothesis",
            }

    return [
        techniques[key]
        for key in sorted(techniques)
    ]


def _normalize_ip(value):
    if value is None:
        return None

    try:
        return str(
            ipaddress.ip_address(
                str(value).strip()
            )
        )
    except ValueError:
        return None


def get_indicators(nodes: list[dict]) -> dict:
    """
    Extract observed identifiers.

    These are not automatically confirmed
    malicious indicators.
    """

    source_ips = set()
    destination_ips = set()

    for node in nodes:
        source = _normalize_ip(
            node.get("source_ip")
        )

        destination = _normalize_ip(
            node.get("destination_ip")
        )

        if source:
            source_ips.add(source)

        if destination:
            destination_ips.add(destination)

    return {
        "source_ips": sorted(
            source_ips
        )[:MAX_INDICATORS],
        "destination_ips": sorted(
            destination_ips
        )[:MAX_INDICATORS],
        "usernames": unique_values(
            nodes, "username"
        )[:MAX_INDICATORS],
        "hostnames": unique_values(
            nodes, "hostname"
        )[:MAX_INDICATORS],
    }


def _is_synthetic(node):
    if node.get("synthetic") is True:
        return True

    if node.get("evidence_origin") == "synthetic_training":
        return True

    evidence = node.get("evidence")

    if not isinstance(evidence, dict):
        return False

    payload = evidence.get("raw_payload")

    if not isinstance(payload, dict):
        return False

    return bool(
        payload.get("simulation") is True
        or payload.get("demo") is True
        or payload.get("evidence_origin")
        == "synthetic_training"
    )


def _evidence_coverage(nodes, edges):
    seeds = [
        node
        for node in nodes
        if node.get("is_seed") is True
    ]

    synthetic = [
        node
        for node in nodes
        if _is_synthetic(node)
    ]

    missing_timestamps = sum(
        normalize_timestamp(
            node.get("timestamp")
        ) is None
        for node in nodes
    )

    return {
        "total_events": len(nodes),
        "direct_seed_events": len(seeds),
        "correlated_events": len(nodes) - len(seeds),
        "relationships": len(edges),
        "synthetic_events": len(synthetic),
        "non_synthetic_events": (
            len(nodes) - len(synthetic)
        ),
        "missing_timestamps": missing_timestamps,
        "source_log_verified": False,
        "meaning": (
            "Coverage summarizes supplied investigation "
            "records. It is not a probability of compromise."
        ),
    }


# ============================================================
# RISK ASSESSMENT
# ============================================================

def _valid_score(value):
    if value is None or isinstance(value, bool):
        return None

    try:
        score = float(value)
    except (
        TypeError,
        ValueError,
        OverflowError,
    ):
        return None

    if not math.isfinite(score):
        return None

    if not 0 <= score <= 100:
        return None

    return score


def assess_risk(nodes: list[dict]) -> dict:
    """
    Derive heuristic investigation priority.

    Missing event scores are not replaced
    with an invented zero ML probability.
    """

    if not nodes:
        return {
            "level": "unknown",
            "score": None,
            "reason": (
                "No supporting event evidence is available."
            ),
            "method": "deterministic_heuristic",
        }

    severity_scores = {
        "info": 0,
        "low": 20,
        "medium": 40,
        "high": 70,
        "critical": 90,
    }

    scores = []

    for node in nodes:
        severity = str(
            node.get("severity") or ""
        ).lower()

        severity_score = severity_scores.get(
            severity
        )

        event_score = _valid_score(
            node.get("risk_score")
        )

        available = [
            value
            for value in (
                severity_score,
                event_score,
            )
            if value is not None
        ]

        if available:
            scores.append(
                max(available)
            )

    if not scores:
        return {
            "level": "unknown",
            "score": None,
            "reason": (
                "Event records do not contain usable "
                "severity or risk information."
            ),
            "method": "deterministic_heuristic",
        }

    score = int(
        round(max(scores))
    )

    if score >= 85:
        level = "critical"
    elif score >= 65:
        level = "high"
    elif score >= 35:
        level = "medium"
    elif score > 0:
        level = "low"
    else:
        level = "informational"

    return {
        "level": level,
        "score": score,
        "reason": (
            "Priority is derived from the highest "
            "available event severity or risk score."
        ),
        "method": "deterministic_heuristic",
        "calibrated_probability": False,
    }


# ============================================================
# TIMELINE
# ============================================================

def build_timeline(nodes: list[dict]) -> list[dict]:
    timeline = []

    for node in ordered_nodes(nodes)[
        :MAX_TIMELINE_EVENTS
    ]:
        timeline.append({
            "event_id": node.get("id"),
            "timestamp": node.get("timestamp"),
            "event_type": node.get("label"),
            "severity": node.get("severity"),
            "source_ip": node.get("source_ip"),
            "hostname": node.get("hostname"),
            "username": node.get("username"),
            "mitre_technique": node.get(
                "mitre_technique"
            ),
            "is_seed": bool(
                node.get("is_seed")
            ),
            "synthetic": _is_synthetic(node),
        })

    return timeline


# ============================================================
# DEFENSIVE RECOMMENDATIONS
# ============================================================

def generate_recommendations(
    nodes: list[dict],
) -> list[str]:
    if not nodes:
        return [
            "Collect and attach verified security logs "
            "before drawing conclusions."
        ]

    kinds = {
        str(node.get("label") or "").lower()
        for node in nodes
    }

    recommendations = [
        "Review original event payloads, timestamps, "
        "and source log integrity.",

        "Validate IP, username, and hostname "
        "relationships before confirming an incident.",
    ]

    if kinds.intersection({
        "login_failed",
        "auth_failure",
        "suspicious_login",
        "impossible_travel",
    }):
        recommendations.extend([
            "Review authentication logs for affected "
            "accounts and source IPs.",

            "Verify MFA status and investigate "
            "unexpected successful sign-ins.",
        ])

    if kinds.intersection({
        "phishing_email",
        "phishing_click",
        "phishing_detected",
    }):
        recommendations.extend([
            "Inspect suspicious messages, sender "
            "details, URLs, and attachments using "
            "approved defensive procedures.",

            "Check whether other users received "
            "the same suspected phishing message.",
        ])

    if kinds.intersection({
        "suspicious_process",
        "malicious_script",
    }):
        recommendations.extend([
            "Review endpoint process trees, "
            "execution logs, and file hashes.",

            "Consider analyst-approved containment "
            "if malicious activity is confirmed.",
        ])

    if kinds.intersection({
        "large_outbound_transfer",
        "data_exfiltration",
    }):
        recommendations.extend([
            "Review network flow logs and "
            "destination details.",

            "Determine whether the transfer "
            "was authorized before classifying "
            "it as data exfiltration.",
        ])

    if any(
        _is_synthetic(node)
        for node in nodes
    ):
        recommendations.append(
            "Treat synthetic training events as "
            "simulation evidence, not real incidents."
        )

    recommendations.append(
        "Escalate confirmed incidents according "
        "to the organization's response procedure."
    )

    return list(
        dict.fromkeys(recommendations)
    )


# ============================================================
# CATEGORY-SPECIFIC ANSWERS
# ============================================================

def summary_response(
    nodes: list[dict],
    techniques: list[dict],
    risk: dict,
) -> str:
    if not nodes:
        return (
            "No SIEM event evidence is attached to "
            "this investigation case. An attack "
            "cannot be inferred."
        )

    counts = get_event_types(nodes)

    descriptions = ", ".join(
        f"{kind} ({count})"
        for kind, count in counts.items()
    )

    mappings = ", ".join(
        item["technique"]
        for item in techniques
    ) or "none"

    synthetic_count = sum(
        _is_synthetic(node)
        for node in nodes
    )

    synthetic_note = (
        f" {synthetic_count} event(s) are explicitly "
        "labeled synthetic training data."
        if synthetic_count
        else ""
    )

    return (
        f"The investigation contains {len(nodes)} "
        f"associated security event(s): "
        f"{descriptions}. "
        f"Rule-based ATT&CK mappings: {mappings}. "
        f"Heuristic investigation priority: "
        f"{risk['level']}."
        f"{synthetic_note} "
        "Shared attributes do not establish "
        "attack causality."
    )


def timeline_response(
    timeline: list[dict],
) -> str:
    if not timeline:
        return (
            "No associated event evidence is "
            "available for timeline reconstruction."
        )

    parts = []

    for event in timeline[:10]:
        parts.append(
            f"{event['timestamp'] or 'Unknown time'}: "
            f"{event['event_type']} "
            f"(event {event['event_id']})"
        )

    return (
        "Observed event timeline: "
        + "; ".join(parts)
        + ". Chronological ordering does not prove "
        "that one event caused another."
    )


def mitre_response(
    techniques: list[dict],
) -> str:
    if not techniques:
        return (
            "No supported MITRE ATT&CK technique "
            "mapping is available for this case."
        )

    mappings = [
        f"{item['technique']} "
        f"({item['tactic'] or 'Unknown tactic'})"
        for item in techniques
    ]

    return (
        "Observed rule-based ATT&CK mappings: "
        + ", ".join(mappings)
        + ". These mappings are investigation "
        "hypotheses, not independently verified "
        "attacker techniques."
    )


def indicator_response(
    indicators: dict,
) -> str:
    parts = []

    for name, values in indicators.items():
        if values:
            parts.append(
                f"{name}: {', '.join(values)}"
            )

    if not parts:
        return (
            "No IP addresses, usernames, or hostnames "
            "are available in the associated evidence."
        )

    return (
        "Observed investigation identifiers: "
        + "; ".join(parts)
        + ". These identifiers are not automatically "
        "confirmed malicious indicators."
    )


def attack_chain_response(
    nodes: list[dict],
    edges: list[dict],
) -> str:
    if not nodes:
        return (
            "An attack chain cannot be reconstructed "
            "because no event evidence is available."
        )

    stages = [
        str(node.get("label") or "unknown")
        for node in ordered_nodes(nodes)[:15]
    ]

    if not edges:
        return (
            "Observed event sequence: "
            + " -> ".join(stages)
            + ". No supported relationship edges "
            "were returned. This chronological list "
            "is not a confirmed attack chain."
        )

    return (
        "Observed event sequence: "
        + " -> ".join(stages)
        + f". The correlation engine returned "
        f"{len(edges)} investigative relationship(s). "
        "These relationships are based on shared "
        "identifiers and temporal proximity, not "
        "confirmed causal attack progression."
    )


def risk_response(risk: dict) -> str:
    if risk.get("score") is None:
        return (
            "Risk cannot be assessed reliably "
            "because usable event severity and "
            "risk evidence is unavailable."
        )

    return (
        f"Heuristic investigation priority: "
        f"{risk['level']} "
        f"({risk['score']}/100). "
        f"{risk['reason']} "
        "This score is not a probability "
        "of compromise."
    )


def evidence_response(
    nodes: list[dict],
    edges: list[dict],
) -> str:
    if not nodes:
        return (
            "No supporting SIEM event evidence "
            "is available for this case."
        )

    seed_count = sum(
        node.get("is_seed") is True
        for node in nodes
    )

    synthetic_count = sum(
        _is_synthetic(node)
        for node in nodes
    )

    return (
        f"The investigation graph contains "
        f"{len(nodes)} event record(s), "
        f"including {seed_count} directly linked "
        f"seed event(s), {len(edges)} "
        f"relationship(s), and "
        f"{synthetic_count} explicitly synthetic "
        "event(s). Verify findings against "
        "original source logs."
    )


# ============================================================
# UNCERTAINTY
# ============================================================

def _uncertainty_notes(nodes, edges):
    notes = [
        "Correlation is heuristic. Shared identifiers "
        "and temporal proximity do not prove causation.",

        "ATT&CK mappings are rule-based hypotheses, "
        "not independently verified attacker behavior.",
    ]

    if not nodes:
        notes.append(
            "No supporting SIEM event records are available."
        )

    if nodes and not edges:
        notes.append(
            "No relationship edges were available."
        )

    if any(
        _is_synthetic(node)
        for node in nodes
    ):
        notes.append(
            "Synthetic training records must not be "
            "presented as confirmed real-world incidents."
        )

    if any(
        normalize_timestamp(
            node.get("timestamp")
        ) is None
        for node in nodes
    ):
        notes.append(
            "Some events lack usable timestamps."
        )

    notes.append(
        "Verify findings against original source logs."
    )

    return notes


# ============================================================
# OPTIONAL CASE-AWARE GENERATIVE COPILOT
# ============================================================

LLM_PROVIDER_UNAVAILABLE = "unavailable"


def _llm_configuration() -> dict[str, Any]:
    openai_key = str(
        os.getenv("OPENAI_API_KEY", "")
    ).strip()
    ollama_model = str(
        os.getenv("CYBERLAB_OLLAMA_MODEL", "")
    ).strip()

    if openai_key:
        return {
            "provider": "openai",
            "model": str(
                os.getenv(
                    "CYBERLAB_LLM_MODEL",
                    "gpt-4o-mini",
                )
            ).strip(),
            "base_url": str(
                os.getenv(
                    "OPENAI_BASE_URL",
                    "https://api.openai.com/v1",
                )
            ).rstrip("/"),
            "api_key": openai_key,
        }

    if ollama_model:
        return {
            "provider": "ollama",
            "model": ollama_model,
            "base_url": str(
                os.getenv(
                    "CYBERLAB_OLLAMA_HOST",
                    "http://127.0.0.1:11434",
                )
            ).rstrip("/"),
        }

    return {"provider": None}


def llm_status() -> dict[str, Any]:
    config = _llm_configuration()
    provider = config.get("provider")
    if provider:
        return {
            "available": True,
            "provider": provider,
            "model": config.get("model"),
            "note": (
                "Only called when use_llm is true "
                "for an investigation request."
            ),
        }
    return {
        "available": False,
        "provider": None,
        "model": None,
        "note": (
            "Set OPENAI_API_KEY or "
            "CYBERLAB_OLLAMA_MODEL to enable "
            "optional generative analysis."
        ),
    }


def _bounded_llm_context(
    chain: dict[str, Any],
    case_id: str,
    question: str,
    risk: dict[str, Any],
    techniques: list[dict],
    indicators: dict[str, Any],
    timeline: list[dict],
    evidence_ids: list[str],
) -> dict[str, Any]:
    nodes = chain.get("nodes", [])[:40]
    edges = chain.get("edges", [])[:40]
    case = chain.get("case", {})
    case = case if isinstance(case, dict) else {}
    case_metadata = case.get("case_metadata", {})
    case_metadata = (
        case_metadata if isinstance(case_metadata, dict) else {}
    )
    case_extension = case_metadata.get("_case_engine", {})
    case_fields = (
        case_extension.get("fields", {})
        if isinstance(case_extension, dict)
        else {}
    )

    evidence = []
    for node in nodes:
        evidence.append({
            "event_id": node.get("id"),
            "timestamp": node.get("timestamp"),
            "event_type": node.get("event_type"),
            "severity": node.get("severity"),
            "source": node.get("source"),
            "hostname": node.get("hostname"),
            "username": node.get("username"),
            "source_ip": node.get("source_ip"),
            "destination_ip": node.get("destination_ip"),
            "description": node.get("description"),
            "raw_payload": node.get("raw_payload"),
            "is_synthetic": _is_synthetic(node),
        })

    case_evidence = chain.get("case_evidence", [])
    case_evidence = (
        case_evidence[:40]
        if isinstance(case_evidence, list)
        else []
    )
    alerts = chain.get("alerts", [])
    alerts = alerts[:40] if isinstance(alerts, list) else []
    stored_relationships = chain.get("relationships", {})
    stored_relationships = (
        stored_relationships
        if isinstance(stored_relationships, dict)
        else {}
    )
    evidence_references = chain.get("evidence_references", [])
    if not isinstance(evidence_references, list):
        evidence_references = []

    return {
        "case_id": case_id,
        "analyst_question": question,
        "case_type": (
            case_fields.get("case_type")
            or case.get("source")
            or "unknown"
        ),
        "case": {
            "id": case.get("id"),
            "title": case.get("title"),
            "description": case.get("description"),
            "status": case.get("status"),
            "severity": case.get("severity"),
            "source": case.get("source"),
            "assigned_to": case.get("assigned_to"),
            "target": case_fields.get("target"),
            "risk": case_fields.get("risk"),
            "ml": case_fields.get("ml"),
            "xai": case_fields.get("xai"),
            "correlation": case_fields.get("correlation"),
            "indicators_of_compromise": case_fields.get("iocs", []),
        },
        "alerts": alerts,
        "evidence": evidence,
        "case_evidence": case_evidence,
        "relationships": {
            "event_correlations": edges,
            "stored_relationship_graph": stored_relationships.get(
                "stored_relationship_graph"
            ),
        },
        "timeline": (
            chain.get("timeline", [])[:60]
            if isinstance(chain.get("timeline"), list)
            else timeline[:30]
        ),
        "osint_findings": chain.get("osint_results", [])[:20],
        "risk_assessment": risk,
        "mitre_techniques": chain.get(
            "mitre_mappings",
            techniques,
        )[:40],
        "indicators": indicators,
        "evidence_event_ids": evidence_ids[:100],
        "evidence_references": evidence_references[:100],
        "missing_context": chain.get("missing_context", []),
    }


def _parse_llm_json(content: str) -> dict[str, Any] | None:
    text = str(content or "").strip()
    if not text:
        return None

    if text.startswith("```"):
        text = re.sub(
            r"^```(?:json)?\s*",
            "",
            text,
            flags=re.I,
        ).rstrip()
        if text.endswith("```"):
            text = text[:-3].rstrip()

    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None

    if not isinstance(parsed, dict):
        return None

    return parsed


def generate_llm_analysis(
    chain: dict[str, Any],
    case_id: str,
    question: str,
    risk: dict[str, Any],
    techniques: list[dict],
    indicators: dict[str, Any],
    timeline: list[dict],
    evidence_ids: list[str],
) -> dict[str, Any]:
    config = _llm_configuration()
    provider = config.get("provider")

    if not provider:
        return {
            "called": False,
            "status": LLM_PROVIDER_UNAVAILABLE,
            "provider": None,
            "model": None,
            "message": (
                "No LLM is configured. "
                "Set OPENAI_API_KEY or "
                "CYBERLAB_OLLAMA_MODEL."
            ),
        }

    context = _bounded_llm_context(
        chain,
        case_id,
        question,
        risk,
        techniques,
        indicators,
        timeline,
        evidence_ids,
    )

    system_prompt = (
        "You are a defensive SOC investigation analyst. "
        "Analyze only the supplied case evidence. Do not invent "
        "events, evidence IDs, findings, OSINT, or conclusions. "
        "Separate evidence from hypotheses. Never recommend or "
        "claim real-world containment. Return strict JSON with "
        "these keys: summary, findings, evidence_references, "
        "investigation_suggestions, limitations, "
        "analyst_verification, confidence."
    )

    try:
        if provider == "openai":
            response = requests.post(
                f"{config['base_url']}/chat/completions",
                headers={
                    "Authorization":
                        f"Bearer {config['api_key']}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": config["model"],
                    "temperature": 0.2,
                    "response_format": {
                        "type": "json_object",
                    },
                    "messages": [
                        {
                            "role": "system",
                            "content": system_prompt,
                        },
                        {
                            "role": "user",
                            "content": json.dumps(
                                context,
                                ensure_ascii=False,
                                default=str,
                            ),
                        },
                    ],
                },
                timeout=45,
            )
            response.raise_for_status()
            content = (
                response.json()
                .get("choices", [{}])[0]
                .get("message", {})
                .get("content", "")
            )
        else:
            response = requests.post(
                f"{config['base_url']}/api/chat",
                headers={"Content-Type": "application/json"},
                json={
                    "model": config["model"],
                    "stream": False,
                    "format": "json",
                    "messages": [
                        {
                            "role": "system",
                            "content": system_prompt,
                        },
                        {
                            "role": "user",
                            "content": json.dumps(
                                context,
                                ensure_ascii=False,
                                default=str,
                            ),
                        },
                    ],
                    "options": {"temperature": 0.2},
                },
                timeout=45,
            )
            response.raise_for_status()
            content = (
                response.json()
                .get("message", {})
                .get("content", "")
            )

        parsed = _parse_llm_json(content)
        if parsed is None:
            return {
                "called": True,
                "status": "invalid_json",
                "provider": provider,
                "model": config["model"],
                "message": (
                    "The LLM responded, but its output could "
                    "not be validated as the required JSON."
                ),
            }

        available_references = {
            str(value)
            for value in (
                chain.get("evidence_references", [])
                + evidence_ids
            )
            if value is not None
        }
        returned_references = parsed.get("evidence_references", [])
        if not isinstance(returned_references, list):
            returned_references = []
        valid_references = []
        invalid_reference_count = 0
        for reference in returned_references:
            reference = str(reference)
            if reference in available_references:
                valid_references.append(reference)
            else:
                invalid_reference_count += 1
        parsed["evidence_references"] = valid_references
        parsed["reference_validation"] = {
            "validated": invalid_reference_count == 0,
            "invalid_reference_count": invalid_reference_count,
        }
        if invalid_reference_count:
            limitations = parsed.get("limitations")
            if not isinstance(limitations, list):
                limitations = []
            limitations.append(
                "One or more model-provided evidence references were "
                "not present in this case and were removed."
            )
            parsed["limitations"] = limitations

        return {
            "called": True,
            "status": "succeeded",
            "provider": provider,
            "model": config["model"],
            "structured": parsed,
        }

    except (
        requests.RequestException,
        ValueError,
        KeyError,
        TypeError,
        json.JSONDecodeError,
    ) as exc:
        logger.warning(
            "SOC Copilot LLM call failed: %s",
            exc,
        )
        return {
            "called": True,
            "status": "failed",
            "provider": provider,
            "model": config["model"],
            "message": (
                "The configured LLM could not be reached "
                "or returned a valid response."
            ),
        }


# ============================================================
# MAIN SOC COPILOT API
# ============================================================

def answer(
    case_id: str | int,
    question: str,
    use_llm: bool = False,
) -> dict | None:
    """
    Answer a SOC investigation question using
    stored SIEM correlation evidence.

    Returns:
        dict: Investigation answer
        None: Case not found

    Preserves frontend-compatible response keys.
    """

    normalized_case_id = validate_case_id(
        case_id
    )

    normalized_question = validate_question(
        question
    )

    # --------------------------------------------------------
    # 1. LOAD STORED INVESTIGATION EVIDENCE
    # --------------------------------------------------------

    chain = build_chain(
        normalized_case_id
    )

    if chain is None:
        logger.info(
            "SOC Copilot case not found: %s",
            normalized_case_id,
        )
        return None

    chain = validate_chain(chain)

    nodes = chain["nodes"]
    edges = chain["edges"]

    # --------------------------------------------------------
    # 2. CLASSIFY THE QUESTION
    # --------------------------------------------------------

    category = classify_question(
        normalized_question
    )

    # --------------------------------------------------------
    # 3. ANALYZE THE RETURNED EVIDENCE
    # --------------------------------------------------------

    techniques = chain.get("mitre_mappings") or get_techniques(nodes)
    indicators = get_indicators(nodes)
    risk = assess_risk(nodes)
    timeline = (
        chain.get("timeline")
        if isinstance(chain.get("timeline"), list)
        else build_timeline(nodes)
    )
    timeline = timeline[:MAX_TIMELINE_EVENTS]
    recommendations = generate_recommendations(
        nodes
    )

    event_evidence_ids = [
        node.get("id")
        for node in nodes
        if node.get("id") is not None
    ][:MAX_EVIDENCE_IDS]
    evidence_ids = [
        str(value)
        for value in (
            chain.get("evidence_references")
            or event_evidence_ids
        )
        if value is not None
    ][:MAX_EVIDENCE_IDS]
    case_evidence = chain.get("case_evidence", [])
    case_evidence = (
        case_evidence if isinstance(case_evidence, list) else []
    )

    coverage = _evidence_coverage(
        nodes, edges
    )

    uncertainty_notes = _uncertainty_notes(
        nodes, edges
    )

    # --------------------------------------------------------
    # 4. GENERATE AN EVIDENCE-BASED RESPONSE
    # --------------------------------------------------------

    if category == "timeline":
        response = timeline_response(
            timeline
        )

    elif category == "attack_chain":
        response = attack_chain_response(
            nodes, edges
        )

    elif category == "mitre":
        response = mitre_response(
            techniques
        )

    elif category == "indicators":
        response = indicator_response(
            indicators
        )

    elif category == "risk":
        response = risk_response(
            risk
        )

    elif category == "recommendations":
        response = (
            "Recommended defensive investigation "
            "steps: "
            + " ".join(recommendations)
        )

    elif category == "evidence":
        response = evidence_response(
            nodes, edges
        )

    else:
        response = summary_response(
            nodes, techniques, risk
        )

    if case_evidence:
        evidence_summary = "; ".join(
            f"{item.get('source') or 'Unknown source'}: "
            f"{item.get('finding') or 'Evidence record'} "
            f"[{item.get('id')}]"
            for item in case_evidence[:5]
        )
        response += (
            " Persisted case evidence: "
            + evidence_summary
            + "."
        )

    llm_result = None
    if use_llm:
        llm_result = generate_llm_analysis(
            chain,
            normalized_case_id,
            normalized_question,
            risk,
            techniques,
            indicators,
            timeline,
            evidence_ids,
        )

        structured = llm_result.get("structured")
        if (
            llm_result.get("status") == "succeeded"
            and isinstance(structured, dict)
        ):
            response = (
                structured.get("summary")
                or response
            )

    # --------------------------------------------------------
    # 5. RETURN FRONTEND-COMPATIBLE OUTPUT
    # --------------------------------------------------------

    result = {
        "case_id": normalized_case_id,
        "question": normalized_question,
        "question_category": category,
        "answer": response,

        "evidence_event_ids": event_evidence_ids,
        "evidence_references": evidence_ids,

        "evidence_summary": {
            "total_events": len(nodes),
            "total_relationships": len(edges),
            "associated_alerts": len(chain.get("alerts", [])),
            "case_evidence_records": len(case_evidence),
            "event_types": get_event_types(nodes),
            "missing_context": chain.get("missing_context", []),
        },

        "risk_assessment": risk,
        "mitre_techniques": techniques,
        "indicators": indicators,
        "timeline": timeline,

        "uncertainty": " ".join(
            uncertainty_notes
        ),
        "recommendations": recommendations,

        "model_type": (
            "optional_llm_plus_deterministic_evidence"
            if use_llm
            else "deterministic_evidence_analysis"
        ),
        "external_llm_called": bool(
            llm_result
            and llm_result.get("called")
        ),
        "actions_executed": False,

        # Additional optional fields
        "engine_version": ENGINE_VERSION,
        "evidence_coverage": coverage,
        "uncertainty_details": uncertainty_notes,

        "investigation_metadata": {
            "direct_seed_events": coverage[
                "direct_seed_events"
            ],
            "correlated_events": coverage[
                "correlated_events"
            ],
            "synthetic_events": coverage[
                "synthetic_events"
            ],
            "source_logs_verified": False,
            "correlation_method": chain.get(
                "method"
            ),
            "correlation_window_hours": chain.get(
                "correlation_window_hours"
            ),
            "graph_truncated": bool(
                (
                    chain.get("summary") or {}
                ).get("truncated", False)
            ),
        },

        "safety": {
            "causal_attack_chain_confirmed": False,
            "real_actions_executed": False,
            "generative_ai_used": False,
            "human_review_required": True,
        },
    }

    if llm_result is not None:
        result["llm_analysis"] = llm_result
        result["generative_ai_used"] = (
            llm_result.get("status") == "succeeded"
        )
        result["safety"]["generative_ai_used"] = (
            llm_result.get("status") == "succeeded"
        )

    return result


# ============================================================
# CAPABILITIES
# ============================================================

def capabilities():
    return {
        "engine": "advanced_soc_copilot",
        "version": ENGINE_VERSION,
        "model_type": (
            "deterministic_evidence_analysis"
        ),
        "external_llm_required": False,
        "actions_executed": False,
        "features": [
            "Investigation question classification",
            "Evidence-grounded case summaries",
            "Chronological event timelines",
            "ATT&CK hypothesis interpretation",
            "Observed identifier extraction",
            "Heuristic risk assessment",
            "Attack-chain interpretation",
            "Defensive recommendations",
            "Evidence references",
            "Synthetic event identification",
            "Evidence coverage",
            "Uncertainty reporting",
            "Graph validation",
        ],
        "limits": {
            "max_evidence_ids": MAX_EVIDENCE_IDS,
            "max_timeline_events": MAX_TIMELINE_EVENTS,
            "max_indicators_per_type": MAX_INDICATORS,
            "max_graph_nodes": MAX_GRAPH_NODES,
            "max_graph_edges": MAX_GRAPH_EDGES,
        },
    }


# ============================================================
# END OF FILE
# ============================================================
