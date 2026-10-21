
"""
CyberLab AI - Advanced SOC Copilot Engine

Deterministic, evidence-grounded SOC investigation assistant.

Features:
- Natural-language question classification
- Incident summary
- Event timeline reconstruction
- MITRE ATT&CK analysis
- Indicator extraction
- Evidence-based risk assessment
- Attack chain interpretation
- Defensive recommendations
- Evidence references
- Uncertainty reporting

No external LLM is used.
No real-world security actions are executed.
"""

import re
from collections import Counter
from datetime import datetime, timezone

from ..services.correlation import build_chain


# ============================================================
# CONFIGURATION
# ============================================================

MAX_EVIDENCE_IDS = 50
MAX_TIMELINE_EVENTS = 30
MAX_INDICATORS = 50


# ============================================================
# QUESTION CLASSIFICATION
# ============================================================

QUESTION_KEYWORDS = {
    "timeline": [
        "timeline",
        "chronological",
        "chronology",
        "sequence of events",
        "when did",
        "event order",
    ],
    "attack_chain": [
        "attack chain",
        "attack sequence",
        "attack path",
        "how did",
        "attack stages",
        "kill chain",
    ],
    "mitre": [
        "mitre",
        "att&ck",
        "technique",
        "tactic",
        "tactics",
    ],
    "indicators": [
        "indicator",
        "ioc",
        "ip address",
        "hostname",
        "username",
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
    ],
    "evidence": [
        "evidence",
        "proof",
        "support",
        "source log",
        "event id",
        "verify",
        "confidence",
    ],
    "summary": [
        "summary",
        "summarize",
        "overview",
        "what happened",
        "explain",
        "describe",
    ],
}


def classify_question(question: str) -> str:
    """
    Classify an investigation question using
    deterministic keyword matching.
    """

    text = question.lower().strip()

    for category, keywords in QUESTION_KEYWORDS.items():
        if any(keyword in text for keyword in keywords):
            return category

    return "summary"


# ============================================================
# DATA HELPERS
# ============================================================

def normalize_timestamp(value):
    """
    Convert ISO timestamps into UTC-aware datetimes.
    """

    if not value:
        return None

    if isinstance(value, datetime):
        dt = value
    else:
        try:
            dt = datetime.fromisoformat(
                str(value).replace("Z", "+00:00")
            )
        except (ValueError, TypeError):
            return None

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    return dt.astimezone(timezone.utc)


def ordered_nodes(nodes):
    """
    Return nodes in chronological order.
    """

    minimum = datetime.min.replace(
        tzinfo=timezone.utc
    )

    return sorted(
        nodes,
        key=lambda node: (
            normalize_timestamp(
                node.get("timestamp")
            ) or minimum,
            str(node.get("id", "")),
        ),
    )


def unique_values(nodes, field):
    """
    Extract non-empty, unique values from evidence.
    """

    return sorted({
        str(node[field])
        for node in nodes
        if node.get(field)
    })


def get_event_types(nodes):
    return dict(
        sorted(
            Counter(
                node.get("label", "unknown")
                for node in nodes
            ).items()
        )
    )


def get_techniques(nodes):
    """
    Extract observed MITRE ATT&CK mappings.
    """

    techniques = {}

    for node in nodes:
        technique = node.get("mitre_technique")
        tactic = node.get("mitre_tactic")

        if technique:
            techniques[technique] = {
                "technique": technique,
                "tactic": tactic,
            }

    return [
        techniques[key]
        for key in sorted(techniques)
    ]


def get_indicators(nodes):
    """
    Extract indicators directly from event evidence.

    Indicators are observations, not automatically
    confirmed malicious IOCs.
    """

    return {
        "source_ips": unique_values(
            nodes, "source_ip"
        )[:MAX_INDICATORS],
        "destination_ips": unique_values(
            nodes, "destination_ip"
        )[:MAX_INDICATORS],
        "usernames": unique_values(
            nodes, "username"
        )[:MAX_INDICATORS],
        "hostnames": unique_values(
            nodes, "hostname"
        )[:MAX_INDICATORS],
    }


# ============================================================
# RISK ASSESSMENT
# ============================================================

def assess_risk(nodes):
    """
    Assess investigation priority using observed
    event severity and risk scores.

    This is a deterministic heuristic, not a
    calibrated probability of compromise.
    """

    if not nodes:
        return {
            "level": "unknown",
            "score": None,
            "reason": "No event evidence is available.",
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
            node.get("severity") or "info"
        ).lower()

        severity_score = severity_scores.get(
            severity, 0
        )

        raw_score = node.get("risk_score")

        try:
            event_score = int(raw_score)
        except (TypeError, ValueError):
            event_score = 0

        event_score = max(
            0, min(100, event_score)
        )

        scores.append(
            max(severity_score, event_score)
        )

    score = max(scores, default=0)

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
            "observed event severity or risk score."
        ),
        "method": "deterministic_heuristic",
    }


# ============================================================
# TIMELINE ANALYSIS
# ============================================================

def build_timeline(nodes):
    """
    Construct a chronological evidence timeline.
    """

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
        })

    return timeline


# ============================================================
# DEFENSIVE RECOMMENDATIONS
# ============================================================

def generate_recommendations(nodes):
    """
    Generate safe defensive recommendations based
    on the event types actually present.
    """

    if not nodes:
        return [
            (
                "Collect and attach verified security "
                "logs before drawing conclusions."
            )
        ]

    kinds = {
        str(node.get("label") or "").lower()
        for node in nodes
    }

    recommendations = [
        (
            "Review original event payloads, "
            "timestamps and source log integrity."
        ),
        (
            "Validate IP, username and hostname "
            "relationships before confirming an incident."
        ),
    ]

    if kinds.intersection({
        "login_failed",
        "auth_failure",
        "suspicious_login",
        "impossible_travel",
    }):
        recommendations.extend([
            (
                "Review authentication logs for "
                "the affected accounts and source IPs."
            ),
            (
                "Verify MFA status and investigate "
                "unexpected successful sign-ins."
            ),
        ])

    if kinds.intersection({
        "phishing_email",
        "phishing_click",
        "phishing_detected",
    }):
        recommendations.extend([
            (
                "Inspect the suspicious message, "
                "sender details, URLs and attachments "
                "using approved analysis procedures."
            ),
            (
                "Check whether other users received "
                "the same suspected phishing message."
            ),
        ])

    if kinds.intersection({
        "suspicious_process",
        "malicious_script",
    }):
        recommendations.extend([
            (
                "Review endpoint process trees, "
                "execution logs and relevant file hashes."
            ),
            (
                "Consider analyst-approved endpoint "
                "containment if malicious activity "
                "is independently confirmed."
            ),
        ])

    if kinds.intersection({
        "large_outbound_transfer",
        "data_exfiltration",
    }):
        recommendations.extend([
            (
                "Review network flow logs and "
                "destination details to determine "
                "whether the transfer was authorized."
            ),
            (
                "Assess potential data exposure "
                "before classifying the event "
                "as confirmed exfiltration."
            ),
        ])

    recommendations.append(
        (
            "Escalate confirmed incidents according "
            "to the organization's response procedure."
        )
    )

    return list(
        dict.fromkeys(recommendations)
    )


# ============================================================
# RESPONSE GENERATORS
# ============================================================

def summary_response(nodes, techniques, risk):
    if not nodes:
        return (
            "No SIEM event evidence is attached to "
            "this investigation case. An attack "
            "cannot be inferred."
        )

    event_counts = get_event_types(nodes)

    event_description = ", ".join(
        f"{kind} ({count})"
        for kind, count in event_counts.items()
    )

    technique_names = ", ".join(
        item["technique"]
        for item in techniques
    ) or "none"

    return (
        f"The investigation contains {len(nodes)} "
        f"associated security event(s): "
        f"{event_description}. "
        f"Observed ATT&CK mappings: "
        f"{technique_names}. "
        f"Heuristic investigation priority: "
        f"{risk['level']}. "
        "Some events are associated through shared "
        "attributes; those relationships do not "
        "establish attack causality."
    )


def timeline_response(timeline):
    if not timeline:
        return (
            "No event timestamps are available "
            "for timeline reconstruction."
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
        + ". This ordering does not prove "
        "that one event caused another."
    )


def mitre_response(techniques):
    if not techniques:
        return (
            "No supported MITRE ATT&CK technique "
            "mapping is available for the "
            "associated events."
        )

    mappings = [
        (
            f"{item['technique']} "
            f"({item['tactic'] or 'Unknown tactic'})"
        )
        for item in techniques
    ]

    return (
        "The following ATT&CK mappings are "
        "associated with observed event types: "
        + ", ".join(mappings)
        + ". These are rule-based mappings, "
        "not independently verified attack techniques."
    )


def indicator_response(indicators):
    parts = []

    for name, values in indicators.items():
        if values:
            parts.append(
                f"{name}: {', '.join(values)}"
            )

    if not parts:
        return (
            "No IP addresses, usernames or "
            "hostnames are available in the "
            "associated event evidence."
        )

    return (
        "Observed investigation indicators: "
        + "; ".join(parts)
        + ". Their presence alone does not "
        "establish malicious activity."
    )


def attack_chain_response(nodes, edges):
    if not nodes:
        return (
            "An attack chain cannot be reconstructed "
            "because no associated event evidence "
            "is available."
        )

    ordered = ordered_nodes(nodes)

    stages = [
        node.get("label", "unknown")
        for node in ordered[:15]
    ]

    return (
        "The observed event sequence is: "
        + " -> ".join(stages)
        + f". The correlation engine produced "
        f"{len(edges)} inferred relationship(s). "
        "This is an investigative hypothesis, "
        "not a confirmed causal attack chain."
    )


def risk_response(risk):
    if risk["score"] is None:
        return (
            "Risk cannot be assessed because "
            "no supporting event evidence exists."
        )

    return (
        f"Heuristic investigation priority is "
        f"{risk['level']} with score "
        f"{risk['score']}/100. "
        f"{risk['reason']} "
        "This score is not a probability "
        "of compromise."
    )


def evidence_response(nodes, edges):
    if not nodes:
        return (
            "No supporting SIEM event evidence "
            "is available for this case."
        )

    seed_count = sum(
        1
        for node in nodes
        if node.get("is_seed")
    )

    return (
        f"The investigation graph contains "
        f"{len(nodes)} event record(s), including "
        f"{seed_count} directly linked seed "
        f"event(s), and {len(edges)} inferred "
        "relationship(s). Review the original "
        "event payloads and source logs to "
        "verify each finding."
    )


# ============================================================
# MAIN SOC COPILOT ENGINE
# ============================================================

def answer(case_id: str, question: str):
    """
    Answer a security investigation question using
    existing SIEM case evidence.

    Compatible with:
    - POST /api/copilot/ask
    - POST /api/copilot/batch
    - POST /api/copilot/investigate
    - GET /api/copilot/cases/{case_id}/summary

    Returns None when the case does not exist.
    """

    case_id = str(case_id).strip()
    question = str(question).strip()

    if not case_id:
        raise ValueError(
            "Investigation case ID is required."
        )

    if not question:
        raise ValueError(
            "Investigation question is required."
        )

    # --------------------------------------------------------
    # 1. RETRIEVE INVESTIGATION EVIDENCE
    # --------------------------------------------------------

    chain = build_chain(case_id)

    if chain is None:
        return None

    nodes = chain.get("nodes") or []
    edges = chain.get("edges") or []

    # --------------------------------------------------------
    # 2. CLASSIFY USER QUESTION
    # --------------------------------------------------------

    category = classify_question(question)

    # --------------------------------------------------------
    # 3. ANALYZE EVIDENCE
    # --------------------------------------------------------

    techniques = get_techniques(nodes)
    indicators = get_indicators(nodes)
    risk = assess_risk(nodes)
    timeline = build_timeline(nodes)

    recommendations = generate_recommendations(
        nodes
    )

    evidence_ids = [
        node.get("id")
        for node in nodes
        if node.get("id") is not None
    ][:MAX_EVIDENCE_IDS]

    # --------------------------------------------------------
    # 4. GENERATE QUESTION-SPECIFIC ANSWER
    # --------------------------------------------------------

    if category == "timeline":
        response = timeline_response(timeline)

    elif category == "attack_chain":
        response = attack_chain_response(
            nodes,
            edges,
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
        response = risk_response(risk)

    elif category == "recommendations":
        response = (
            "Recommended defensive investigation "
            "steps: "
            + " ".join(recommendations)
        )

    elif category == "evidence":
        response = evidence_response(
            nodes,
            edges,
        )

    else:
        response = summary_response(
            nodes,
            techniques,
            risk,
        )

    # --------------------------------------------------------
    # 5. RETURN STRUCTURED RESULT
    # --------------------------------------------------------

    return {
        "case_id": case_id,
        "question": question,
        "question_category": category,
        "answer": response,

        "evidence_event_ids": evidence_ids,

        "evidence_summary": {
            "total_events": len(nodes),
            "total_relationships": len(edges),
            "event_types": get_event_types(nodes),
        },

        "risk_assessment": risk,

        "mitre_techniques": techniques,

        "indicators": indicators,

        "timeline": timeline,

        "uncertainty": (
            "Correlation is heuristic. Shared "
            "attributes and temporal proximity "
            "do not prove causation. Verify "
            "findings against original source logs."
        ),

        "recommendations": recommendations,

        "model_type": (
            "deterministic_evidence_analysis"
        ),

        "external_llm_called": False,
        "actions_executed": False,
    }
