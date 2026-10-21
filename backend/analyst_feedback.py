# analyst_feedback.py
# CyberLab AI - Analyst Feedback & Continuous Learning Engine
# Version: 2.0
#
# Features:
# - Persistent SQLite feedback storage
# - Analyst verdict reviews
# - False positive / false negative tracking
# - Multi-analyst consensus
# - Tamper-evident audit history
# - Reviewed ML training-label export
# - Feedback statistics
#
# Note:
# Authentication and authorization must be enforced
# by the API layer before calling these functions.

from __future__ import annotations

import csv
import hashlib
import json
import os
import sqlite3
import threading
import uuid

from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional


VERSION = "2.0.0"

DATABASE_PATH = Path(
    os.getenv(
        "CYBERLAB_FEEDBACK_DB",
        "data/analyst_feedback.db"
    )
)

VALID_VERDICTS = {
    "phishing",
    "legitimate",
    "suspicious",
    "inconclusive"
}

VALID_CONFIDENCE = {
    "low",
    "medium",
    "high"
}

_lock = threading.RLock()


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def get_connection():
    DATABASE_PATH.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    conn = sqlite3.connect(
        str(DATABASE_PATH),
        timeout=30
    )

    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA foreign_keys = ON")

    return conn


def initialize_database():
    with _lock:
        with get_connection() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS feedback (
                    feedback_id TEXT PRIMARY KEY,
                    case_id TEXT NOT NULL,
                    analyst_id TEXT NOT NULL,
                    original_verdict TEXT NOT NULL,
                    analyst_verdict TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE(case_id, analyst_id)
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS audit_log (
                    audit_id TEXT PRIMARY KEY,
                    feedback_id TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    event_json TEXT NOT NULL,
                    previous_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_feedback_case
                ON feedback(case_id)
            """)

            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_audit_feedback
                ON audit_log(feedback_id)
            """)


def normalize_verdict(value: str) -> str:
    verdict = str(value).strip().lower()

    if verdict not in VALID_VERDICTS:
        raise ValueError(
            f"Invalid verdict: {value}. "
            f"Allowed: {sorted(VALID_VERDICTS)}"
        )

    return verdict


def normalize_confidence(value: str) -> str:
    confidence = str(value).strip().lower()

    if confidence not in VALID_CONFIDENCE:
        raise ValueError(
            f"Invalid confidence: {value}"
        )

    return confidence


def canonical_json(data: Any) -> str:
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        default=str
    )


def calculate_hash(data: Any) -> str:
    return hashlib.sha256(
        canonical_json(data).encode("utf-8")
    ).hexdigest()


def append_audit(
    conn,
    feedback_id: str,
    event_type: str,
    event_data: Dict[str, Any]
):
    previous = conn.execute("""
        SELECT event_hash
        FROM audit_log
        ORDER BY rowid DESC
        LIMIT 1
    """).fetchone()

    previous_hash = (
        previous["event_hash"]
        if previous
        else "GENESIS"
    )

    audit_id = str(uuid.uuid4())
    timestamp = utc_now()

    payload = {
        "audit_id": audit_id,
        "feedback_id": feedback_id,
        "event_type": event_type,
        "event_data": event_data,
        "created_at": timestamp,
        "previous_hash": previous_hash
    }

    event_hash = calculate_hash(payload)

    conn.execute("""
        INSERT INTO audit_log (
            audit_id,
            feedback_id,
            event_type,
            event_json,
            previous_hash,
            event_hash,
            created_at
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        audit_id,
        feedback_id,
        event_type,
        canonical_json(event_data),
        previous_hash,
        event_hash,
        timestamp
    ))

    return event_hash


def submit_feedback(
    case_id: str,
    analyst_id: str,
    original_verdict: str,
    analyst_verdict: str,
    reason: str,
    confidence: str = "medium",
    evidence: Optional[Dict[str, Any]] = None
) -> Dict[str, Any]:

    initialize_database()

    case_id = str(case_id).strip()
    analyst_id = str(analyst_id).strip()
    reason = str(reason).strip()

    if not case_id or not analyst_id:
        raise ValueError(
            "case_id and analyst_id are required"
        )

    if not reason:
        raise ValueError(
            "Analyst review reason is required"
        )

    if len(reason) > 5000:
        raise ValueError(
            "Reason exceeds maximum length"
        )

    original = normalize_verdict(original_verdict)
    reviewed = normalize_verdict(analyst_verdict)
    confidence = normalize_confidence(confidence)

    if evidence is None:
        evidence = {}

    if not isinstance(evidence, dict):
        raise ValueError(
            "Evidence must be a dictionary"
        )

    feedback_id = str(uuid.uuid4())
    timestamp = utc_now()

    record = {
        "feedback_id": feedback_id,
        "case_id": case_id,
        "analyst_id": analyst_id,
        "original_verdict": original,
        "analyst_verdict": reviewed,
        "confidence": confidence,
        "reason": reason,
        "evidence": evidence,
        "created_at": timestamp
    }

    with _lock:
        with get_connection() as conn:
            conn.execute("""
                INSERT INTO feedback (
                    feedback_id,
                    case_id,
                    analyst_id,
                    original_verdict,
                    analyst_verdict,
                    confidence,
                    reason,
                    evidence_json,
                    created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                feedback_id,
                case_id,
                analyst_id,
                original,
                reviewed,
                confidence,
                reason,
                canonical_json(evidence),
                timestamp
            ))

            append_audit(
                conn,
                feedback_id,
                "FEEDBACK_SUBMITTED",
                record
            )

    record["feedback_type"] = classify_feedback(
        original,
        reviewed
    )

    return record


def classify_feedback(
    original_verdict: str,
    analyst_verdict: str
) -> str:

    original = normalize_verdict(original_verdict)
    reviewed = normalize_verdict(analyst_verdict)

    if original == reviewed:
        return "agreement"

    if (
        original == "phishing"
        and reviewed == "legitimate"
    ):
        return "false_positive"

    if (
        original == "legitimate"
        and reviewed == "phishing"
    ):
        return "false_negative"

    return "disagreement"


def get_case_feedback(
    case_id: str
) -> List[Dict[str, Any]]:

    initialize_database()

    with get_connection() as conn:
        rows = conn.execute("""
            SELECT *
            FROM feedback
            WHERE case_id = ?
            ORDER BY created_at DESC
        """, (case_id,)).fetchall()

    results = []

    for row in rows:
        item = dict(row)

        item["evidence"] = json.loads(
            item.pop("evidence_json")
        )

        item["feedback_type"] = classify_feedback(
            item["original_verdict"],
            item["analyst_verdict"]
        )

        results.append(item)

    return results


def calculate_consensus(
    case_id: str
) -> Dict[str, Any]:

    reviews = get_case_feedback(case_id)

    if not reviews:
        return {
            "case_id": case_id,
            "status": "no_reviews",
            "consensus_verdict": None,
            "agreement_percentage": 0,
            "review_count": 0
        }

    counts = Counter(
        review["analyst_verdict"]
        for review in reviews
    )

    top_count = max(counts.values())

    winners = [
        verdict
        for verdict, count in counts.items()
        if count == top_count
    ]

    consensus_verdict = (
        winners[0]
        if len(winners) == 1
        else None
    )

    agreement = round(
        top_count / len(reviews) * 100,
        2
    )

    if consensus_verdict is None:
        status = "tie"

    elif len(reviews) < 2:
        status = "insufficient_reviews"

    elif agreement >= 75:
        status = "consensus_reached"

    else:
        status = "needs_review"

    return {
        "case_id": case_id,
        "status": status,
        "consensus_verdict": consensus_verdict,
        "agreement_percentage": agreement,
        "review_count": len(reviews),
        "verdict_distribution": dict(counts)
    }


def get_feedback_statistics() -> Dict[str, Any]:

    initialize_database()

    with get_connection() as conn:
        rows = conn.execute("""
            SELECT original_verdict, analyst_verdict
            FROM feedback
        """).fetchall()

        case_count = conn.execute("""
            SELECT COUNT(DISTINCT case_id)
            FROM feedback
        """).fetchone()[0]

    categories = Counter()

    for row in rows:
        category = classify_feedback(
            row["original_verdict"],
            row["analyst_verdict"]
        )

        categories[category] += 1

    total = len(rows)

    return {
        "total_reviews": total,
        "total_cases": case_count,
        "agreements": categories["agreement"],
        "false_positives": categories["false_positive"],
        "false_negatives": categories["false_negative"],
        "other_disagreements": categories["disagreement"],
        "agreement_rate": round(
            categories["agreement"] / total * 100,
            2
        ) if total else 0
    }


def verify_audit_chain() -> Dict[str, Any]:

    initialize_database()

    with get_connection() as conn:
        rows = conn.execute("""
            SELECT *
            FROM audit_log
            ORDER BY rowid ASC
        """).fetchall()

    previous_hash = "GENESIS"
    errors = []

    for row in rows:
        payload = {
            "audit_id": row["audit_id"],
            "feedback_id": row["feedback_id"],
            "event_type": row["event_type"],
            "event_data": json.loads(
                row["event_json"]
            ),
            "created_at": row["created_at"],
            "previous_hash": row["previous_hash"]
        }

        expected_hash = calculate_hash(payload)

        if row["previous_hash"] != previous_hash:
            errors.append({
                "audit_id": row["audit_id"],
                "error": "Previous hash mismatch"
            })

        if row["event_hash"] != expected_hash:
            errors.append({
                "audit_id": row["audit_id"],
                "error": "Event hash mismatch"
            })

        previous_hash = row["event_hash"]

    return {
        "valid": len(errors) == 0,
        "events_checked": len(rows),
        "errors": errors,
        "note": (
            "Hash chaining detects accidental or "
            "partial modifications. External immutable "
            "storage is needed for stronger tamper resistance."
        )
    }


def export_training_labels(
    output_path: str,
    minimum_reviews: int = 2,
    minimum_agreement: float = 75.0
) -> Dict[str, Any]:

    initialize_database()

    with get_connection() as conn:
        case_rows = conn.execute("""
            SELECT DISTINCT case_id
            FROM feedback
        """).fetchall()

    labels = []

    for row in case_rows:
        case_id = row["case_id"]

        consensus = calculate_consensus(case_id)

        if (
            consensus["status"] != "consensus_reached"
            or consensus["review_count"] < minimum_reviews
            or consensus["agreement_percentage"]
            < minimum_agreement
        ):
            continue

        verdict = consensus["consensus_verdict"]

        if verdict not in {
            "phishing",
            "legitimate"
        }:
            continue

        labels.append({
            "case_id": case_id,
            "label": (
                1 if verdict == "phishing" else 0
            ),
            "verdict": verdict,
            "review_count": consensus["review_count"],
            "agreement_percentage":
                consensus["agreement_percentage"]
        })

    destination = Path(output_path)

    destination.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    with destination.open(
        "w",
        newline="",
        encoding="utf-8"
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=[
                "case_id",
                "label",
                "verdict",
                "review_count",
                "agreement_percentage"
            ]
        )

        writer.writeheader()
        writer.writerows(labels)

    return {
        "status": "exported",
        "path": str(destination),
        "exported_cases": len(labels),
        "note": (
            "Labels are analyst-reviewed candidates. "
            "They are not automatically ground truth. "
            "Validate them before ML retraining."
        )
    }


def capabilities() -> Dict[str, Any]:

    return {
        "module": "analyst_feedback",
        "version": VERSION,
        "storage": "SQLite",
        "features": [
            "Analyst verdict feedback",
            "False-positive tracking",
            "False-negative tracking",
            "Multi-analyst consensus",
            "Persistent review history",
            "Hash-chained audit log",
            "Audit integrity verification",
            "Feedback statistics",
            "Reviewed training-label export"
        ],
        "automatic_retraining": False,
        "requires_api_authentication": True
    }


initialize_database()


if __name__ == "__main__":

    print(
        json.dumps(
            capabilities(),
            indent=2
        )
    )