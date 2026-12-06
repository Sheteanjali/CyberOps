"""One-way, idempotent import of legacy case-engine records."""

from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
import json
import logging
import os
from pathlib import Path
import sqlite3
from typing import Any
from uuid import NAMESPACE_URL, uuid4, uuid5

from sqlalchemy.orm import sessionmaker
from sqlalchemy import select
from sqlalchemy.exc import SQLAlchemyError

from ..models.advanced import DataMigrationRun
from ..models.event import SecurityEvent
from ..models.incident import (
    CaseEvidenceRecord,
    CaseTimelineEntry,
    InvestigationCase,
    SecurityAlert,
    case_timeline_record_id,
)


_CASE_ENGINE_KEY = "_case_engine"
_LEGACY_CORE_FIELDS = {
    "case_id",
    "title",
    "status",
    "severity",
    "created_at",
    "updated_at",
    "evidence",
}
_STATUS_MAPPING = {
    "New": "open",
    "Investigating": "investigating",
    "Evidence Collected": "evidence_collected",
    "AI Analysis": "analysis",
    "Analyst Review": "review",
    "Report Generated": "report_generated",
    "Closed": "closed",
}
_EVIDENCE_IMPORT_KEY = "_case_evidence_import"
_TIMELINE_IMPORT_KEY = "_case_timeline_import"
_MIGRATION_NAME = "legacy_case_import"
_EVENT_TIMESTAMP_MIGRATION_NAME = "legacy_event_timestamp_semantics"

logger = logging.getLogger(__name__)


def legacy_case_database_path() -> Path:
    configured = os.getenv("CYBERLAB_CASE_DB")
    if configured:
        return Path(configured).expanduser()
    return (
        Path(__file__).resolve().parents[2]
        / "data"
        / "cases.sqlite3"
    )


def _parse_timestamp(value: Any) -> datetime | None:
    if isinstance(value, datetime):
        parsed = value
    elif value:
        try:
            parsed = datetime.fromisoformat(
                str(value).replace("Z", "+00:00")
            )
        except (TypeError, ValueError, OverflowError):
            return None
    else:
        return None

    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _stable_evidence_id(case_id: str, index: int, source_id: Any) -> str:
    identity = f"{case_id}:{index}:{source_id or ''}"
    return "EVID-" + uuid5(NAMESPACE_URL, identity).hex


def _migration_run(
    session_factory: sessionmaker,
    run_id: str,
    **updates: Any,
) -> None:
    with session_factory.begin() as session:
        run = session.get(DataMigrationRun, run_id)
        if run is None:
            raise RuntimeError(
                f"Migration run {run_id} was not recorded."
            )
        for key, value in updates.items():
            setattr(run, key, value)


def _source_fingerprint(rows: list[sqlite3.Row]) -> str:
    digest = sha256()
    for row in rows:
        digest.update(str(row["case_id"]).encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(row["payload"]).encode("utf-8"))
        digest.update(b"\0")
    return digest.hexdigest()


def _insert_legacy_evidence(
    session,
    case_id: str,
    item: dict[str, Any],
    index: int,
) -> None:
    source_id = item.get("evidence_id")
    timestamp = item.get("timestamp")
    metadata = item.get("metadata")
    provenance = deepcopy(metadata) if isinstance(metadata, dict) else {}
    parsed_timestamp = _parse_timestamp(timestamp)
    if timestamp is None or parsed_timestamp is None:
        provenance.setdefault(
            "timestamp_provenance",
            "source_timestamp_missing_or_invalid",
        )

    source_event_id = item.get("source_event_id")
    source_alert_id = item.get("source_alert_id")
    evidence_fingerprint = item.get("fingerprint")

    session.add(
        CaseEvidenceRecord(
            id=_stable_evidence_id(case_id, index, source_id),
            case_id=case_id,
            evidence_type=str(
                (metadata or {}).get("evidence_type", "legacy_evidence")
            )[:80],
            source=str(item.get("source") or "legacy")[:200],
            source_record_id=(
                str(source_id)[:200] if source_id is not None else None
            ),
            original_timestamp=(
                str(timestamp)[:80] if timestamp is not None else None
            ),
            observed_at=parsed_timestamp or _now(),
            finding=str(item.get("finding") or "Legacy evidence record"),
            value=item.get("value"),
            severity=str(item.get("severity") or "Info")[:20],
            provenance=provenance,
            fingerprint=evidence_fingerprint,
            source_event_id=(
                str(source_event_id)
                if source_event_id
                and session.get(SecurityEvent, str(source_event_id))
                else None
            ),
            source_alert_id=(
                str(source_alert_id)
                if source_alert_id
                and session.get(SecurityAlert, str(source_alert_id))
                else None
            ),
            integrity_metadata=(
                {
                    "verification_status": "not_verified",
                    "note": "Imported fingerprint preserved without revalidation.",
                }
                if evidence_fingerprint
                else {}
            ),
        )
    )


def migrate_legacy_event_timestamps(
    session_factory: sessionmaker | None = None,
) -> dict[str, int | str]:
    """Separate legacy event time from the time it was normalized here."""

    if session_factory is None:
        from ..database import SessionLocal

        session_factory = SessionLocal

    run_id = str(uuid4())
    with session_factory.begin() as session:
        completed_run = session.scalar(
            select(DataMigrationRun).where(
                DataMigrationRun.migration_name
                == _EVENT_TIMESTAMP_MIGRATION_NAME,
                DataMigrationRun.status == "complete",
            )
        )
        if completed_run is not None:
            return {
                "migrated": 0,
                "skipped": 0,
                "status": "already_applied",
            }

        session.add(
            DataMigrationRun(
                id=run_id,
                migration_name=_EVENT_TIMESTAMP_MIGRATION_NAME,
                source="canonical security_events",
                status="running",
                details={},
            )
        )

    try:
        migrated = 0
        skipped = 0
        with session_factory.begin() as session:
            events = session.scalars(
                select(SecurityEvent).where(
                    SecurityEvent.source_timestamp.is_(None)
                )
            ).all()
            for event in events:
                metadata = dict(event.source_metadata or {})
                if (
                    event.timestamp is None
                    or event.ingested_at != event.timestamp
                    or metadata
                ):
                    skipped += 1
                    continue

                event.source_timestamp = event.timestamp
                event.ingested_at = _now()
                event.source_metadata = {
                    "timestamp_provenance": {
                        "event_time_source": "legacy timestamp column",
                        "recorded_time_source": (
                            "schema migration time"
                        ),
                        "historical_ingested_at_known": False,
                    }
                }
                migrated += 1

            run = session.get(DataMigrationRun, run_id)
            run.status = "complete"
            run.completed_at = _now()
            run.migrated_count = migrated
            run.skipped_count = skipped
            run.details = {"examined_event_count": len(events)}
    except (SQLAlchemyError, RuntimeError) as exc:
        _migration_run(
            session_factory,
            run_id,
            status="failed",
            completed_at=_now(),
            failed_count=1,
            error_message=str(exc)[:4000],
        )
        raise

    return {
        "migrated": migrated,
        "skipped": skipped,
        "status": "complete",
    }


def migrate_legacy_cases(
    legacy_database: Path | str | None = None,
    session_factory: sessionmaker | None = None,
) -> dict[str, Any]:
    """Copy legacy case documents into the canonical SQLAlchemy store.

    The source database is opened read-only and is never modified. Repeated
    startup imports skip rows whose source fingerprint is already recorded.
    """

    if session_factory is None:
        from ..database import SessionLocal

        session_factory = SessionLocal

    source_path = Path(
        legacy_database or legacy_case_database_path()
    ).expanduser()
    source_name = str(source_path.resolve())
    run_id = str(uuid4())
    with session_factory.begin() as session:
        session.add(
            DataMigrationRun(
                id=run_id,
                migration_name=_MIGRATION_NAME,
                source=source_name,
                status="running",
                details={},
            )
        )

    try:
        if not source_path.exists():
            _migration_run(
                session_factory,
                run_id,
                status="source_not_found",
                completed_at=_now(),
                details={"source_case_count": 0},
            )
            return {
                "source": source_name,
                "migrated": 0,
                "skipped": 0,
                "status": "source_not_found",
            }

        source_uri = source_path.resolve().as_uri() + "?mode=ro"
        source = sqlite3.connect(source_uri, uri=True)
        source.row_factory = sqlite3.Row
        try:
            table = source.execute(
                "SELECT name FROM sqlite_master "
                "WHERE type='table' AND name='cases'"
            ).fetchone()
            if table is None:
                _migration_run(
                    session_factory,
                    run_id,
                    status="source_table_not_found",
                    completed_at=_now(),
                    details={"source_case_count": 0},
                )
                return {
                    "source": source_name,
                    "migrated": 0,
                    "skipped": 0,
                    "status": "source_table_not_found",
                }

            rows = source.execute(
                "SELECT case_id, payload FROM cases ORDER BY case_id"
            ).fetchall()
        finally:
            source.close()

        source_fingerprint = _source_fingerprint(rows)
        migrated = 0
        skipped = 0
        with session_factory.begin() as session:
            for row in rows:
                case_id = str(row["case_id"])
                raw_payload = str(row["payload"])
                try:
                    payload = json.loads(raw_payload)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"Legacy case {case_id} contains invalid JSON."
                    ) from exc

                if not isinstance(payload, dict):
                    raise ValueError(
                        f"Legacy case {case_id} is not a JSON object."
                    )
                if str(payload.get("case_id") or "") != case_id:
                    raise ValueError(
                        f"Legacy case ID mismatch for {case_id}."
                    )

                source_fingerprint = sha256(
                    raw_payload.encode("utf-8")
                ).hexdigest()
                existing = session.get(InvestigationCase, case_id)
                if existing is not None:
                    marker = (existing.case_metadata or {}).get(
                        "legacy_migration", {}
                    )
                    if marker.get("source_fingerprint") == source_fingerprint:
                        skipped += 1
                        continue
                    raise RuntimeError(
                        "Cannot import legacy case "
                        f"{case_id}: the canonical case ID already exists "
                        "with different or unmarked data."
                    )

                fields = {
                    key: value
                    for key, value in payload.items()
                    if key not in _LEGACY_CORE_FIELDS
                }
                metadata = {
                    _CASE_ENGINE_KEY: {
                        "fields": fields,
                        "title": payload.get("title"),
                        "severity": payload.get("severity"),
                        "created_at": payload.get("created_at"),
                        "updated_at": payload.get("updated_at"),
                        "status": payload.get("status", "New"),
                    },
                    "legacy_migration": {
                        "source": source_name,
                        "source_fingerprint": source_fingerprint,
                        "source_created_at": payload.get("created_at"),
                        "source_updated_at": payload.get("updated_at"),
                        "imported_at": _now().isoformat(),
                    },
                }

                case_type = str(
                    payload.get("case_type") or "Phishing Investigation"
                )
                session.add(
                    InvestigationCase(
                        id=case_id,
                        title=str(
                            payload.get("title")
                            or "Migrated investigation"
                        )[:255],
                        description=(
                            str(payload.get("target"))
                            if payload.get("target") is not None
                            else None
                        ),
                        severity=str(
                            payload.get("severity") or "info"
                        ).lower()[:20],
                        status=_STATUS_MAPPING.get(
                            str(payload.get("status") or "New"),
                            "open",
                        ),
                        source=(
                            "phishing_analysis"
                            if "phishing" in case_type.casefold()
                            else "legacy_case_migration"
                        ),
                        assigned_to=(
                            str(payload["analyst"])[:150]
                            if payload.get("analyst")
                            else None
                        ),
                        case_type=case_type[:100],
                        legacy_source_id=case_id[:200],
                        created_at=(
                            _parse_timestamp(payload.get("created_at"))
                            or _now()
                        ),
                        updated_at=(
                            _parse_timestamp(payload.get("updated_at"))
                            or _now()
                        ),
                        case_metadata=metadata,
                        evidence={},
                    )
                )
                session.flush()

                evidence_items = payload.get("evidence") or []
                if not isinstance(evidence_items, list):
                    raise ValueError(
                        f"Legacy case {case_id} has invalid evidence."
                    )
                for index, item in enumerate(evidence_items):
                    if not isinstance(item, dict):
                        raise ValueError(
                            f"Legacy case {case_id} has an invalid "
                            f"evidence item at index {index}."
                        )
                    _insert_legacy_evidence(
                        session,
                        case_id,
                        item,
                        index,
                    )
                migrated += 1

            run = session.get(DataMigrationRun, run_id)
            run.status = "complete"
            run.completed_at = _now()
            run.source_fingerprint = source_fingerprint
            run.migrated_count = migrated
            run.skipped_count = skipped
            run.details = {"source_case_count": len(rows)}

        return {
            "source": source_name,
            "source_fingerprint": source_fingerprint,
            "migrated": migrated,
            "skipped": skipped,
            "status": "complete",
        }
    except (OSError, sqlite3.Error, SQLAlchemyError, RuntimeError, ValueError) as exc:
        _migration_run(
            session_factory,
            run_id,
            status="failed",
            completed_at=_now(),
            failed_count=1,
            error_message=str(exc)[:4000],
        )
        raise


def migrate_case_json_evidence(
    session_factory: sessionmaker | None = None,
) -> dict[str, int]:
    """Normalize legacy case.evidence JSON without deleting its source value."""

    if session_factory is None:
        from ..database import SessionLocal

        session_factory = SessionLocal

    migrated = 0
    skipped = 0
    with session_factory() as session:
        with session.begin():
            cases = session.scalars(
                select(InvestigationCase)
            ).all()
            for case in cases:
                raw_evidence = case.evidence
                if not raw_evidence:
                    skipped += 1
                    continue

                payload_text = json.dumps(
                    raw_evidence,
                    sort_keys=True,
                    ensure_ascii=False,
                    separators=(",", ":"),
                    default=str,
                )
                payload_fingerprint = sha256(
                    payload_text.encode("utf-8")
                ).hexdigest()
                case_metadata = dict(case.case_metadata or {})
                marker = case_metadata.get(_EVIDENCE_IMPORT_KEY, {})
                if marker.get("source_fingerprint") == payload_fingerprint:
                    skipped += 1
                    continue

                if isinstance(raw_evidence, list):
                    records = raw_evidence
                elif (
                    isinstance(raw_evidence, dict)
                    and isinstance(raw_evidence.get("items"), list)
                ):
                    records = raw_evidence["items"]
                else:
                    records = [raw_evidence]

                for index, value in enumerate(records):
                    item = value if isinstance(value, dict) else {}
                    identity = (
                        f"{case.id}:{payload_fingerprint}:{index}"
                    )
                    record_id = "EVID-" + uuid5(
                        NAMESPACE_URL,
                        identity,
                    ).hex
                    if session.get(CaseEvidenceRecord, record_id):
                        continue
                    timestamp = item.get("timestamp")
                    parsed_timestamp = _parse_timestamp(timestamp)
                    provenance = (
                        deepcopy(item.get("metadata"))
                        if isinstance(item.get("metadata"), dict)
                        else {
                            "import_source": (
                                "investigation_cases.evidence"
                            )
                        }
                    )
                    if timestamp is None or parsed_timestamp is None:
                        provenance.setdefault(
                            "timestamp_provenance",
                            "source_timestamp_missing_or_invalid",
                        )
                    source_event_id = item.get("source_event_id")
                    source_alert_id = item.get("source_alert_id")
                    session.add(
                        CaseEvidenceRecord(
                            id=record_id,
                            case_id=case.id,
                            evidence_type=str(
                                item.get("evidence_type")
                                or "legacy_case_json"
                            )[:80],
                            source=str(
                                item.get("source")
                                or "legacy_case_json"
                            )[:200],
                            source_record_id=(
                                str(
                                    item.get("evidence_id")
                                    or item.get("id")
                                )[:200]
                                if item.get("evidence_id")
                                or item.get("id")
                                else None
                            ),
                            original_timestamp=(
                                str(timestamp)[:80]
                                if timestamp is not None
                                else None
                            ),
                            observed_at=parsed_timestamp or _now(),
                            finding=str(
                                item.get("finding")
                                or "Evidence imported from case JSON"
                            ),
                            value=(
                                item.get("value")
                                if "value" in item
                                else value
                            ),
                            severity=str(
                                item.get("severity") or "Info"
                            )[:20],
                            provenance=provenance,
                            fingerprint=item.get("fingerprint"),
                            source_event_id=(
                                str(source_event_id)
                                if source_event_id
                                and session.get(
                                    SecurityEvent,
                                    str(source_event_id),
                                )
                                else None
                            ),
                            source_alert_id=(
                                str(source_alert_id)
                                if source_alert_id
                                and session.get(
                                    SecurityAlert,
                                    str(source_alert_id),
                                )
                                else None
                            ),
                            integrity_metadata=(
                                {
                                    "verification_status": "not_verified",
                                    "note": "Imported fingerprint preserved without revalidation.",
                                }
                                if item.get("fingerprint")
                                else {}
                            ),
                        )
                    )

                case_metadata[_EVIDENCE_IMPORT_KEY] = {
                    "source_fingerprint": payload_fingerprint,
                    "record_count": len(records),
                }
                case.case_metadata = case_metadata
                migrated += 1

    return {"migrated": migrated, "skipped": skipped}


def migrate_case_json_timeline(
    session_factory: sessionmaker | None = None,
) -> dict[str, int]:
    """Normalize timeline entries stored in case-engine JSON."""

    if session_factory is None:
        from ..database import SessionLocal

        session_factory = SessionLocal

    migrated = 0
    skipped = 0
    with session_factory.begin() as session:
        cases = session.scalars(
            select(InvestigationCase)
        ).all()
        for case in cases:
            case_metadata = dict(case.case_metadata or {})
            extension = case_metadata.get(_CASE_ENGINE_KEY)
            fields = (
                extension.get("fields")
                if isinstance(extension, dict)
                else None
            )
            timeline = fields.get("timeline") if isinstance(fields, dict) else None
            if not isinstance(timeline, list) or not timeline:
                skipped += 1
                continue

            serialized = json.dumps(
                timeline,
                sort_keys=True,
                ensure_ascii=False,
                separators=(",", ":"),
                default=str,
            )
            fingerprint = sha256(serialized.encode("utf-8")).hexdigest()
            marker = case_metadata.get(_TIMELINE_IMPORT_KEY, {})
            if marker.get("source_fingerprint") == fingerprint:
                skipped += 1
                continue

            for index, item in enumerate(timeline):
                if not isinstance(item, dict):
                    raise ValueError(
                        f"Case {case.id} has an invalid timeline entry "
                        f"at index {index}."
                    )

                source_record_id = item.get("event_id") or item.get("id")
                record_id = case_timeline_record_id(
                    case.id,
                    (
                        str(source_record_id)
                        if source_record_id is not None
                        else None
                    ),
                    index,
                )
                if session.get(CaseTimelineEntry, record_id) is not None:
                    continue

                security_event_id = item.get("security_event_id")
                alert_id = item.get("alert_id")
                evidence_id = item.get("evidence_record_id")
                event = (
                    session.get(SecurityEvent, str(security_event_id))
                    if security_event_id
                    else None
                )
                alert = (
                    session.get(SecurityAlert, str(alert_id))
                    if alert_id
                    else None
                )
                evidence = (
                    session.get(CaseEvidenceRecord, str(evidence_id))
                    if evidence_id
                    else None
                )
                session.add(
                    CaseTimelineEntry(
                        id=record_id,
                        case_id=case.id,
                        event_id=(
                            event.id
                            if event is not None
                            and event.case_id in (None, case.id)
                            else None
                        ),
                        alert_id=(
                            alert.id
                            if alert is not None
                            and alert.case_id in (None, case.id)
                            else None
                        ),
                        evidence_id=(
                            evidence.id
                            if evidence is not None
                            and evidence.case_id == case.id
                            else None
                        ),
                        source_record_id=(
                            str(source_record_id)[:200]
                            if source_record_id is not None
                            else None
                        ),
                        original_timestamp=(
                            str(item["timestamp"])[:80]
                            if item.get("timestamp") is not None
                            else None
                        ),
                        recorded_at=_now(),
                        activity_type=(
                            str(
                                item.get("activity_type")
                                or item.get("event")
                            )[:100]
                            if item.get("activity_type")
                            or item.get("event")
                            else None
                        ),
                        description=(
                            str(item.get("description") or item.get("event"))
                            if item.get("description") or item.get("event")
                            else None
                        ),
                        provenance={
                            "origin": "legacy_case_timeline",
                            "actor": item.get("actor"),
                            "details": deepcopy(item.get("details") or {}),
                            "event_hash": item.get("event_hash"),
                            "previous_hash": item.get("previous_hash"),
                        },
                    )
                )

            case_metadata[_TIMELINE_IMPORT_KEY] = {
                "source_fingerprint": fingerprint,
                "record_count": len(timeline),
            }
            case.case_metadata = case_metadata
            migrated += 1

    return {"migrated": migrated, "skipped": skipped}


def migrate_case_relationship_timeline(
    session_factory: sessionmaker | None = None,
) -> dict[str, int]:
    """Create timeline entries only for explicit event/alert case links."""

    if session_factory is None:
        from ..database import SessionLocal

        session_factory = SessionLocal

    migrated = 0
    skipped = 0
    with session_factory.begin() as session:
        events = session.scalars(
            select(SecurityEvent).where(SecurityEvent.case_id.is_not(None))
        ).all()
        for event in events:
            if session.get(InvestigationCase, event.case_id) is None:
                skipped += 1
                continue
            record_id = case_timeline_record_id(
                event.case_id,
                f"security_event:{event.id}",
            )
            timeline_entry = session.get(CaseTimelineEntry, record_id)
            if timeline_entry is None:
                timeline_entry = CaseTimelineEntry(
                    id=record_id,
                    case_id=event.case_id,
                )
                session.add(timeline_entry)
                migrated += 1
            else:
                skipped += 1

            timestamp_provenance = (
                (event.source_metadata or {}).get(
                    "timestamp_provenance",
                    {},
                )
            )
            legacy_timestamp = (
                timestamp_provenance.get("event_time_source")
                == "legacy timestamp column"
            )
            original_timestamp = (
                event.source_timestamp
                if event.source_timestamp is not None
                else event.timestamp
                if legacy_timestamp
                else None
            )
            timeline_entry.event_id = event.id
            timeline_entry.source_record_id = event.id
            timeline_entry.original_timestamp = (
                original_timestamp.isoformat()
                if original_timestamp is not None
                else None
            )
            timeline_entry.recorded_at = (
                event.ingested_at or event.timestamp or _now()
            )
            timeline_entry.activity_type = "security_event"
            timeline_entry.description = event.description or event.event_type
            timeline_entry.provenance = {
                "origin": "security_event",
                "source": event.source,
                "source_metadata": event.source_metadata or {},
                "timestamp_source": (
                    "source_timestamp"
                    if event.source_timestamp is not None
                    else "legacy_timestamp_column"
                    if legacy_timestamp
                    else None
                ),
            }

        alerts = session.scalars(
            select(SecurityAlert).where(SecurityAlert.case_id.is_not(None))
        ).all()
        for alert in alerts:
            if session.get(InvestigationCase, alert.case_id) is None:
                skipped += 1
                continue
            record_id = case_timeline_record_id(
                alert.case_id,
                f"security_alert:{alert.id}",
            )
            if session.get(CaseTimelineEntry, record_id) is not None:
                skipped += 1
                continue
            session.add(
                CaseTimelineEntry(
                    id=record_id,
                    case_id=alert.case_id,
                    event_id=(
                        alert.event_id
                        if alert.event_id
                        and session.get(SecurityEvent, alert.event_id)
                        else None
                    ),
                    alert_id=alert.id,
                    source_record_id=alert.id,
                    original_timestamp=(
                        alert.created_at.isoformat()
                        if alert.created_at is not None
                        else None
                    ),
                    recorded_at=alert.created_at or _now(),
                    activity_type="security_alert",
                    description=alert.title,
                    provenance={
                        "origin": "security_alert",
                        "rule_id": alert.rule_id,
                        "severity": alert.severity,
                    },
                )
            )
            migrated += 1

    return {"migrated": migrated, "skipped": skipped}
