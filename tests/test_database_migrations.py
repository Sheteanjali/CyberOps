import json
import sqlite3
from datetime import datetime

import pytest
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

import backend.database as database
from backend.case_engine import (
    _event,
    _fingerprint,
    _refresh,
    get_case,
    verify_case_integrity,
)
from backend.migrations.legacy_case_import import (
    migrate_case_json_timeline,
    migrate_case_json_evidence,
    migrate_case_relationship_timeline,
    migrate_legacy_event_timestamps,
    migrate_legacy_cases,
)
from backend.models.advanced import DataMigrationRun
from backend.models.event import SecurityEvent
from backend.models.incident import (
    CaseEvidenceRecord,
    CaseTimelineEntry,
    InvestigationCase,
    SecurityAlert,
)


def test_sqlite_migration_adds_timestamp_columns_without_losing_rows(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "migration.db"
    engine = create_engine(
        f"sqlite:///{database_path.as_posix()}"
    )
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE twin_sessions "
                "(id TEXT PRIMARY KEY, name TEXT NOT NULL)"
            )
        )
        connection.execute(
            text(
                "INSERT INTO twin_sessions (id, name) "
                "VALUES ('session-1', 'Existing session')"
            )
        )

    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "IS_SQLITE", True)

    result = database.migrate_sqlite_schema()

    with engine.connect() as connection:
        row = connection.execute(
            text(
                "SELECT id, name, updated_at, version_id "
                "FROM twin_sessions"
            )
        ).one()

    engine.dispose()

    assert result["migrated_columns"] == [
        "twin_sessions.updated_at",
        "twin_sessions.version_id",
    ]
    assert row.id == "session-1"
    assert row.name == "Existing session"
    assert row.updated_at != "1970-01-01 00:00:00"
    assert row.version_id == 1


def test_sqlite_migration_adds_alert_triage_columns_idempotently(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "alert-migration.db"
    engine = create_engine(f"sqlite:///{database_path.as_posix()}")
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE security_alerts "
            "(id TEXT PRIMARY KEY, status TEXT NOT NULL DEFAULT 'new')"
        ))
        connection.execute(text(
            "INSERT INTO security_alerts (id, status) "
            "VALUES ('alert-existing', 'new')"
        ))

    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "IS_SQLITE", True)

    first = database.migrate_sqlite_schema()
    second = database.migrate_sqlite_schema()

    with engine.connect() as connection:
        row = connection.execute(text(
            "SELECT id, status, detection_source, triage_history "
            "FROM security_alerts WHERE id='alert-existing'"
        )).one()
        columns = {
            item["name"]
            for item in inspect(engine).get_columns("security_alerts")
        }

    engine.dispose()

    assert "security_alerts.detection_source" in first["migrated_columns"]
    assert "security_alerts.triage_history" in first["migrated_columns"]
    assert second["migrated_columns"] == []
    assert row.id == "alert-existing"
    assert row.status == "new"
    assert row.detection_source == "rule"
    assert row.triage_history == "[]"
    assert {
        "detection_source",
        "assigned_to",
        "acknowledged_at",
        "escalated_at",
        "resolved_at",
        "resolution_reason",
        "triage_history",
    }.issubset(columns)


def test_event_migration_preserves_existing_timestamp_and_adds_provenance(
    tmp_path,
    monkeypatch,
):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'event-migration.db').as_posix()}"
    )
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE security_events "
                "(id TEXT PRIMARY KEY, timestamp DATETIME NOT NULL)"
            )
        )
        connection.execute(
            text(
                "CREATE TABLE security_alerts "
                "(id TEXT PRIMARY KEY, event_id TEXT, case_id TEXT)"
            )
        )
        connection.execute(
            text(
                "CREATE TABLE investigation_cases "
                "(id TEXT PRIMARY KEY)"
            )
        )
        connection.execute(
            text(
                "INSERT INTO security_events (id, timestamp) "
                "VALUES ('event-1', '2026-02-03 04:05:06')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO security_events (id, timestamp) "
                "VALUES ('event-ambiguous', '2026-02-03 04:05:07'), "
                "('event-unlinked', '2026-02-03 04:05:08')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO investigation_cases (id) "
                "VALUES ('case-1'), ('case-2')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO security_alerts (id, event_id, case_id) "
                "VALUES ('alert-1', 'event-1', 'case-1'), "
                "('alert-2', 'event-ambiguous', 'case-1'), "
                "('alert-3', 'event-ambiguous', 'case-2')"
            )
        )

    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "IS_SQLITE", True)

    result = database.migrate_sqlite_schema()

    with engine.connect() as connection:
        row = connection.execute(
            text(
                "SELECT id, timestamp, case_id, source_timestamp, ingested_at, "
                "source_metadata FROM security_events ORDER BY id"
            )
        ).all()
    engine.dispose()

    assert result["migrated_columns"] == [
        "investigation_cases.case_type",
        "investigation_cases.legacy_source_id",
        "investigation_cases.evidence",
        "security_alerts.risk_score",
        "security_alerts.updated_at",
        "security_alerts.detection_source",
        "security_alerts.assigned_to",
        "security_alerts.acknowledged_at",
        "security_alerts.escalated_at",
        "security_alerts.resolved_at",
        "security_alerts.resolution_reason",
        "security_alerts.triage_history",
        "security_events.case_id",
        "security_events.source_timestamp",
        "security_events.ingested_at",
        "security_events.source_metadata",
    ]
    records = {record.id: record for record in row}
    assert records["event-1"].timestamp == "2026-02-03 04:05:06"
    assert records["event-1"].case_id == "case-1"
    assert records["event-ambiguous"].case_id is None
    assert records["event-unlinked"].case_id is None
    assert records["event-1"].source_timestamp == records["event-1"].timestamp
    assert records["event-1"].ingested_at != records["event-1"].timestamp
    timestamp_provenance = json.loads(
        records["event-1"].source_metadata
    )["timestamp_provenance"]
    assert timestamp_provenance["event_time_source"] == (
        "legacy timestamp column"
    )
    assert timestamp_provenance["recorded_time_source"] == (
        "schema migration time"
    )
    with engine.connect() as connection:
        foreign_keys = connection.execute(
            text("PRAGMA foreign_key_list('security_events')")
        ).all()
    assert any(
        row[2] == "investigation_cases"
        and row[3] == "case_id"
        and row[4] == "id"
        for row in foreign_keys
    )


def test_startup_adds_schema_without_changing_existing_siem_twin_or_audit_rows(
    tmp_path,
    monkeypatch,
):
    database_path = tmp_path / "existing-platform.db"
    legacy_path = tmp_path / "empty-legacy.sqlite3"
    engine = create_engine(
        f"sqlite:///{database_path.as_posix()}"
    )
    with engine.begin() as connection:
        connection.execute(text(
            "CREATE TABLE investigation_cases ("
            "id TEXT PRIMARY KEY, title TEXT NOT NULL, description TEXT, "
            "severity TEXT NOT NULL, status TEXT NOT NULL, source TEXT NOT NULL, "
            "assigned_to TEXT, created_at DATETIME NOT NULL, "
            "updated_at DATETIME NOT NULL, case_metadata JSON NOT NULL, "
            "evidence JSON NOT NULL)"
        ))
        connection.execute(text(
            "CREATE TABLE security_events ("
            "id TEXT PRIMARY KEY, timestamp DATETIME NOT NULL, "
            "source TEXT NOT NULL, event_type TEXT NOT NULL, "
            "severity TEXT NOT NULL, source_ip TEXT, destination_ip TEXT, "
            "username TEXT, hostname TEXT, description TEXT, "
            "raw_payload JSON NOT NULL, risk_score INTEGER NOT NULL)"
        ))
        connection.execute(text(
            "CREATE TABLE security_alerts ("
            "id TEXT PRIMARY KEY, event_id TEXT, case_id TEXT, "
            "rule_id TEXT NOT NULL, title TEXT NOT NULL, description TEXT, "
            "severity TEXT NOT NULL, status TEXT NOT NULL, "
            "confidence INTEGER NOT NULL, mitre_tactic TEXT, "
            "mitre_technique TEXT, created_at DATETIME NOT NULL, evidence JSON NOT NULL)"
        ))
        connection.execute(text(
            "CREATE TABLE twin_sessions ("
            "id TEXT PRIMARY KEY, name TEXT NOT NULL, state JSON NOT NULL, "
            "created_at DATETIME NOT NULL)"
        ))
        connection.execute(text(
            "CREATE TABLE advanced_audit_entries ("
            "id TEXT PRIMARY KEY, actor TEXT NOT NULL, action TEXT NOT NULL, "
            "details JSON NOT NULL, created_at DATETIME NOT NULL)"
        ))
        connection.execute(text(
            "CREATE TABLE evidence_links ("
            "id TEXT PRIMARY KEY, case_id TEXT NOT NULL, "
            "source_event_id TEXT NOT NULL, target_event_id TEXT NOT NULL, "
            "reason TEXT NOT NULL, confidence TEXT NOT NULL)"
        ))
        connection.execute(text(
            "INSERT INTO investigation_cases VALUES "
            "('case-existing', 'Existing case', NULL, 'high', 'open', "
            "'mini_siem', NULL, '2026-03-04 05:06:07', "
            "'2026-03-04 05:06:07', '{}', '{}')"
        ))
        connection.execute(text(
            "INSERT INTO security_events VALUES "
            "('event-existing', '2026-03-04 05:06:07', 'endpoint', "
            "'process_start', 'medium', NULL, NULL, NULL, NULL, "
            "'Existing event', '{}', 25)"
        ))
        connection.execute(text(
            "INSERT INTO security_alerts VALUES "
            "('alert-existing', 'event-existing', 'case-existing', "
            "'RULE-1', 'Existing alert', NULL, 'medium', 'new', 80, "
            "'Execution', 'T1059', '2026-03-04 05:06:07', '{}')"
        ))
        connection.execute(text(
            "INSERT INTO twin_sessions VALUES "
            "('twin-existing', 'Existing twin', '{}', "
            "'2026-03-04 05:06:07')"
        ))
        connection.execute(text(
            "INSERT INTO advanced_audit_entries VALUES "
            "('audit-existing', 'analyst', 'opened', '{}', "
            "'2026-03-04 05:06:07')"
        ))

    with sqlite3.connect(legacy_path) as connection:
        connection.execute(
            "CREATE TABLE cases "
            "(case_id TEXT PRIMARY KEY, updated_at TEXT NOT NULL, "
            "status TEXT NOT NULL, severity TEXT NOT NULL, payload TEXT NOT NULL)"
        )

    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(
        database,
        "DATABASE_URL",
        engine.url.render_as_string(hide_password=False),
    )
    monkeypatch.setattr(database, "IS_SQLITE", True)
    monkeypatch.setattr(database, "_INITIALIZED", False)
    monkeypatch.setenv("CYBERLAB_CASE_DB", str(legacy_path))

    database.init_db()

    with factory() as session:
        assert session.get(InvestigationCase, "case-existing") is not None
        assert session.get(SecurityEvent, "event-existing").timestamp == (
            datetime.fromisoformat("2026-03-04T05:06:07")
        )
        event = session.get(SecurityEvent, "event-existing")
        assert event.source_timestamp == event.timestamp
        assert event.ingested_at != event.timestamp
        assert event.source_metadata["timestamp_provenance"][
            "historical_ingested_at_known"
        ] is False
        alert = session.get(SecurityAlert, "alert-existing")
        assert alert.event_id == "event-existing"
        assert alert.case_id == "case-existing"
        assert session.get(
            database.Base.registry._class_registry["TwinSession"],
            "twin-existing",
        ).state == {}
        assert session.get(
            database.Base.registry._class_registry["AuditEntry"],
            "audit-existing",
        ).action == "opened"
        assert session.query(CaseTimelineEntry).count() == 2
        assert database.inspect_schema()["migration_required"] is False

    engine.dispose()


def test_legacy_case_import_is_idempotent_and_preserves_audit_data(
    tmp_path,
    monkeypatch,
):
    legacy_path = tmp_path / "legacy-cases.sqlite3"
    target_engine = create_engine(
        f"sqlite:///{(tmp_path / 'canonical.db').as_posix()}"
    )
    database.register_models()
    database.Base.metadata.create_all(target_engine)
    factory = sessionmaker(
        bind=target_engine,
        expire_on_commit=False,
    )

    legacy_evidence = {
        "evidence_id": "EVID-LEGACY-1",
        "timestamp": "2026-02-03T04:05:06+00:00",
        "source": "legacy-url-analysis",
        "finding": "Stored phishing analysis",
        "value": {"risk_score": 72},
        "severity": "High",
        "metadata": {"source_ref": "analysis-1"},
    }
    legacy_evidence["fingerprint"] = _fingerprint(legacy_evidence)
    case = {
        "case_id": "CASE-20260203-ABCDEF12",
        "title": "Imported phishing case",
        "case_type": "Phishing Investigation",
        "target": "https://example.test/login",
        "analyst": "analyst-1",
        "status": "AI Analysis",
        "severity": "High",
        "created_at": "2026-02-03T04:05:06+00:00",
        "updated_at": "2026-02-03T04:05:06+00:00",
        "closed_at": None,
        "metadata": {"source": "legacy"},
        "evidence": [legacy_evidence],
        "iocs": [],
        "notes": [],
        "timeline": [],
        "risk": {"risk_score": 72},
        "ml": {"phishing_probability": 0.9},
        "xai": None,
        "correlation": None,
        "relationship_graph": None,
        "report": None,
        "statistics": {},
        "evidence_fingerprint": None,
        "engine_version": "3.0.0",
    }
    _event(case, "Case created", {"source": "migration-test"})
    _refresh(case)
    raw_payload = json.dumps(
        case,
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )

    with sqlite3.connect(legacy_path) as connection:
        connection.execute(
            "CREATE TABLE cases "
            "(case_id TEXT PRIMARY KEY, updated_at TEXT NOT NULL, "
            "status TEXT NOT NULL, severity TEXT NOT NULL, payload TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO cases VALUES (?, ?, ?, ?, ?)",
            (
                case["case_id"],
                case["updated_at"],
                case["status"],
                case["severity"],
                raw_payload,
            ),
        )

    first = migrate_legacy_cases(legacy_path, factory)
    second = migrate_legacy_cases(legacy_path, factory)
    timeline_first = migrate_case_json_timeline(factory)
    timeline_second = migrate_case_json_timeline(factory)

    monkeypatch.setattr(database, "engine", target_engine)
    monkeypatch.setattr(database, "SessionLocal", factory)
    monkeypatch.setattr(database, "_INITIALIZED", True)
    imported = get_case(case["case_id"])
    integrity = verify_case_integrity(case["case_id"])

    with factory() as session:
        stored_case = session.get(InvestigationCase, case["case_id"])
        stored_evidence = session.query(CaseEvidenceRecord).filter_by(
            case_id=case["case_id"]
        ).one()
        assert stored_case.status == "analysis"
        assert stored_case.source == "phishing_analysis"
        assert stored_case.case_type == "Phishing Investigation"
        assert stored_case.legacy_source_id == case["case_id"]
        assert stored_evidence.source_record_id == "EVID-LEGACY-1"
        assert stored_evidence.original_timestamp == (
            "2026-02-03T04:05:06+00:00"
        )
        assert stored_evidence.provenance == {
            "source_ref": "analysis-1"
        }
        assert stored_evidence.observed_at is not None
        assert stored_evidence.integrity_metadata[
            "verification_status"
        ] == "not_verified"
        timeline_records = session.query(CaseTimelineEntry).filter_by(
            case_id=case["case_id"]
        ).all()
        assert len(timeline_records) == 1
        assert timeline_records[0].source_record_id == (
            case["timeline"][0]["event_id"]
        )
        runs = session.query(DataMigrationRun).order_by(
            DataMigrationRun.started_at
        ).all()
        assert [run.status for run in runs] == ["complete", "complete"]
        assert [run.migrated_count for run in runs] == [1, 0]

    with sqlite3.connect(legacy_path) as connection:
        original_payload = connection.execute(
            "SELECT payload FROM cases WHERE case_id=?",
            (case["case_id"],),
        ).fetchone()[0]

    target_engine.dispose()

    assert first["migrated"] == 1
    assert second["skipped"] == 1
    assert timeline_first == {"migrated": 1, "skipped": 0}
    assert timeline_second == {"migrated": 0, "skipped": 1}
    assert imported["case_id"] == case["case_id"]
    assert imported["evidence"] == case["evidence"]
    assert imported["timeline"] == case["timeline"]
    assert integrity["valid"] is True
    assert original_payload == raw_payload


def test_legacy_import_failure_rolls_back_cases_and_records_failure(
    tmp_path,
):
    legacy_path = tmp_path / "legacy-failure.sqlite3"
    target_engine = create_engine(
        f"sqlite:///{(tmp_path / 'canonical-failure.db').as_posix()}"
    )
    database.register_models()
    database.Base.metadata.create_all(target_engine)
    factory = sessionmaker(bind=target_engine, expire_on_commit=False)

    valid_case = {
        "case_id": "CASE-ROLLBACK-1",
        "title": "Must roll back",
        "status": "New",
        "severity": "Low",
        "evidence": [],
        "timeline": [],
    }
    with sqlite3.connect(legacy_path) as connection:
        connection.execute(
            "CREATE TABLE cases "
            "(case_id TEXT PRIMARY KEY, updated_at TEXT NOT NULL, "
            "status TEXT NOT NULL, severity TEXT NOT NULL, payload TEXT NOT NULL)"
        )
        connection.executemany(
            "INSERT INTO cases VALUES (?, ?, ?, ?, ?)",
            [
                (
                    valid_case["case_id"],
                    "",
                    "New",
                    "Low",
                    json.dumps(valid_case),
                ),
                (
                    "CASE-INVALID-2",
                    "",
                    "New",
                    "Low",
                    "{invalid-json",
                ),
            ],
        )

    with pytest.raises(ValueError, match="invalid JSON"):
        migrate_legacy_cases(legacy_path, factory)

    with factory() as session:
        assert session.query(InvestigationCase).count() == 0
        run = session.query(DataMigrationRun).one()
        assert run.status == "failed"
        assert run.failed_count == 1
        assert "invalid JSON" in run.error_message

    with sqlite3.connect(legacy_path.as_uri() + "?mode=ro", uri=True) as source:
        assert source.execute("SELECT COUNT(*) FROM cases").fetchone()[0] == 2
        assert source.execute("PRAGMA integrity_check").fetchone()[0] == "ok"

    target_engine.dispose()


def test_legacy_event_timestamp_semantics_migration_is_idempotent(
    tmp_path,
):
    database.register_models()
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'event-time-semantics.db').as_posix()}"
    )
    database.Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    legacy_timestamp = datetime.fromisoformat("2026-03-04T05:06:07")

    with factory.begin() as session:
        session.add(
            SecurityEvent(
                id="event-legacy-time",
                timestamp=legacy_timestamp,
                source_timestamp=None,
                ingested_at=legacy_timestamp,
                case_id=None,
                source="legacy",
                source_metadata={},
                event_type="process_start",
                severity="low",
                raw_payload={},
            )
        )

    first = migrate_legacy_event_timestamps(factory)
    second = migrate_legacy_event_timestamps(factory)

    with factory() as session:
        event = session.get(SecurityEvent, "event-legacy-time")
        runs = session.query(DataMigrationRun).filter_by(
            migration_name="legacy_event_timestamp_semantics"
        ).all()
        assert event.source_timestamp == legacy_timestamp
        assert event.ingested_at != legacy_timestamp
        assert event.source_metadata["timestamp_provenance"][
            "historical_ingested_at_known"
        ] is False
        assert len(runs) == 1
        assert runs[0].status == "complete"
        assert runs[0].migrated_count == 1

    assert first == {
        "migrated": 1,
        "skipped": 0,
        "status": "complete",
    }
    assert second == {
        "migrated": 0,
        "skipped": 0,
        "status": "already_applied",
    }
    engine.dispose()


def test_missing_legacy_timestamps_remain_unset_as_source_timestamps(
    tmp_path,
):
    legacy_path = tmp_path / "legacy-missing-times.sqlite3"
    target_engine = create_engine(
        f"sqlite:///{(tmp_path / 'canonical-missing-times.db').as_posix()}"
    )
    database.register_models()
    database.Base.metadata.create_all(target_engine)
    factory = sessionmaker(bind=target_engine, expire_on_commit=False)
    payload = {
        "case_id": "CASE-MISSING-TIMES",
        "title": "Unknown source times",
        "status": "New",
        "severity": "Info",
        "evidence": [{
            "evidence_id": "EVID-NO-TIME",
            "source": "legacy-source",
            "finding": "Timestamp omitted by source",
        }],
        "timeline": [{
            "event_id": "EVT-NO-TIME",
            "event": "Legacy activity",
        }],
    }
    with sqlite3.connect(legacy_path) as connection:
        connection.execute(
            "CREATE TABLE cases "
            "(case_id TEXT PRIMARY KEY, updated_at TEXT NOT NULL, "
            "status TEXT NOT NULL, severity TEXT NOT NULL, payload TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO cases VALUES (?, ?, ?, ?, ?)",
            (
                payload["case_id"],
                "",
                "New",
                "Info",
                json.dumps(payload),
            ),
        )

    migrate_legacy_cases(legacy_path, factory)
    migrate_case_json_timeline(factory)

    with factory() as session:
        case = session.get(InvestigationCase, payload["case_id"])
        evidence = session.query(CaseEvidenceRecord).filter_by(
            case_id=payload["case_id"]
        ).one()
        timeline = session.query(CaseTimelineEntry).filter_by(
            case_id=payload["case_id"]
        ).one()
        assert case.created_at is not None
        assert case.updated_at is not None
        marker = case.case_metadata["legacy_migration"]
        assert marker["source_created_at"] is None
        assert marker["source_updated_at"] is None
        assert evidence.original_timestamp is None
        assert evidence.observed_at is not None
        assert evidence.provenance["timestamp_provenance"] == (
            "source_timestamp_missing_or_invalid"
        )
        assert timeline.original_timestamp is None
        assert timeline.recorded_at is not None

    target_engine.dispose()


def test_case_json_evidence_import_is_idempotent_and_non_destructive(
    tmp_path,
):
    database.register_models()
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'case-evidence.db').as_posix()}"
    )
    database.Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    legacy_evidence = {
        "items": [{
            "evidence_id": "SIEM-EVIDENCE-1",
            "timestamp": "2026-02-03T04:05:06+00:00",
            "source": "legacy-case-column",
            "finding": "Existing persisted evidence",
            "value": {"event_id": "event-legacy"},
            "metadata": {"origin": "old-schema"},
        }]
    }

    with factory.begin() as session:
        session.add(
            InvestigationCase(
                id="case-json-evidence",
                title="Existing case",
                case_metadata={},
                evidence=legacy_evidence,
            )
        )

    first = migrate_case_json_evidence(factory)
    second = migrate_case_json_evidence(factory)

    with factory() as session:
        case = session.get(InvestigationCase, "case-json-evidence")
        records = session.query(CaseEvidenceRecord).filter_by(
            case_id="case-json-evidence"
        ).all()
        assert case.evidence == legacy_evidence
        assert len(records) == 1
        assert records[0].value == {
            "event_id": "event-legacy"
        }
        assert records[0].source_record_id == "SIEM-EVIDENCE-1"
        assert records[0].provenance == {"origin": "old-schema"}

    engine.dispose()

    assert first == {"migrated": 1, "skipped": 0}
    assert second == {"migrated": 0, "skipped": 1}


def test_normalized_timeline_links_only_explicit_case_records_and_is_idempotent(
    tmp_path,
):
    database.register_models()
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'timeline-links.db').as_posix()}"
    )
    database.Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    event_time = datetime.fromisoformat("2026-03-04T05:06:07+00:00")
    case_id = "CASE-TIMELINE-LINKS"
    legacy_timeline = [{
        "event_id": "EVT-LEGACY-1",
        "timestamp": "2026-03-04T05:06:07+00:00",
        "event": "Imported activity",
        "security_event_id": "event-1",
        "alert_id": "alert-1",
        "evidence_record_id": "evidence-1",
    }]
    with factory.begin() as session:
        session.add(
            InvestigationCase(
                id=case_id,
                title="Timeline relationships",
                case_metadata={
                    "_case_engine": {
                        "fields": {"timeline": legacy_timeline}
                    }
                },
                evidence={},
            )
        )
        session.add(
            SecurityEvent(
                id="event-1",
                timestamp=event_time,
                source_timestamp=None,
                ingested_at=event_time,
                case_id=case_id,
                source="endpoint",
                source_metadata={"record_id": "source-event-1"},
                event_type="process_start",
                severity="low",
                raw_payload={},
            )
        )
        session.add(
            SecurityAlert(
                id="alert-1",
                event_id="event-1",
                case_id=case_id,
                rule_id="rule-1",
                title="Suspicious process",
                severity="medium",
                status="new",
                confidence=80,
                risk_score=50,
                evidence={},
            )
        )
        session.add(
            CaseEvidenceRecord(
                id="evidence-1",
                case_id=case_id,
                evidence_type="test",
                source="endpoint",
                original_timestamp=None,
                observed_at=event_time,
                finding="Observed process",
                value={"process": "example.exe"},
                severity="low",
                provenance={},
                source_event_id="event-1",
                source_alert_id="alert-1",
                integrity_metadata={},
            )
        )

    first_json = migrate_case_json_timeline(factory)
    second_json = migrate_case_json_timeline(factory)
    first_links = migrate_case_relationship_timeline(factory)
    second_links = migrate_case_relationship_timeline(factory)

    with factory() as session:
        imported = session.query(CaseTimelineEntry).filter_by(
            source_record_id="EVT-LEGACY-1"
        ).one()
        event_entry = session.query(CaseTimelineEntry).filter_by(
            source_record_id="event-1"
        ).one()
        alert_entry = session.query(CaseTimelineEntry).filter_by(
            source_record_id="alert-1"
        ).one()
        evidence = session.get(CaseEvidenceRecord, "evidence-1")
        assert imported.event_id == "event-1"
        assert imported.alert_id == "alert-1"
        assert imported.evidence_id == "evidence-1"
        assert imported.original_timestamp == (
            "2026-03-04T05:06:07+00:00"
        )
        assert imported.recorded_at is not None
        assert event_entry.original_timestamp is None
        assert event_entry.recorded_at is not None
        assert alert_entry.alert_id == "alert-1"
        assert alert_entry.event_id == "event-1"
        assert evidence.source_event_id == "event-1"
        assert evidence.source_alert_id == "alert-1"
        assert session.query(CaseTimelineEntry).count() == 3

    assert first_json == {"migrated": 1, "skipped": 0}
    assert second_json == {"migrated": 0, "skipped": 1}
    assert first_links == {"migrated": 2, "skipped": 0}
    assert second_links == {"migrated": 0, "skipped": 2}
    engine.dispose()


def test_sqlite_schema_failure_preserves_existing_records_and_integrity(
    tmp_path,
    monkeypatch,
):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'schema-failure.db').as_posix()}"
    )
    with engine.begin() as connection:
        connection.execute(
            text(
                "CREATE TABLE security_events "
                "(id TEXT PRIMARY KEY, timestamp DATETIME NOT NULL)"
            )
        )
        connection.execute(
            text(
                "CREATE TABLE security_alerts "
                "(id TEXT PRIMARY KEY, event_id TEXT, case_id TEXT)"
            )
        )
        connection.execute(
            text("CREATE TABLE investigation_cases (id TEXT PRIMARY KEY)")
        )
        connection.execute(
            text("INSERT INTO investigation_cases VALUES ('case-1')")
        )
        connection.execute(
            text(
                "INSERT INTO security_events VALUES "
                "('event-1', '2026-03-04 05:06:07')"
            )
        )
        connection.execute(
            text(
                "INSERT INTO security_alerts VALUES "
                "('alert-1', 'event-1', 'case-1')"
            )
        )
        connection.execute(
            text(
                "CREATE TRIGGER reject_event_update "
                "BEFORE UPDATE ON security_events "
                "BEGIN SELECT RAISE(ABORT, 'forced migration failure'); END"
            )
        )

    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(database, "IS_SQLITE", True)

    with pytest.raises(SQLAlchemyError, match="forced migration failure"):
        database.migrate_sqlite_schema()

    with engine.connect() as connection:
        assert connection.execute(
            text("SELECT id, timestamp FROM security_events")
        ).one() == ("event-1", "2026-03-04 05:06:07")
        assert connection.execute(
            text("SELECT id, event_id, case_id FROM security_alerts")
        ).one() == ("alert-1", "event-1", "case-1")
        assert connection.execute(
            text("PRAGMA integrity_check")
        ).scalar_one() == "ok"

    engine.dispose()


def test_database_initialization_runs_legacy_case_import(
    tmp_path,
    monkeypatch,
):
    legacy_path = tmp_path / "legacy-startup.sqlite3"
    payload = {
        "case_id": "CASE-20260203-STARTUP01",
        "title": "Startup migration case",
        "case_type": "Phishing Investigation",
        "target": "https://example.test/",
        "status": "New",
        "severity": "Info",
        "created_at": "2026-02-03T04:05:06+00:00",
        "updated_at": "2026-02-03T04:05:06+00:00",
        "evidence": [],
        "timeline": [],
    }
    with sqlite3.connect(legacy_path) as connection:
        connection.execute(
            "CREATE TABLE cases "
            "(case_id TEXT PRIMARY KEY, updated_at TEXT NOT NULL, "
            "status TEXT NOT NULL, severity TEXT NOT NULL, payload TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO cases VALUES (?, ?, ?, ?, ?)",
            (
                payload["case_id"],
                payload["updated_at"],
                payload["status"],
                payload["severity"],
                json.dumps(payload),
            ),
        )

    target_engine = create_engine(
        f"sqlite:///{(tmp_path / 'startup-target.db').as_posix()}"
    )
    target_factory = sessionmaker(
        bind=target_engine,
        expire_on_commit=False,
    )
    monkeypatch.setattr(database, "engine", target_engine)
    monkeypatch.setattr(database, "SessionLocal", target_factory)
    monkeypatch.setattr(
        database,
        "DATABASE_URL",
        target_engine.url.render_as_string(hide_password=False),
    )
    monkeypatch.setattr(database, "IS_SQLITE", True)
    monkeypatch.setattr(database, "_INITIALIZED", False)
    monkeypatch.setenv("CYBERLAB_CASE_DB", str(legacy_path))

    database.init_db()

    with target_factory() as session:
        imported = session.get(
            InvestigationCase,
            payload["case_id"],
        )
        assert imported is not None
        assert imported.title == payload["title"]
        assert imported.case_metadata["legacy_migration"][
            "source_fingerprint"
        ]

    target_engine.dispose()
