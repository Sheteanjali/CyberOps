import io
import multiprocessing
import sqlite3
import sys
import contextlib
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend import database
from backend.case_engine import create_case
from backend.models.incident import (
    CaseEvidenceRecord,
    EvidenceCustodyRecord,
)
from backend.services import evidence_manager


def _multiprocess_append(database_url, evidence_id, index, queue):
    engine = create_engine(database_url, connect_args={"check_same_thread": False})
    database.engine = engine
    database.SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
    database.IS_SQLITE = True
    database._INITIALIZED = False
    database.init_db()
    try:
        record = evidence_manager.add_handling_record(
            evidence_id,
            "handled",
            f"Independent process record {index}",
            f"process-{index}",
        )
        queue.put({
            "ok": True,
            "sequence_number": record["sequence_number"],
            "record_hash": record["record_hash"],
            "previous_record_hash": record["previous_record_hash"],
        })
    except Exception as exc:
        queue.put({
            "ok": False,
            "error": f"{type(exc).__name__}: {exc}",
        })
    finally:
        engine.dispose()


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'phase53.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(
        database,
        "SessionLocal",
        sessionmaker(bind=engine, expire_on_commit=False),
    )
    monkeypatch.setattr(database, "IS_SQLITE", True)
    monkeypatch.setattr(database, "_INITIALIZED", False)
    monkeypatch.setattr(
        evidence_manager,
        "EVIDENCE_ROOT",
        tmp_path / "evidence",
    )
    database.init_db()
    try:
        yield tmp_path, engine
    finally:
        engine.dispose()


def test_multi_process_custody_appends(isolated):
    tmp_path, engine = isolated
    case = create_case("example.test", title="Process custody")
    evidence = evidence_manager.register_reference(
        case_id=case["case_id"],
        evidence_name="Process evidence",
        evidence_type="log_reference",
        description="Independent process test",
        source="test",
    )

    database_url = f"sqlite:///{(tmp_path / 'phase53.db').as_posix()}"
    queue = multiprocessing.Queue()
    processes = [
        multiprocessing.Process(
            target=_multiprocess_append,
            args=(database_url, evidence["id"], index, queue),
        )
        for index in range(12)
    ]
    for process in processes:
        process.start()
    results = [queue.get(timeout=20) for _ in processes]
    for process in processes:
        process.join(timeout=20)
        assert process.exitcode == 0

    assert all(result["ok"] for result in results), results
    sequences = sorted(
        result["sequence_number"]
        for result in results
    )
    assert sequences == list(range(2, 14)), sequences

    with database.SessionLocal() as db:
        persisted = db.get(CaseEvidenceRecord, evidence["id"])
        records = (
            db.query(EvidenceCustodyRecord)
            .filter_by(evidence_id=evidence["id"])
            .order_by(EvidenceCustodyRecord.sequence_number)
            .all()
        )
        assert len(records) == 13
        assert persisted.custody_count == 13
        assert persisted.custody_head_hash == records[-1].record_hash

    verification = evidence_manager.verify_custody_chain(evidence["id"])
    assert verification["valid"] is True, verification


def test_publish_failure_is_unavailable_and_clean(isolated, monkeypatch):
    tmp_path, engine = isolated
    case = create_case("example.test", title="Publish failure")

    class Upload:
        filename = "publish.txt"
        content_type = "text/plain"
        file = io.BytesIO(b"publish failure content")

    def fail_replace(source, destination):
        raise OSError("forced publish rename failure")

    monkeypatch.setattr(evidence_manager.os, "replace", fail_replace)
    evidence = evidence_manager.register_file(
        case_id=case["case_id"],
        upload=Upload(),
        evidence_name="Publish failure",
        evidence_type="log",
        description="Forced publish failure",
        source="test",
    )

    assert evidence["integrity_status"] == "unavailable"
    assert evidence["publication_status"] == "incomplete"
    assert evidence["sha256"]
    assert not list(evidence_manager.EVIDENCE_ROOT.glob(".tmp-*"))

    custody = evidence_manager.custody_history(evidence["id"])
    assert any(
        item["activity_type"] == "publication_failed"
        for item in custody
    )
    assert evidence_manager.verify_integrity(
        evidence["id"],
        "test",
    )["integrity_status"] == "unavailable"


def test_commit_failure_rolls_back_database_and_staged_file(
    isolated,
    monkeypatch,
):
    tmp_path, engine = isolated
    case = create_case("example.test", title="Commit failure")
    before_count = sqlite3.connect(
        str(tmp_path / "phase53.db")
    ).execute(
        "select count(*) from case_evidence"
    ).fetchone()[0]

    class Upload:
        filename = "commit.txt"
        content_type = "text/plain"
        file = io.BytesIO(b"commit rollback content")

    original_commit = evidence_manager.db_session

    def fail_commit(self):
        self.rollback()
        raise RuntimeError("forced database commit failure")

    monkeypatch.setattr(
        __import__("sqlalchemy.orm.session", fromlist=["Session"]).Session,
        "commit",
        fail_commit,
    )
    try:
        evidence_manager.register_file(
            case_id=case["case_id"],
            upload=Upload(),
            evidence_name="Commit failure",
            evidence_type="log",
            description="Forced commit failure",
            source="test",
        )
    except Exception:
        pass

    evidence_manager.EVIDENCE_ROOT.mkdir(parents=True, exist_ok=True)
    assert not list(evidence_manager.EVIDENCE_ROOT.glob(".tmp-*"))
    after_count = sqlite3.connect(
        str(tmp_path / "phase53.db")
    ).execute(
        "select count(*) from case_evidence"
    ).fetchone()[0]
    assert after_count == before_count


def test_restart_missing_and_modified_file(isolated):
    tmp_path, engine = isolated
    case = create_case("example.test", title="Restart evidence")

    class Upload:
        filename = "restart.txt"
        content_type = "text/plain"
        file = io.BytesIO(b"restart and integrity content")

    evidence = evidence_manager.register_file(
        case_id=case["case_id"],
        upload=Upload(),
        evidence_name="Restart evidence",
        evidence_type="log",
        description="Restart verification",
        source="test",
    )

    engine.dispose()
    reopened = create_engine(
        f"sqlite:///{(tmp_path / 'phase53.db').as_posix()}",
        connect_args={"check_same_thread": False},
    )
    database.engine = reopened
    database.SessionLocal = sessionmaker(
        bind=reopened,
        expire_on_commit=False,
    )
    database._INITIALIZED = False
    evidence_manager.EVIDENCE_ROOT = tmp_path / "evidence"

    verified = evidence_manager.verify_integrity(
        evidence["id"],
        "restart-test",
    )
    assert verified["integrity_status"] == "verified"

    custody = evidence_manager.verify_custody_chain(evidence["id"])
    assert custody["valid"] is True
    assert custody["record_count"] >= 1

    storage = evidence_manager.EVIDENCE_ROOT / (
        evidence["sha256"] + ".txt"
    )
    storage.unlink()
    missing = evidence_manager.verify_integrity(evidence["id"], "restart-test")
    assert missing["integrity_status"] == "unavailable"

    storage.write_bytes(b"modified after restart")
    modified = evidence_manager.verify_integrity(evidence["id"], "restart-test")
    assert modified["integrity_status"] == "integrity_mismatch"

    reopened.dispose()
