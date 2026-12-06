import io
from concurrent.futures import ThreadPoolExecutor
import multiprocessing
import sys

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


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'custody.db').as_posix()}",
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
        yield engine
    finally:
        engine.dispose()


def test_12_thread_custody_chain_is_valid(isolated):
    case = create_case("example.test", title="Concurrent custody")
    evidence = evidence_manager.register_reference(
        case_id=case["case_id"],
        evidence_name="Concurrent",
        evidence_type="log_reference",
        description="Concurrent custody test",
        source="test",
    )

    def append(index):
        return evidence_manager.add_handling_record(
            evidence["id"],
            "handled",
            f"Concurrent handling {index}",
            "test-label",
        )

    with ThreadPoolExecutor(max_workers=12) as pool:
        records = list(pool.map(append, range(12)))

    assert len(records) == 12
    verification = evidence_manager.verify_custody_chain(evidence["id"])
    assert verification["valid"] is True, verification
    assert verification["record_count"] == 13
    assert len({record["sequence_number"] for record in records}) == 12

    with database.SessionLocal() as db:
        persisted = db.get(
            CaseEvidenceRecord,
            evidence["id"],
        )
        assert persisted.custody_count == 13
        assert persisted.custody_head_hash


def test_final_middle_and_entire_chain_deletion(isolated):
    case = create_case("example.test", title="Deletion custody")
    evidence = evidence_manager.register_reference(
        case_id=case["case_id"],
        evidence_name="Deletion",
        evidence_type="log_reference",
        description="Deletion test",
        source="test",
    )
    for index in range(3):
        evidence_manager.add_handling_record(
            evidence["id"],
            "handled",
            f"Record {index}",
            "test-label",
        )

    with database.SessionLocal() as db:
        records = (
            db.query(EvidenceCustodyRecord)
            .filter_by(evidence_id=evidence["id"])
            .order_by(
                EvidenceCustodyRecord.sequence_number,
            )
            .all()
        )
        db.delete(records[1])
        db.commit()
    middle = evidence_manager.verify_custody_chain(evidence["id"])
    assert middle["valid"] is False

    with database.SessionLocal() as db:
        persisted = db.get(CaseEvidenceRecord, evidence["id"])
        assert persisted.custody_count >= 3

    with database.SessionLocal() as db:
        records = (
            db.query(EvidenceCustodyRecord)
            .filter_by(evidence_id=evidence["id"])
            .all()
        )
        for record in records:
            db.delete(record)
        db.commit()
    empty = evidence_manager.verify_custody_chain(evidence["id"])
    assert empty["valid"] is False
    assert any(
        "missing" in issue["reason"].lower()
        or "count mismatch" in issue["reason"].lower()
        for issue in empty["issues"]
    )


def test_last_record_deletion_detected(isolated):
    case = create_case("example.test", title="Final deletion")
    evidence = evidence_manager.register_reference(
        case_id=case["case_id"],
        evidence_name="Final",
        evidence_type="log_reference",
        description="Final deletion test",
        source="test",
    )
    for index in range(2):
        evidence_manager.add_handling_record(
            evidence["id"],
            "handled",
            f"Record {index}",
            "test-label",
        )
    with database.SessionLocal() as db:
        record = (
            db.query(EvidenceCustodyRecord)
            .filter_by(evidence_id=evidence["id"])
            .order_by(EvidenceCustodyRecord.sequence_number.desc())
            .first()
        )
        db.delete(record)
        db.commit()
    verification = evidence_manager.verify_custody_chain(evidence["id"])
    assert verification["valid"] is False
    assert verification["issues"]


def test_failed_custody_append_cleans_temporary_file(isolated, monkeypatch):
    case = create_case("example.test", title="Append failure")

    class Upload:
        filename = "test.txt"
        content_type = "text/plain"
        file = io.BytesIO(b"temporary upload content")

    def fail_append(*args, **kwargs):
        raise RuntimeError("forced custody append failure")

    monkeypatch.setattr(
        evidence_manager,
        "_append_custody",
        fail_append,
    )

    with pytest.raises(RuntimeError):
        evidence_manager.register_file(
            case_id=case["case_id"],
            upload=Upload(),
            evidence_name="Test",
            evidence_type="log",
            description="Failure test",
            source="test",
        )

    evidence_manager.EVIDENCE_ROOT.mkdir(parents=True, exist_ok=True)
    assert not list(
        evidence_manager.EVIDENCE_ROOT.glob("*.txt")
    )
    assert not list(
        evidence_manager.EVIDENCE_ROOT.glob(".tmp-*")
    )


def test_blank_multipart_fields_are_rejected(isolated):
    case = create_case("example.test", title="Blank fields")

    class Upload:
        filename = "test.txt"
        content_type = "text/plain"
        file = io.BytesIO(b"test content")

    with pytest.raises(ValueError):
        evidence_manager.register_file(
            case_id=case["case_id"],
            upload=Upload(),
            evidence_name="   ",
            evidence_type="log",
            description="test",
            source="test",
        )
