from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend import database, main
from backend.case_engine import create_case
from backend.models.incident import (
    CaseEvidenceRecord,
    EvidenceCustodyRecord,
)
from backend.services import evidence_manager


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'phase5.db').as_posix()}",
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
    database.init_db()

    original_root = evidence_manager.EVIDENCE_ROOT
    monkeypatch.setattr(
        evidence_manager,
        "EVIDENCE_ROOT",
        tmp_path / "evidence-storage",
    )
    try:
        yield engine
    finally:
        evidence_manager.EVIDENCE_ROOT = original_root
        engine.dispose()


@pytest.fixture
def client(isolated_database):
    return TestClient(main.app)


def test_register_reference_evidence_and_invalid_case(client):
    case = create_case("https://example.test/login", title="Evidence case")
    response = client.post(
        f"/api/cases/{case['case_id']}/evidence/reference",
        json={
            "name": "Network IOC reference",
            "evidence_type": "siem_event_reference",
            "description": "Reference to a recorded SIEM event",
            "source": "cyberlab_siem",
            "collection_method": "database reference",
            "collector_label": "Analyst One",
            "collected_at": None,
            "actor_label": "Analyst One",
        },
    )
    assert response.status_code == 200, response.text
    evidence = response.json()
    assert evidence["case_id"] == case["case_id"]
    assert evidence["integrity_status"] == "unavailable"
    assert evidence["evidence_status"] == "Registered"
    assert evidence["collected_at"] is None

    invalid = client.post(
        "/api/cases/NO-SUCH-CASE/evidence/reference",
        json={
            "name": "Invalid",
            "evidence_type": "log",
            "description": "Invalid case",
            "source": "test",
        },
    )
    assert invalid.status_code == 404


def test_upload_calculates_sha256_and_verifies(client):
    case = create_case("192.0.2.10", title="Uploaded evidence case")
    content = b"sample defensive log\nlogin=analyst\n"
    response = client.post(
        f"/api/cases/{case['case_id']}/evidence/upload",
        data={
            "name": "login.log",
            "evidence_type": "log",
            "description": "Captured login log",
            "source": "endpoint",
            "collection_method": "exported by analyst",
            "collector_label": "Analyst One",
            "collected_at": "2026-12-01T10:00:00+05:30",
            "actor_label": "Analyst One",
        },
        files={
            "file": (
                "login.log",
                content,
                "text/plain",
            )
        },
    )
    assert response.status_code == 200, response.text
    evidence = response.json()
    assert evidence["sha256"]
    assert len(evidence["sha256"]) == 64
    assert evidence["original_filename"] == "login.log"
    assert evidence["integrity_status"] == "not_verified"

    verified = client.post(
        f"/api/evidence/{evidence['id']}/verify",
        params={"actor_label": "Analyst One"},
    )
    assert verified.status_code == 200
    assert verified.json()["integrity_status"] == "verified"
    assert verified.json()["evidence_status"] == "Verified"

    custody = client.get(
        f"/api/evidence/{evidence['id']}/custody"
    )
    assert custody.status_code == 200
    assert any(
        item["activity_type"] == "registered"
        for item in custody.json()["custody"]
    )
    assert any(
        item["activity_type"] == "integrity_verified"
        for item in custody.json()["custody"]
    )

    custody_verification = client.post(
        f"/api/evidence/{evidence['id']}/custody/verify"
    )
    assert custody_verification.status_code == 200
    assert custody_verification.json()["valid"] is True, (
        custody_verification.json()
    )


def test_upload_rejects_executable_and_oversize(client):
    case = create_case("example.test", title="Validation case")

    executable = client.post(
        f"/api/cases/{case['case_id']}/evidence/upload",
        data={
            "name": "bad.exe",
            "evidence_type": "file",
            "description": "Executable upload",
            "source": "test",
        },
        files={"file": ("bad.exe", b"MZ", "application/octet-stream")},
    )
    assert executable.status_code == 400

    oversize = client.post(
        f"/api/cases/{case['case_id']}/evidence/upload",
        data={
            "name": "large.txt",
            "evidence_type": "log",
            "description": "Oversized upload",
            "source": "test",
        },
        files={
            "file": (
                "large.txt",
                b"A" * (evidence_manager.MAX_EVIDENCE_BYTES + 1),
                "text/plain",
            )
        },
    )
    assert oversize.status_code == 400
    assert "exceeds" in oversize.json()["detail"]


def test_integrity_mismatch_and_custody_tamper_detection(
    client,
    isolated_database,
):
    case = create_case("example.test", title="Mismatch case")
    content = b"original evidence content"
    response = client.post(
        f"/api/cases/{case['case_id']}/evidence/upload",
        data={
            "name": "artifact.txt",
            "evidence_type": "file",
            "description": "Integrity mismatch test",
            "source": "test",
        },
        files={"file": ("artifact.txt", content, "text/plain")},
    )
    evidence = response.json()

    verified = client.post(
        f"/api/evidence/{evidence['id']}/verify"
    )
    assert verified.json()["integrity_status"] == "verified"

    storage = evidence_manager.EVIDENCE_ROOT / (
        evidence["sha256"] + ".txt"
    )
    storage.write_bytes(b"tampered evidence content")

    mismatch = client.post(
        f"/api/evidence/{evidence['id']}/verify"
    )
    assert mismatch.json()["integrity_status"] == "integrity_mismatch"
    assert mismatch.json()["evidence_status"] == "Integrity Issue"

    with database.SessionLocal() as db:
        records = db.query(EvidenceCustodyRecord).filter_by(
            evidence_id=evidence["id"]
        ).order_by(
            EvidenceCustodyRecord.recorded_at,
            EvidenceCustodyRecord.id,
        ).all()
        assert records
        records[-1].description = "silently changed custody record"
        db.commit()

    tamper_check = client.post(
        f"/api/evidence/{evidence['id']}/custody/verify"
    )
    assert tamper_check.status_code == 200
    assert tamper_check.json()["valid"] is False
    assert tamper_check.json()["issues"]


def test_lifecycle_transitions_and_handling(client):
    case = create_case("example.test", title="Lifecycle case")
    evidence = client.post(
        f"/api/cases/{case['case_id']}/evidence/reference",
        json={
            "name": "Reference artifact",
            "evidence_type": "network_record",
            "description": "Reference evidence",
            "source": "network_monitor",
        },
    ).json()

    under_review = client.patch(
        f"/api/evidence/{evidence['id']}/lifecycle",
        json={
            "status": "Under Review",
            "actor_label": "Analyst One",
        },
    )
    assert under_review.status_code == 200
    assert under_review.json()["evidence_status"] == "Under Review"

    handled = client.post(
        f"/api/evidence/{evidence['id']}/custody",
        json={
            "activity_type": "transferred",
            "description": "Evidence reviewed by Tier 2.",
            "actor_label": "Tier 2",
            "metadata": {"recipient": "Tier 2", "method": "case review"},
        },
    )
    assert handled.status_code == 200

    invalid = client.patch(
        f"/api/evidence/{evidence['id']}/lifecycle",
        json={"status": "Registered", "actor_label": "Analyst One"},
    )
    assert invalid.status_code == 409


def test_safe_download_missing_file_and_invalid_id(client):
    invalid_detail = client.get("/api/evidence/NO-SUCH-EVIDENCE")
    assert invalid_detail.status_code == 404

    case = create_case("example.test", title="Download case")
    evidence = client.post(
        f"/api/cases/{case['case_id']}/evidence/reference",
        json={
            "name": "Reference only",
            "evidence_type": "log_reference",
            "description": "No file storage",
            "source": "test",
        },
    ).json()
    download = client.get(
        f"/api/evidence/{evidence['id']}/download"
    )
    assert download.status_code == 409


def test_case_workspace_contains_evidence_controls():
    source = (
        Path(__file__).resolve().parents[1]
        / "frontend"
        / "advanced.html"
    ).read_text(encoding="utf-8")
    assert "Evidence & Chain of Custody" in source
    assert "evidenceReferenceSubmit" in source
    assert "evidenceUploadSubmit" in source
    assert "Custody History" in source
