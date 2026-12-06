from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend import database
from backend.main import app
from backend.models.event import SecurityEvent
from backend.models.incident import InvestigationCase, SecurityAlert
from backend.services import siem_engine


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'phase3.db').as_posix()}",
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
    try:
        yield engine
    finally:
        engine.dispose()


def _create_alert(db_engine, alert_id="alert-1"):
    Session = sessionmaker(bind=db_engine, expire_on_commit=False)
    with Session() as db:
        case = InvestigationCase(
            id="case-1",
            title="Existing case",
            severity="high",
            status="open",
            source="siem",
            case_type="SIEM Alert",
        )
        event = SecurityEvent(
            id="event-1",
            timestamp=datetime.now(timezone.utc),
            source_timestamp=datetime.now(timezone.utc),
            ingested_at=datetime.now(timezone.utc),
            case_id="case-1",
            source="training_endpoint",
            source_metadata={"source": "test"},
            event_type="suspicious_process",
            severity="high",
            description="Synthetic test event",
            raw_payload={"simulation": True},
            risk_score=75,
        )
        alert = SecurityAlert(
            id=alert_id,
            event_id="event-1",
            case_id="case-1",
            rule_id="ENDPOINT-001",
            title="Suspicious endpoint activity",
            description="Synthetic test alert",
            severity="high",
            status="new",
            confidence=75,
            risk_score=75,
            detection_source="training_endpoint",
            evidence={"event_id": "event-1"},
            triage_history=[],
        )
        db.add_all([case, event, alert])
        db.commit()


def test_alert_lifecycle_and_history(isolated_database):
    _create_alert(isolated_database)

    acknowledged = siem_engine.acknowledge_alert(
        "alert-1",
        "system-unverified",
    )
    assert acknowledged["status"] == "acknowledged"
    assert acknowledged["acknowledged_at"]
    assert len(acknowledged["triage_history"]) == 1

    assigned = siem_engine.assign_alert(
        "alert-1",
        "analyst-label-only",
        "system-unverified",
    )
    assert assigned["assigned_to"] == "analyst-label-only"
    assert assigned["status"] == "under_investigation"

    escalated = siem_engine.escalate_alert(
        "alert-1",
        "Requires higher-severity review",
        "system-unverified",
    )
    assert escalated["status"] == "escalated"
    assert escalated["escalated_at"]

    resolved = siem_engine.resolve_alert(
        "alert-1",
        "Confirmed expected training behavior",
        "system-unverified",
    )
    assert resolved["status"] == "resolved"
    assert resolved["resolution_reason"] == "Confirmed expected training behavior"
    assert len(resolved["triage_history"]) == 4

    with pytest.raises(ValueError, match="already resolved"):
        siem_engine.resolve_alert("alert-1", "Duplicate resolution")


def test_alert_filter_detail_and_case_linking(isolated_database):
    _create_alert(isolated_database)

    listed = siem_engine.list_alerts(
        status="new",
        severity="high",
        detection_source="training_endpoint",
        case_id="case-1",
    )
    assert [item["id"] for item in listed] == ["alert-1"]
    assert listed[0]["event"]["id"] == "event-1"

    linked = siem_engine.link_alert_to_case(
        "alert-1",
        "case-1",
        "system-unverified",
    )
    assert linked["case_id"] == "case-1"


def test_case_creation_from_alert_does_not_duplicate_existing_case(isolated_database):
    _create_alert(isolated_database)

    result = siem_engine.create_case_from_alert(
        "alert-1",
        "system-unverified",
    )
    assert result["case_id"] == "case-1"
    assert siem_engine.create_case_from_alert(
        "alert-1",
        "system-unverified",
    )["case_id"] == "case-1"


def test_api_alert_lifecycle_contract(isolated_database):
    _create_alert(isolated_database)
    client = TestClient(app)

    acknowledged = client.post(
        "/api/siem/alerts/alert-1/acknowledge",
        json={"actor": "system-unverified"},
    )
    assert acknowledged.status_code == 200
    assert acknowledged.json()["status"] == "acknowledged"

    invalid = client.post(
        "/api/siem/alerts/alert-1/resolve",
        json={"actor": "system-unverified", "reason": "x"},
    )
    assert invalid.status_code == 422
