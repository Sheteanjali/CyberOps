import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend import database, main
from backend.case_engine import add_note, create_case
from backend.models.event import SecurityEvent
from backend.models.incident import InvestigationCase, SecurityAlert


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'phase4.db').as_posix()}",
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


@pytest.fixture
def client(isolated_database):
    return TestClient(main.app)


def test_manual_case_creation_filtering_and_assignment(client):
    response = client.post(
        "/api/cases",
        json={
            "title": "Credential investigation",
            "target": "alice@example.test",
            "description": "Unusual authentication activity",
            "severity": "High",
            "assigned_to": "Analyst One",
        },
    )
    assert response.status_code == 200, response.text
    case = response.json()
    assert case["status"] == "Open"
    assert case["severity"] == "High"
    assert case["analyst"] == "Analyst One"
    assert case["resolution_summary"] is None

    listing = client.get(
        "/api/cases",
        params={
            "q": "credential",
            "status": "Open",
            "severity": "High",
            "analyst": "Analyst One",
        },
    )
    assert listing.status_code == 200
    assert any(
        item["case_id"] == case["case_id"]
        for item in listing.json()["cases"]
    )


def test_case_lifecycle_requires_resolution_summary(client):
    created = client.post(
        "/api/cases",
        json={"title": "Lifecycle case", "target": "example.test"},
    ).json()
    case_id = created["case_id"]

    in_progress = client.patch(
        f"/api/cases/{case_id}/status",
        json={"status": "In Progress", "actor": "analyst-label"},
    )
    assert in_progress.status_code == 200
    assert in_progress.json()["status"] == "In Progress"

    missing_summary = client.patch(
        f"/api/cases/{case_id}/status",
        json={"status": "Resolved", "actor": "analyst-label"},
    )
    assert missing_summary.status_code == 409

    resolved = client.patch(
        f"/api/cases/{case_id}/status",
        json={
            "status": "Resolved",
            "resolution_summary": "Activity validated and containment documented.",
            "actor": "analyst-label",
        },
    )
    assert resolved.status_code == 200
    assert resolved.json()["status"] == "Resolved"
    assert resolved.json()["resolution_summary"] == (
        "Activity validated and containment documented."
    )

    closed = client.patch(
        f"/api/cases/{case_id}/status",
        json={
            "status": "Closed",
            "resolution_summary": "No further action required.",
            "actor": "analyst-label",
        },
    )
    assert closed.status_code == 200
    assert closed.json()["status"] == "Closed"

    reopened = client.patch(
        f"/api/cases/{case_id}/status",
        json={"status": "In Progress", "actor": "analyst-label"},
    )
    assert reopened.status_code == 200
    assert reopened.json()["status"] == "In Progress"


def test_priority_assignment_notes_and_workspace(client):
    created = client.post(
        "/api/cases",
        json={"title": "Workspace case", "target": "10.0.0.12"},
    ).json()
    case_id = created["case_id"]

    priority = client.patch(
        f"/api/cases/{case_id}/priority",
        json={"severity": "Critical", "actor": "analyst-label"},
    )
    assert priority.status_code == 200
    assert priority.json()["severity"] == "Critical"

    assignment = client.patch(
        f"/api/cases/{case_id}/assignment",
        json={"assigned_to": "Tier 2 Review", "actor": "analyst-label"},
    )
    assert assignment.status_code == 200
    assert assignment.json()["analyst"] == "Tier 2 Review"

    note = client.post(
        f"/api/cases/{case_id}/notes",
        json={"note": "Reviewed endpoint telemetry.", "analyst": "Analyst One"},
    )
    assert note.status_code == 200
    assert note.json()["text"] == "Reviewed endpoint telemetry."

    workspace = client.get(f"/api/cases/{case_id}/workspace")
    assert workspace.status_code == 200
    workspace_data = workspace.json()
    assert workspace_data["case"]["case_id"] == case_id
    assert workspace_data["notes"][0]["text"] == "Reviewed endpoint telemetry."
    assert any(
        item.get("activity_type") == "Case assigned"
        or item.get("event") == "Case assigned"
        for item in workspace_data["timeline"]
    )


def test_link_and_unlink_alert_and_event(client, isolated_database):
    case = create_case("192.0.2.10", title="Relationship case")
    case_id = case["case_id"]

    with database.SessionLocal() as db:
        event = SecurityEvent(
            source="training",
            event_type="suspicious_process",
            severity="high",
            description="Isolated event",
            source_metadata={},
            raw_payload={},
        )
        alert = SecurityAlert(
            rule_id="TEST-001",
            title="Test alert",
            description="Isolated alert",
            severity="high",
            detection_source="test",
            evidence={},
        )
        db.add(event)
        db.flush()
        alert.event_id = event.id
        db.add(alert)
        db.commit()
        event_id = event.id
        alert_id = alert.id

    alert_link = client.post(
        f"/api/cases/{case_id}/alerts/{alert_id}",
        json={"alert_id": alert_id, "actor": "test-analyst"},
    )
    assert alert_link.status_code == 200
    assert alert_link.json()["case_id"] == case_id

    event_link = client.post(
        f"/api/cases/{case_id}/events/{event_id}",
        json={"event_id": event_id, "actor": "test-analyst"},
    )
    assert event_link.status_code == 200
    assert event_link.json()["case_id"] == case_id

    workspace = client.get(f"/api/cases/{case_id}/workspace")
    assert workspace.status_code == 200
    assert len(workspace.json()["alerts"]) == 1
    assert len(workspace.json()["events"]) == 1

    alert_unlink = client.delete(
        f"/api/cases/{case_id}/alerts/{alert_id}",
        params={"actor": "test-analyst"},
    )
    assert alert_unlink.status_code == 200

    event_unlink = client.delete(
        f"/api/cases/{case_id}/events/{event_id}",
        params={"actor": "test-analyst"},
    )
    assert event_unlink.status_code == 200

    workspace = client.get(f"/api/cases/{case_id}/workspace")
    assert workspace.json()["alerts"] == []
    assert workspace.json()["events"] == []


def test_invalid_ids_and_invalid_relationships(client):
    assert client.get("/api/cases/not-a-case").status_code == 404
    assert client.get("/api/cases/not-a-case/workspace").status_code == 404

    created = client.post(
        "/api/cases",
        json={"title": "Invalid relationship case", "target": "example.test"},
    ).json()
    case_id = created["case_id"]

    alert_link = client.post(
        f"/api/cases/{case_id}/alerts/missing-alert",
        json={"alert_id": "missing-alert", "actor": "test"},
    )
    assert alert_link.status_code == 404

    event_link = client.post(
        f"/api/cases/{case_id}/events/missing-event",
        json={"event_id": "missing-event", "actor": "test"},
    )
    assert event_link.status_code == 404
