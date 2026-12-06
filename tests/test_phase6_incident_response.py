from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker

from backend import database, main
from backend.models.incident import (
    CaseResponseHistory,
    CaseTimelineEntry,
    SecurityAlert,
)
from backend.services import incident_response


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'phase6.db').as_posix()}",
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


def create_case(client, title="Response investigation"):
    response = client.post(
        "/api/cases",
        json={"title": title, "target": "endpoint-17", "severity": "High"},
    )
    assert response.status_code == 200, response.text
    return response.json()["case_id"]


def create_plan(client, case_id, **overrides):
    body = {
        "incident_type": "Suspicious endpoint activity",
        "action_type": "isolate_endpoint",
        "actor_label": "unverified-analyst",
    }
    body.update(overrides)
    response = client.post(
        f"/api/cases/{case_id}/response-plans",
        json=body,
    )
    return response


def test_plan_validation_and_deterministic_copilot_fallback(client, monkeypatch):
    case_id = create_case(client)

    def unavailable(*_args, **_kwargs):
        raise RuntimeError("LLM provider unavailable")

    monkeypatch.setattr(incident_response.copilot_engine, "answer", unavailable)
    created = create_plan(client, case_id, use_llm=True)
    assert created.status_code == 200, created.text
    plan = created.json()
    assert plan["status"] == "proposed"
    assert plan["execution_mode"] == "SIMULATION_ONLY"
    assert plan["ai_recommendation"]["model_type"] == "deterministic_fallback"
    assert plan["ai_recommendation"]["external_llm_called"] is False
    assert plan["ai_recommendation"]["limitations"]

    missing_case = create_plan(client, "missing-case")
    assert missing_case.status_code == 404

    other_case_id = create_case(client, "Unrelated investigation")
    with database.db_session() as db:
        alert = SecurityAlert(
            rule_id="TEST-RESPONSE",
            title="Unrelated alert",
            case_id=other_case_id,
        )
        db.add(alert)
        db.flush()
        alert_id = alert.id

    wrong_case_alert = create_plan(
        client,
        case_id,
        alert_id=alert_id,
    )
    assert wrong_case_alert.status_code == 409
    with database.db_session() as db:
        linked_alert = SecurityAlert(
            rule_id="TEST-RESPONSE-LINKED",
            title="Linked suspicious activity",
            case_id=case_id,
        )
        db.add(linked_alert)
        db.flush()
        linked_alert_id = linked_alert.id
    linked_plan = create_plan(
        client,
        case_id,
        alert_id=linked_alert_id,
    )
    assert linked_plan.status_code == 200, linked_plan.text
    linked_plan_data = linked_plan.json()
    assert linked_plan_data["alert_id"] == linked_alert_id
    assert linked_alert_id in linked_plan_data["supporting_evidence_references"]

    blank_incident = create_plan(client, case_id, incident_type="   ")
    assert blank_incident.status_code == 409


def test_evidence_context_failure_is_explicit_in_fallback(client, monkeypatch):
    case_id = create_case(client)

    def unavailable(*_args, **_kwargs):
        raise RuntimeError("Evidence context unavailable")

    monkeypatch.setattr(incident_response, "build_chain", unavailable)
    monkeypatch.setattr(incident_response.copilot_engine, "answer", lambda *_a, **_k: None)
    created = create_plan(client, case_id)

    assert created.status_code == 200, created.text
    limitations = created.json()["ai_recommendation"]["limitations"]
    assert any("evidence references could not be loaded" in item for item in limitations)


def test_approval_rejection_execution_verification_and_closure(client):
    case_id = create_case(client)
    unapproved = create_plan(client, case_id).json()
    blocked = client.post(
        f"/api/response-plans/{unapproved['id']}/execute",
        json={"analyst_label": "analyst"},
    )
    assert blocked.status_code == 409

    approved = client.post(
        f"/api/response-plans/{unapproved['id']}/approve",
        json={"analyst_label": "reviewer-label"},
    )
    assert approved.status_code == 200
    assert approved.json()["approval"]["actor_verified"] is False

    simulated = client.post(
        f"/api/response-plans/{unapproved['id']}/execute",
        json={"analyst_label": "operator-label"},
    )
    assert simulated.status_code == 200, simulated.text
    execution = simulated.json()["execution"]
    assert execution["status"] == "completed"
    assert execution["result"]["simulated"] is True
    assert execution["result"]["mode"] == "SIMULATION_ONLY"

    duplicate = client.post(
        f"/api/response-plans/{unapproved['id']}/execute",
        json={"analyst_label": "operator-label"},
    )
    assert duplicate.status_code == 409

    verified = client.post(
        f"/api/response-plans/{unapproved['id']}/verify",
        json={"actor_label": "reviewer-label"},
    )
    assert verified.status_code == 200
    assert verified.json()["verification"]["status"] == "Passed"

    missing_summary = client.post(
        f"/api/response-plans/{unapproved['id']}/close",
        json={"resolution_summary": "   "},
    )
    assert missing_summary.status_code == 409

    closed = client.post(
        f"/api/response-plans/{unapproved['id']}/close",
        json={"resolution_summary": "Simulation verified; no real control changed."},
    )
    assert closed.status_code == 200, closed.text
    assert closed.json()["status"] == "closed"
    workspace = client.get(f"/api/cases/{case_id}/workspace")
    assert workspace.status_code == 200
    assert workspace.json()["case"]["status"] == "Closed"


def test_rejection_and_failed_verification_are_not_executable_or_closable(client):
    case_id = create_case(client)
    rejected = create_plan(client, case_id).json()
    rejection = client.post(
        f"/api/response-plans/{rejected['id']}/reject",
        json={"analyst_label": "reviewer"},
    )
    assert rejection.status_code == 200
    blocked = client.post(
        f"/api/response-plans/{rejected['id']}/execute",
        json={"analyst_label": "operator"},
    )
    assert blocked.status_code == 409

    failed = create_plan(client, case_id).json()
    client.post(
        f"/api/response-plans/{failed['id']}/approve",
        json={"analyst_label": "reviewer"},
    )
    client.post(
        f"/api/response-plans/{failed['id']}/execute",
        json={"analyst_label": "operator"},
    )
    verification = client.post(
        f"/api/response-plans/{failed['id']}/verify",
        json={"actor_label": "reviewer", "status": "Failed"},
    )
    assert verification.status_code == 200
    assert verification.json()["verification"]["status"] == "Failed"
    cannot_close = client.post(
        f"/api/response-plans/{failed['id']}/close",
        json={"resolution_summary": "A failed simulation cannot close this plan."},
    )
    assert cannot_close.status_code == 409


def test_concurrent_execution_creates_only_one_simulation(isolated_database, client):
    case_id = create_case(client)
    plan = create_plan(client, case_id).json()
    approved = client.post(
        f"/api/response-plans/{plan['id']}/approve",
        json={"analyst_label": "reviewer"},
    )
    assert approved.status_code == 200

    def execute():
        try:
            return incident_response.execute_plan(plan["id"], actor="operator")
        except ValueError as exc:
            return str(exc)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _index: execute(), range(2)))

    successes = [result for result in results if isinstance(result, dict)]
    failures = [result for result in results if isinstance(result, str)]
    assert len(successes) == 1
    assert len(failures) == 1
    assert "already been executed" in failures[0]

    with database.db_session() as db:
        records = db.scalars(
            select(CaseResponseHistory).where(
                CaseResponseHistory.case_id == case_id,
                CaseResponseHistory.action_type
                == "response_simulation_completed",
            )
        ).all()
        timeline = db.scalars(
            select(CaseTimelineEntry).where(
                CaseTimelineEntry.case_id == case_id,
                CaseTimelineEntry.activity_type
                == "response_simulation_completed",
            )
        ).all()
    assert len(records) == 1
    assert len(timeline) == 1


def test_response_timeline_and_history_are_case_scoped(client, isolated_database):
    case_id = create_case(client)
    plan = create_plan(client, case_id).json()
    with database.db_session() as db:
        history = db.scalars(
            select(CaseResponseHistory).where(
                CaseResponseHistory.case_id == case_id
            )
        ).all()
        timeline = db.scalars(
            select(CaseTimelineEntry).where(
                CaseTimelineEntry.case_id == case_id
            )
        ).all()
    assert any(item.id == plan["id"] for item in history)
    assert any(
        item.activity_type == "response_plan_created"
        and item.source_record_id == plan["id"]
        for item in timeline
    )
    assert all(
        item.provenance.get("authenticated") is False
        for item in timeline
        if item.provenance.get("origin") == "controlled_incident_response"
    )
    workspace = client.get(f"/api/cases/{case_id}/workspace")
    assert workspace.status_code == 200
    assert any(
        item.get("activity_type") == "response_plan_created"
        for item in workspace.json()["timeline"]
    )
