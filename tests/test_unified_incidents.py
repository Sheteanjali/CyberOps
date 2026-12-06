import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend import database, main
from backend.case_engine import create_case
from backend.models.incident import (
    CaseTimelineEntry,
    InvestigationCase,
    SecurityAlert,
)
from backend.models.event import SecurityEvent
from backend.services.correlation import build_chain
from backend.services import copilot_engine, siem_engine


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'unified-incidents.db').as_posix()}",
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


def test_phishing_analysis_uses_one_persisted_case_for_siem_and_copilot(
    isolated_database,
    monkeypatch,
):
    monkeypatch.setattr(
        main,
        "safe_execute",
        lambda source, function, *args: {
            "lookup_performed": False,
            "status": "Unavailable",
            "source": source,
        },
    )
    monkeypatch.setattr(
        main,
        "predict",
        lambda features: {
            "phishing_probability": 91,
            "legitimate_probability": 9,
            "prediction": 1,
            "predicted_class": "Phishing",
            "model_label": "Likely Phishing",
            "confidence": 91,
            "model_type": "RandomForestClassifier",
            "model_file": "test-model.joblib",
        },
    )
    monkeypatch.setattr(
        main,
        "calculate",
        lambda **kwargs: {
            "risk_score": 72,
            "risk_level": "High",
            "indicators": ["test indicator"],
            "raw_evidence_points": 34,
            "contributions": [
                {"source": "URL Analysis", "points": 20},
                {"source": "Domain OSINT", "points": 14},
            ],
            "top_contributors": [],
            "evidence_coverage": {"score": 0},
        },
    )
    monkeypatch.setattr(
        main,
        "generate",
        lambda **kwargs: {
            "explanation": "Mocked explanation",
            "recommendations": [],
        },
    )
    monkeypatch.setattr(
        main,
        "explain_prediction",
        lambda *args, **kwargs: {
            "available": True,
            "top_features": [],
        },
    )
    monkeypatch.setattr(
        main,
        "correlate_evidence",
        lambda **kwargs: {
            "confidence": {"score": 0.8},
            "supporting_evidence": [],
            "conflicting_evidence": [],
            "evidence_gaps": [],
        },
    )
    monkeypatch.setattr(
        main,
        "build_correlation_graph",
        lambda **kwargs: {
            "nodes": [],
            "edges": [],
            "graph_fingerprint": "test-graph",
        },
    )

    client = TestClient(main.app)
    idempotency_key = "phase31-test-analysis-001"
    response = client.post(
        "/api/analyze",
        json={"url": "https://example.test/login"},
        headers={"Idempotency-Key": idempotency_key},
    )

    assert response.status_code == 200, response.text
    result = response.json()
    case_id = result["case"]["case_id"]
    assert result["siem"]["linked_case_id"] == case_id
    assert len(result["siem"]["alerts"]) == 1
    assert result["siem"]["alert_decision"]["decision"] == "alert"
    assert result["siem"]["alert_decision"]["severity"] == "low"
    assert result["siem"]["alerts_created_count"] == 1

    with database.SessionLocal() as session:
        original_counts = (
            session.query(InvestigationCase).count(),
            session.query(SecurityEvent).count(),
            session.query(SecurityAlert).count(),
        )

    replay_response = client.post(
        "/api/analyze",
        json={"url": "https://example.test/login"},
        headers={"Idempotency-Key": idempotency_key},
    )
    assert replay_response.status_code == 200, replay_response.text
    replay = replay_response.json()
    assert replay["duplicate_request"] is True
    assert replay["investigation"]["idempotent_replay"] is True
    assert replay["case"]["case_id"] == result["case"]["case_id"]
    assert replay["siem"]["event_id"] == result["siem"]["event_id"]
    assert replay["siem"]["alerts_created_count"] == 0
    assert [item["id"] for item in replay["siem"]["alerts"]] == [
        item["id"] for item in result["siem"]["alerts"]
    ]

    conflicting_replay = client.post(
        "/api/analyze",
        json={"url": "https://different.example.test/login"},
        headers={"Idempotency-Key": idempotency_key},
    )
    assert conflicting_replay.status_code == 409

    with database.SessionLocal() as session:
        assert (
            session.query(InvestigationCase).count(),
            session.query(SecurityEvent).count(),
            session.query(SecurityAlert).count(),
        ) == original_counts

    alert = result["siem"]["alerts"][0]
    assert alert["case_id"] == case_id
    assert alert["event_id"] == result["siem"]["event_id"]
    assert alert["rule_id"] == "PHISH-ANALYSIS-001"
    assert alert["severity"] == "low"
    assert alert["evidence"]["detection_provenance"]["source_category"] == (
        "analysis_derived"
    )
    assert alert["evidence"]["detection_provenance"]["is_synthetic"] is False
    assert result["case"]["event_ids"] == [result["siem"]["event_id"]]

    with database.SessionLocal() as session:
        normalized_timeline = session.query(CaseTimelineEntry).filter_by(
            case_id=case_id
        ).all()
    assert any(
        entry.event_id == result["siem"]["event_id"]
        and entry.activity_type == "security_event"
        for entry in normalized_timeline
    )
    assert any(
        entry.alert_id == alert["id"]
        and entry.event_id == result["siem"]["event_id"]
        and entry.activity_type == "security_alert"
        for entry in normalized_timeline
    )

    case_response = client.get(f"/api/cases/{case_id}")
    siem_cases_response = client.get("/api/siem/cases")
    context_response = client.get(
        f"/api/cases/{case_id}/context"
    )
    assert case_response.status_code == 200
    assert siem_cases_response.status_code == 200
    assert context_response.status_code == 200

    case = case_response.json()
    assert case["case_id"] == case_id
    assert case["evidence"][0]["evidence_id"] == (
        result["case"]["evidence_ids"][0]
    )
    assert any(
        record["id"] == case_id
        for record in siem_cases_response.json()["cases"]
    )

    context = context_response.json()
    assert context["case_id"] == case_id
    assert context["alerts"][0]["id"] == alert["id"]
    assert context["nodes"][0]["id"] == result["siem"]["event_id"]
    assert any(
        item["record_type"] == "security_event"
        for item in context["timeline"]
    )
    assert any(
        item["record_type"] == "security_alert"
        for item in context["timeline"]
    )
    assert any(
        item["record_type"] == "case_evidence"
        for item in context["timeline"]
    )
    assert context["mitre_mappings"][0]["technique"] == "T1566"
    assert context["osint_results"][0]["evidence_id"] == (
        context["case_evidence"][0]["id"]
    )

    available_evidence_id = context["case_evidence"][0]["id"]
    captured = {}
    monkeypatch.setenv("CYBERLAB_OLLAMA_MODEL", "test-model")
    monkeypatch.setenv(
        "CYBERLAB_OLLAMA_HOST",
        "http://127.0.0.1:11434",
    )
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "message": {
                    "content": json.dumps({
                        "summary": "Persisted case summary",
                        "findings": ["Stored phishing analysis reviewed"],
                        "evidence_references": [
                            available_evidence_id,
                            "NOT-A-REAL-RECORD",
                        ],
                        "investigation_suggestions": [
                            "Verify against original source records"
                        ],
                        "limitations": [],
                        "analyst_verification": [
                            "Review the source URL and associated logs"
                        ],
                        "confidence": "low",
                    })
                }
            }

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured["request"] = kwargs["json"]
        return Response()

    monkeypatch.setattr(copilot_engine.requests, "post", fake_post)
    copilot_response = client.post(
        "/api/copilot/ask",
        json={
            "case_id": case_id,
            "question": "Summarize the available evidence.",
            "use_llm": True,
        },
    )
    assert copilot_response.status_code == 200, copilot_response.text
    copilot = copilot_response.json()
    request_context = json.loads(
        captured["request"]["messages"][1]["content"]
    )

    assert request_context["case_id"] == case_id
    assert request_context["alerts"][0]["id"] == alert["id"]
    assert request_context["case_evidence"][0]["id"] == (
        available_evidence_id
    )
    assert request_context["evidence"][0]["event_id"] == (
        result["siem"]["event_id"]
    )
    assert request_context["timeline"]
    assert request_context["mitre_techniques"][0]["technique"] == "T1566"
    assert request_context["osint_findings"][0]["evidence_id"] == (
        available_evidence_id
    )
    assert copilot["llm_analysis"]["structured"]["evidence_references"] == [
        available_evidence_id
    ]
    assert copilot["llm_analysis"]["structured"]["reference_validation"] == {
        "validated": False,
        "invalid_reference_count": 1,
    }


def test_siem_ingestion_preserves_source_timestamp_and_metadata(
    isolated_database,
):
    result = siem_engine.ingest({
        "source": "endpoint-collector",
        "event_type": "suspicious_process",
        "timestamp": "2026-03-04T05:06:07+00:00",
        "source_metadata": {
            "connector": "edr-test",
            "record_id": "source-record-4",
        },
        "raw_payload": {"process_name": "example.exe"},
    })

    event = result["event"]
    assert event["source_timestamp"].startswith("2026-03-04T05:06:07")
    assert event["timestamp"].startswith("2026-03-04T05:06:07")
    assert event["ingested_at"]
    assert event["source_metadata"] == {
        "connector": "edr-test",
        "record_id": "source-record-4",
    }
    assert result["case_id"] is not None
    assert result["alerts"][0]["case_id"] == result["case_id"]


def test_case_linked_event_without_alert_is_in_case_context(
    isolated_database,
):
    case = create_case(
        "https://example.test/triage",
        case_type="SOC Investigation",
        title="Event-only investigation",
    )
    result = siem_engine.ingest({
        "case_id": case["case_id"],
        "source": "endpoint-collector",
        "event_type": "periodic_heartbeat",
        "description": "Routine endpoint heartbeat",
        "source_metadata": {"record_id": "heartbeat-1"},
    })

    assert result["alerts"] == []
    assert result["event"]["case_id"] == case["case_id"]
    chain = build_chain(case["case_id"])
    assert chain["case_id"] == case["case_id"]
    assert any(
        node["id"] == result["event_id"]
        for node in chain["nodes"]
    )
