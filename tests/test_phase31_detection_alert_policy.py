import pytest
from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import sessionmaker

from backend import database
from backend.case_engine import create_case
from backend.models.event import SecurityEvent
from backend.models.incident import SecurityAlert
from backend.services import siem_engine
from backend.services.phishing_alert_policy import decide_phishing_alert


@pytest.fixture
def isolated_database(tmp_path, monkeypatch):
    engine = create_engine(
        f"sqlite:///{(tmp_path / 'phase31.db').as_posix()}",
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


def _analysis_payload(
    *,
    model_label="Likely Phishing",
    risk_score=0,
    contributions=None,
    threat_intelligence=None,
    reference="evidence-1",
):
    return {
        "evidence_origin": "derived_phishing_analysis",
        "analysis_evidence_id": reference,
        "analysis_reference": reference,
        "model_output": {
            "prediction": 1 if model_label == "Likely Phishing" else 0,
            "predicted_class": model_label,
            "model_label": model_label,
            "phishing_probability": 97.56,
            "confidence": 97.56,
        },
        "risk_assessment": {
            "risk_score": risk_score,
            "risk_level": "High" if risk_score >= 70 else "Low",
            "contributions": contributions or [],
        },
        "threat_intelligence": threat_intelligence or {
            "lookup_performed": False,
            "status": "Unavailable",
            "source": "VirusTotal",
            "malicious_detections": None,
            "suspicious_detections": None,
        },
    }


def _ingest_analysis(case_id, payload, event_risk_score=0):
    return siem_engine.ingest({
        "case_id": case_id,
        "source": "phishing_analysis",
        "event_type": "phishing_detected",
        "severity": "low",
        "description": "Isolated phishing-analysis event",
        "risk_score": event_risk_score,
        "raw_payload": payload,
        "source_metadata": {
            "source_api": "/api/analyze",
            "analysis_reference": payload["analysis_reference"],
        },
    })


@pytest.mark.parametrize(
    "model_label",
    ["Likely Benign", "Suspicious", "Likely Phishing", "Unavailable"],
)
def test_model_labels_alone_do_not_create_alerts(model_label):
    payload = _analysis_payload(model_label=model_label, risk_score=100)
    decision = decide_phishing_alert(
        event_source="phishing_analysis",
        raw_payload=payload,
    )
    assert decision["decision"] == "no_alert"
    assert decision["should_alert"] is False
    assert decision["model_probability_used_for_alert"] is False
    assert decision["model_probability_used_for_severity"] is False


def test_zero_risk_analysis_event_is_preserved_without_alert(isolated_database):
    case = create_case("https://example.test/login")
    payload = _analysis_payload(risk_score=0)

    result = _ingest_analysis(case["case_id"], payload, event_risk_score=0)

    assert result["alerts"] == []
    assert result["alert_count"] == 0
    assert result["alert_decision"]["decision"] == "no_alert"
    assert result["case_id"] == case["case_id"]
    assert result["event"]["raw_payload"]["model_output"] == payload["model_output"]

    with database.SessionLocal() as db:
        event = db.get(SecurityEvent, result["event_id"])
        assert event is not None
        assert event.case_id == case["case_id"]
        assert event.raw_payload["risk_assessment"]["risk_score"] == 0
        assert db.scalar(select(func.count()).select_from(SecurityAlert)) == 0


def test_multiple_structural_families_create_only_low_alert_even_if_model_benign():
    payload = _analysis_payload(
        model_label="Likely Benign",
        risk_score=99,
        contributions=[
            {"source": "URL Analysis", "points": 20},
            {"source": "Domain OSINT", "points": 14},
        ],
    )

    decision = decide_phishing_alert(
        event_source="phishing_analysis",
        raw_payload=payload,
    )

    assert decision["should_alert"] is True
    assert decision["severity"] == "low"
    assert decision["model_conflict"] is True
    assert decision["model_probability_used_for_severity"] is False


@pytest.mark.parametrize(
    ("malicious_detections", "expected_severity"),
    [(1, "low"), (5, "medium")],
)
def test_available_malicious_reputation_has_conservative_severity(
    malicious_detections,
    expected_severity,
):
    payload = _analysis_payload(
        threat_intelligence={
            "lookup_performed": True,
            "status": "Available",
            "source": "VirusTotal",
            "malicious_detections": malicious_detections,
            "suspicious_detections": 0,
        }
    )

    decision = decide_phishing_alert(
        event_source="phishing_analysis",
        raw_payload=payload,
    )

    assert decision["should_alert"] is True
    assert decision["severity"] == expected_severity
    assert decision["severity"] != "high"
    assert decision["model_probability_used_for_severity"] is False


def test_unavailable_threat_intelligence_is_not_positive_evidence():
    payload = _analysis_payload(
        threat_intelligence={
            "lookup_performed": False,
            "status": "Unavailable",
            "source": "VirusTotal",
            "malicious_detections": 12,
            "suspicious_detections": 0,
        }
    )

    decision = decide_phishing_alert(
        event_source="phishing_analysis",
        raw_payload=payload,
    )

    assert decision["should_alert"] is False


def test_same_analysis_retry_deduplicates_but_distinct_evidence_does_not(
    isolated_database,
):
    case = create_case("https://example.test/login")
    qualified_payload = _analysis_payload(
        risk_score=0,
        contributions=[
            {"source": "URL Analysis", "points": 20},
            {"source": "Domain OSINT", "points": 14},
        ],
    )

    first = _ingest_analysis(case["case_id"], qualified_payload)
    retry = _ingest_analysis(case["case_id"], qualified_payload)
    distinct = _ingest_analysis(
        case["case_id"],
        _analysis_payload(
            reference="evidence-2",
            risk_score=0,
            contributions=[
                {"source": "URL Analysis", "points": 20},
                {"source": "Domain OSINT", "points": 14},
            ],
        ),
    )

    assert first["alert_count"] == 1
    assert first["alerts"][0]["severity"] == "low"
    assert retry["alert_count"] == 0
    assert retry["alerts"][0]["deduplicated"] is True
    assert retry["alerts"][0]["id"] == first["alerts"][0]["id"]
    assert distinct["alert_count"] == 1
    assert distinct["alerts"][0]["id"] != first["alerts"][0]["id"]

    with database.SessionLocal() as db:
        assert db.scalar(select(func.count()).select_from(SecurityEvent)) == 3
        assert db.scalar(select(func.count()).select_from(SecurityAlert)) == 2
        original = db.get(SecurityEvent, first["event_id"])
        assert original.raw_payload["analysis_evidence_id"] == "evidence-1"
        alerts = db.scalars(select(SecurityAlert)).all()
        assert {
            alert.evidence["analysis_reference"] for alert in alerts
        } == {"evidence-1", "evidence-2"}


def test_missing_analysis_provenance_does_not_trigger_phishing_alert(
    isolated_database,
):
    result = siem_engine.ingest({
        "source": "phishing_analysis",
        "event_type": "phishing_detected",
        "severity": "high",
        "description": "Unverified phishing event",
        "risk_score": 100,
        "raw_payload": {
            "model_output": {"model_label": "Likely Phishing"},
        },
    })

    assert result["alerts"] == []
    assert result["alert_decision"]["should_alert"] is False
    with database.SessionLocal() as db:
        assert db.get(SecurityEvent, result["event_id"]) is not None
        assert db.scalar(select(func.count()).select_from(SecurityAlert)) == 0


def test_seeded_training_alerts_keep_synthetic_provenance(isolated_database):
    result = siem_engine.seed_demo()
    alerts = siem_engine.list_alerts(limit=20)

    assert result["synthetic"] is True
    assert result["events_generated"] == 8
    assert result["alerts_generated"] == 4
    assert len(alerts) == 4
    for alert in alerts:
        provenance = alert["evidence"]["detection_provenance"]
        assert provenance["source_category"] == "synthetic_simulation"
        assert provenance["is_synthetic"] is True
        assert alert["event"]["raw_payload"]["demo"] is True


def test_phishing_api_event_response_remains_additive_and_compatible(
    isolated_database,
):
    case = create_case("https://example.test/login")
    response = siem_engine.ingest({
        "case_id": case["case_id"],
        "source": "phishing_analysis",
        "event_type": "phishing_detected",
        "severity": "low",
        "description": "No independent evidence",
        "risk_score": 0,
        "raw_payload": _analysis_payload(risk_score=0),
    })

    assert {"event", "alerts", "alert_count", "event_id", "case_id"} <= set(response)
    assert response["case_id"] == case["case_id"]
    assert response["alerts_created_count"] == 0
    assert response["alert_decision"]["policy_id"] == "PHISH-ANALYSIS-001"
