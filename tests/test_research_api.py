from __future__ import annotations

import json

from fastapi import FastAPI
from fastapi.testclient import TestClient

from backend.api.research import router
from backend import research_history


def _client(monkeypatch, tmp_path):
    monkeypatch.setattr(
        research_history,
        "HISTORY_FILE",
        tmp_path / "research-history.json",
    )
    app = FastAPI()
    app.include_router(router)
    return TestClient(app)


def test_soc_research_api_run_history_exports_and_legacy_routes(
    monkeypatch,
    tmp_path,
):
    client = _client(monkeypatch, tmp_path)

    assert client.get("/api/research/health").status_code == 200
    catalog = client.get("/api/research/experiments")
    assert catalog.status_code == 200
    assert "soc_alert_correlation" in catalog.json()
    assert client.get("/api/research/catalog").status_code == 200

    response = client.post(
        "/api/research/soc-correlation/run",
        json={
            "event_volume": 20,
            "noise_level": 0.1,
            "scenario": "phishing",
            "seed": 12,
            "repeats": 1,
            "duplicate_rate": 0.2,
            "incident_match_threshold": 0.6,
            "correlation_weights": {
                "severity": 0.2,
                "indicator": 0.2,
            },
        },
    )
    assert response.status_code == 200
    result = response.json()
    assert result["experiment_id"].startswith("EXP-")
    assert len(result["comparison_table"]) == 4
    assert len(result["paired_comparisons"]) == 78
    assert result["experiment_status"] == "completed"
    assert result["configuration"]["duplicate_rate"] == 0.2
    assert result["configuration"]["incident_match_threshold"] == 0.6
    assert len(result["dataset_fingerprints"]) == 1
    proposed_groups = result["incident_details"]["algorithms"]["proposed"]["groups"]
    assert proposed_groups
    assert "priority_score" in proposed_groups[0]
    assert all(
        "incident_id" not in event
        for event in result["incident_details"]["event_index"].values()
    )
    repeated = client.post(
        "/api/research/soc-correlation/run",
        json={
            "event_volume": 20,
            "noise_level": 0.1,
            "scenario": "phishing",
            "seed": 12,
            "repeats": 1,
            "duplicate_rate": 0.2,
            "incident_match_threshold": 0.6,
            "correlation_weights": {
                "severity": 0.2,
                "indicator": 0.2,
            },
        },
    ).json()
    assert repeated["experiment_id"] != result["experiment_id"]
    assert repeated["run_id"] == result["run_id"]

    history = client.get("/api/research/soc-correlation/history")
    assert history.status_code == 200
    assert history.json()["count"] == 2

    json_export = client.get(
        f"/api/research/soc-correlation/export/{result['experiment_id']}?format=json"
    )
    assert json_export.status_code == 200
    assert json.loads(json_export.text)["run_id"] == result["run_id"]

    csv_export = client.get(
        f"/api/research/soc-correlation/export/{result['experiment_id']}?format=csv"
    )
    assert csv_export.status_code == 200
    assert "algorithm,precision,recall,f1" in csv_export.text

    report_export = client.get(
        f"/api/research/soc-correlation/export/{result['experiment_id']}?format=report"
    )
    assert report_export.status_code == 200
    assert "Algorithm comparison" in report_export.text
    assert "Paired comparisons" in report_export.text

    legacy_run = client.post(
        "/api/research/run",
        json={"experiment": "soc", "samples": 20, "repeats": 1},
    )
    assert legacy_run.status_code == 200
    assert legacy_run.json()["simulation"] == "synthetic"


def test_soc_sweep_and_api_validation(monkeypatch, tmp_path):
    client = _client(monkeypatch, tmp_path)

    response = client.post(
        "/api/research/soc-correlation/sweep",
        json={
            "seed": 8,
            "repeats": 1,
            "event_volumes": [20],
            "noise_levels": [0.1],
            "scenarios": ["credential_compromise"],
            "windows": [5],
            "similarity_thresholds": [0.5],
        },
    )
    assert response.status_code == 200
    assert response.json()["parameter_combinations"] == 1
    assert len(response.json()["results"]) == 1
    sweep_id = response.json()["experiment_id"]
    sweep_csv = client.get(
        f"/api/research/soc-correlation/export/{sweep_id}?format=csv"
    )
    assert sweep_csv.status_code == 200
    assert "incident_precision" in sweep_csv.text

    invalid_run = client.post(
        "/api/research/soc-correlation/run",
        json={"event_volume": 10},
    )
    assert invalid_run.status_code == 422

    invalid_sweep = client.post(
        "/api/research/soc-correlation/sweep",
        json={
            "event_volumes": [],
            "noise_levels": [0.1],
            "scenarios": ["mixed"],
            "windows": [5],
            "similarity_thresholds": [0.5],
        },
    )
    assert invalid_sweep.status_code == 422

    missing_export = client.get(
        "/api/research/soc-correlation/export/EXP-missing?format=json"
    )
    assert missing_export.status_code == 404
