"""Research API composition and synthetic SOC-correlation endpoints."""

from __future__ import annotations

import csv
from io import StringIO
import json
from typing import Any

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel, Field

from .. import research_history
from ..research_soc import (
    build_research_report,
    run_robustness_sweep,
    run_soc_experiment,
)
from ..research_routes import router as existing_research_router


router = APIRouter()
router.include_router(existing_research_router)


class SOCCorrelationRequest(BaseModel):
    event_volume: int = Field(default=300, ge=20, le=2000)
    noise_level: float = Field(default=0.2, ge=0, le=0.9)
    scenario: str = "mixed"
    severity: str = "mixed"
    seed: int = Field(default=42, ge=0, le=2_147_483_647)
    repeats: int = Field(default=5, ge=1, le=30)
    window_minutes: int = Field(default=15, ge=0, le=1440)
    similarity_threshold: float = Field(default=0.5, ge=0, le=1)
    identity_weights: dict[str, float] | None = None
    correlation_weights: dict[str, float] | None = None
    priority_weights: dict[str, float] | None = None
    duplicate_rate: float = Field(default=0.05, ge=0, le=0.3)
    incident_match_threshold: float = Field(default=0.5, gt=0, le=1)


class RobustnessSweepRequest(BaseModel):
    seed: int = Field(default=42, ge=0, le=2_147_483_647)
    repeats: int = Field(default=3, ge=1, le=30)
    severity: str = "mixed"
    event_volumes: list[int] | None = None
    noise_levels: list[float] | None = None
    scenarios: list[str] | None = None
    windows: list[int] | None = None
    similarity_thresholds: list[float] | None = None
    duplicate_rate: float = Field(default=0.05, ge=0, le=0.3)
    incident_match_threshold: float = Field(default=0.5, gt=0, le=1)
    correlation_weights: dict[str, float] | None = None
    priority_weights: dict[str, float] | None = None


@router.get("/api/research/health", tags=["Research Experiments"])
def research_health() -> dict[str, Any]:
    return {
        "status": "ok",
        "module": "Research Experiments",
        "backend": "FastAPI",
        "available": True,
    }


@router.get("/api/research/experiments", tags=["Research Experiments"])
def list_experiments() -> dict[str, Any]:
    from ..research_engine import catalog

    return catalog()


@router.post(
    "/api/research/soc-correlation/run",
    tags=["SOC Correlation Research"],
)
def run_soc_correlation(request: SOCCorrelationRequest) -> dict[str, Any]:
    try:
        result = run_soc_experiment(**request.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return research_history.save_experiment(result)


@router.post(
    "/api/research/soc-correlation/sweep",
    tags=["SOC Correlation Research"],
)
def run_soc_robustness_sweep(
    request: RobustnessSweepRequest,
) -> dict[str, Any]:
    try:
        result = run_robustness_sweep(**request.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    return research_history.save_experiment(result)


@router.get(
    "/api/research/soc-correlation/history",
    tags=["SOC Correlation Research"],
)
def soc_correlation_history() -> dict[str, Any]:
    experiments = [
        experiment
        for experiment in research_history.get_history()
        if str(experiment.get("experiment", "")).startswith(
            "soc_alert_correlation"
        )
    ]
    return {"experiments": experiments, "count": len(experiments)}


@router.get(
    "/api/research/soc-correlation/export/{experiment_id}",
    tags=["SOC Correlation Research"],
)
def export_soc_experiment(
    experiment_id: str,
    format: str = Query(default="json", pattern="^(json|csv|report)$"),
) -> Response:
    experiment = research_history.get_experiment(experiment_id)
    if experiment is None:
        raise HTTPException(status_code=404, detail="Experiment not found")

    if format == "json":
        content = json.dumps(experiment, indent=2, ensure_ascii=False)
        media_type = "application/json"
        filename = f"{experiment_id}.json"
    elif format == "report":
        content = build_research_report(experiment)
        media_type = "text/markdown; charset=utf-8"
        filename = f"{experiment_id}-report.md"
    else:
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow([
            "algorithm",
            "precision",
            "recall",
            "f1",
            "incident_precision",
            "incident_recall",
            "incident_f1",
            "false_positive_incidents",
            "false_negative_incidents",
            "false_positive_rate",
            "missed_incident_rate",
            "alert_reduction_percentage",
            "duplicate_alert_reduction_percentage",
            "processing_time_ms",
        ])
        for row in experiment.get("comparison_table", []):
            writer.writerow([
                row.get("algorithm"),
                row.get("precision"),
                row.get("recall"),
                row.get("f1"),
                row.get("incident_precision"),
                row.get("incident_recall"),
                row.get("incident_f1"),
                row.get("false_positive_incidents"),
                row.get("false_negative_incidents"),
                row.get("false_positive_rate"),
                row.get("missed_incident_rate"),
                row.get("alert_reduction_percentage"),
                row.get("duplicate_alert_reduction_percentage"),
                row.get("processing_time_ms"),
            ])
        if experiment.get("results"):
            for point in experiment["results"]:
                for algorithm, metrics in point["algorithms"].items():
                    writer.writerow([
                        algorithm,
                        metrics.get(
                            "precision",
                            metrics.get("pairwise_precision"),
                        ),
                        metrics.get(
                            "recall",
                            metrics.get("pairwise_recall"),
                        ),
                        metrics.get(
                            "f1",
                            metrics.get("pairwise_f1"),
                        ),
                        metrics["incident_precision"],
                        metrics["incident_recall"],
                        metrics["incident_f1"],
                        metrics["false_positive_incidents"],
                        metrics["false_negative_incidents"],
                        metrics["false_positive_rate"],
                        metrics["missed_incident_rate"],
                        metrics["alert_reduction_percentage"],
                        metrics["duplicate_alert_reduction_percentage"],
                        metrics["processing_time_ms"],
                    ])
        content = output.getvalue()
        media_type = "text/csv; charset=utf-8"
        filename = f"{experiment_id}.csv"

    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
