
"""CyberLab AI research API routes.

Mount with:
    app.include_router(router)

Synthetic defensive research only.
"""

from __future__ import annotations

from typing import Any

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from . import research_engine as engine
from . import research_history
from . import research_llm


router = APIRouter(
    prefix="/api/research",
    tags=["Research Experiments"],
)


# ---------------------------------------------------------
# Request models
# ---------------------------------------------------------

class RunRequest(BaseModel):
    experiment: str
    seed: int = 42
    samples: int = Field(default=120, ge=20, le=500)
    repeats: int = Field(default=5, ge=1, le=30)
    parameters: dict[str, Any] = Field(default_factory=dict)


class AblationRequest(BaseModel):
    experiment: str
    seed: int = 42
    samples: int = Field(default=120, ge=20, le=500)
    repeats: int = Field(default=5, ge=1, le=30)


class OptimizeRequest(BaseModel):
    seed: int = 42
    samples: int = Field(default=120, ge=20, le=500)
    repeats: int = Field(default=5, ge=1, le=30)


class AnalyzeRequest(BaseModel):
    results: dict[str, Any]


# ---------------------------------------------------------
# Catalog
# ---------------------------------------------------------

@router.get("/catalog")
def catalog():
    return engine.catalog()


# ---------------------------------------------------------
# Run experiment
# ---------------------------------------------------------

@router.post("/run")
def run(req: RunRequest):
    try:
        result = engine.run(
            experiment=req.experiment,
            seed=req.seed,
            samples=req.samples,
            parameters=req.parameters,
            repeats=req.repeats,
        )

        # Save reproducible experiment results.
        research_history.save_experiment(result)

        return result

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Research experiment failed.",
        ) from exc


# ---------------------------------------------------------
# Ablation
# ---------------------------------------------------------

@router.post("/ablation")
def ablation(req: AblationRequest):
    try:
        result = engine.ablation(
            experiment=req.experiment,
            seed=req.seed,
            samples=req.samples,
            repeats=req.repeats,
        )

        research_history.save_experiment(result)

        return result

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Ablation experiment failed.",
        ) from exc


# ---------------------------------------------------------
# SOC optimization
# ---------------------------------------------------------

@router.post("/optimize/soc")
def optimize_soc(req: OptimizeRequest):
    if not hasattr(engine, "optimize_soc"):
        raise HTTPException(
            status_code=501,
            detail="SOC optimization is unavailable.",
        )

    try:
        result = engine.optimize_soc(
            seed=req.seed,
            samples=req.samples,
            repeats=req.repeats,
        )

        research_history.save_experiment(result)

        return result

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="SOC optimization failed.",
        ) from exc


# ---------------------------------------------------------
# Experiment history
# ---------------------------------------------------------

@router.get("/history")
def history():
    try:
        experiments = research_history.get_history()
        return {
            "experiments": experiments,
            "count": len(experiments),
        }

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Could not retrieve experiment history.",
        ) from exc


# ---------------------------------------------------------
# Research analyst
# ---------------------------------------------------------

@router.post("/analyze")
def analyze(req: AnalyzeRequest):
    try:
        analysis = research_llm.analyze_results(
            req.results
        )

        return {
            "analysis": analysis,
            "synthetic_research": True,
        }

    except Exception as exc:
        raise HTTPException(
            status_code=500,
            detail="Research analysis failed.",
        ) from exc
