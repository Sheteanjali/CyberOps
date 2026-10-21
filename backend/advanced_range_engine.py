
"""
CyberLab AI - Advanced Cyber Range API

Connects the existing advanced_range.py engine
to the Advanced Cyber Range dashboard.

All incident operations are simulated.
"""

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from . import advanced_range as engine
try:
    from . import advanced_range as engine
except ImportError:
    import advanced_range as engine


router = APIRouter(
    prefix="/api/range",
    tags=["Advanced Cyber Range"]
)


class StartRequest(BaseModel):
    scenario_id: str
    lab_id: str | None = None
    seed: int | None = None


class EventRequest(BaseModel):
    session_id: str
    event_id: str


class DecisionRequest(EventRequest):
    action: str


class DefenseTestRequest(BaseModel):
    session_id: str
    parameters: dict[str, float] = Field(default_factory=dict)
    repeats: int = Field(default=10, ge=1, le=30)


def run_engine(function, *args, **kwargs):
    try:
        return function(*args, **kwargs)

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        ) from exc


@router.get("/catalog")
def catalog():
    return run_engine(engine.catalog)


@router.get("/health")
def health():
    return run_engine(engine.health)


@router.post("/start")
def start(data: StartRequest):
    return run_engine(
        engine.start,
        data.scenario_id,
        lab_id=data.lab_id,
        seed=data.seed
    )


@router.post("/inspect")
def inspect(data: EventRequest):
    return run_engine(
        engine.inspect,
        data.session_id,
        data.event_id
    )


@router.get("/{session_id}/events/{event_id}/options")
def options(session_id: str, event_id: str):
    return run_engine(
        engine.decision_options,
        session_id,
        event_id
    )


@router.post("/decide")
def decide(data: DecisionRequest):
    return run_engine(
        engine.decide,
        data.session_id,
        data.event_id,
        data.action
    )


@router.post("/contain")
def contain(data: EventRequest):
    return run_engine(
        engine.contain,
        data.session_id,
        data.event_id
    )


@router.post("/experiment")
def experiment(data: DefenseTestRequest):
    return run_engine(
        engine.experiment,
        data.session_id,
        parameters=data.parameters,
        repeats=data.repeats
    )


@router.get("/{session_id}/status")
def status(session_id: str):
    return run_engine(
        engine.status,
        session_id
    )


@router.get("/{session_id}/graph")
def graph(session_id: str):
    return run_engine(
        engine.graph,
        session_id
    )


@router.get("/{session_id}/recommendations")
def recommendations(session_id: str):
    return run_engine(
        engine.recommendations,
        session_id
    )


@router.get("/{session_id}/report")
def report(session_id: str):
    return run_engine(
        engine.report,
        session_id
    )


@router.post("/{session_id}/reset")
def reset(session_id: str):
    return run_engine(
        engine.reset,
        session_id
    )


@router.delete("/{session_id}")
def release(session_id: str):
    return run_engine(
        engine.release,
        session_id
    )
