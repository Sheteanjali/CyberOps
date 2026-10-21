"""Mount with: app.include_router(router) after FastAPI app creation."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from typing import Any
from . import research_engine as engine
router=APIRouter(prefix='/api/research',tags=['Research Experiments'])
class RunRequest(BaseModel):
 experiment:str
 seed:int=42
 samples:int=Field(default=120,ge=20,le=500)
 repeats:int=Field(default=5,ge=1,le=30)
 parameters:dict[str,Any]=Field(default_factory=dict)
class AblationRequest(BaseModel):
 experiment:str
 seed:int=42
 samples:int=Field(default=120,ge=20,le=500)
 repeats:int=Field(default=5,ge=1,le=30)
@router.get('/catalog')
def catalog():return engine.catalog()
@router.post('/run')
def run(req:RunRequest):
 try:return engine.run(req.experiment,req.seed,req.samples,req.parameters,req.repeats)
 except ValueError as exc:raise HTTPException(status_code=422,detail=str(exc)) from exc
@router.post('/ablation')
def ablation(req:AblationRequest):
 try:return engine.ablation(req.experiment,req.seed,req.samples,req.repeats)
 except ValueError as exc:raise HTTPException(status_code=422,detail=str(exc)) from exc
