# File Name: advanced_api.py
# Project: CyberLab AI
# Description: Validated FastAPI router for defensive analysis and optional trained ML evidence.
from typing import Any,Dict,List
from fastapi import APIRouter,HTTPException
from pydantic import BaseModel,Field
from . import advanced_room_engine as eng
router=APIRouter(prefix='/api/advanced',tags=['Advanced Defensive Rooms'])
class TextReq(BaseModel):text:str=Field(default='',max_length=50000)
class QueryReq(BaseModel):query:str=Field(default='',max_length=50000)
class PasswordReq(BaseModel):password:str=Field(default='',max_length=1024)
class ArtifactReq(BaseModel):artifact:Dict[str,Any]=Field(default_factory=dict)
class EventsReq(BaseModel):events:List[Dict[str,Any]]=Field(default_factory=list,max_length=5000)
class CasesReq(BaseModel):cases:List[Dict[str,Any]]=Field(default_factory=list,max_length=200)
class BrandReq(BaseModel):
 host:str=Field(default='',max_length=255)
 official_domains:List[str]=Field(default_factory=list,max_length=100)
class InvestigateReq(BaseModel):
 room:str=Field(...,max_length=32)
 payload:Dict[str,Any]=Field(default_factory=dict)
 features:Dict[str,Any]=Field(default_factory=dict)
@router.get('/capabilities')
def capabilities():return {'version':eng.VERSION,'rooms':['xss','sqli','password','malware','propagation','ransomware','social','credentials','phishing','brand-guard','exposure'],'trained_ml':'optional: requires compatible model artifact and feature schema','safety':'Supplied/local/simulated defensive evidence only'}
@router.post('/xss/analyze')
def xss(r:TextReq):return eng.xss(r.text)
@router.post('/sqli/analyze')
def sqli(r:QueryReq):return eng.sqli(r.query)
@router.post('/password/analyze')
def password(r:PasswordReq):return eng.password(r.password)
@router.post('/malware/analyze')
def malware(r:ArtifactReq):return eng.malware(r.artifact)
@router.post('/propagation/analyze')
def propagation(r:EventsReq):return eng.propagation(r.events)
@router.post('/ransomware/analyze')
def ransomware(r:EventsReq):return eng.ransomware(r.events)
@router.post('/social/analyze')
def social(r:TextReq):return eng.social(r.text)
@router.post('/credentials/analyze')
def credentials(r:EventsReq):return eng.credentials(r.events)
@router.post('/correlate')
def correlate(r:CasesReq):return eng.correlate(r.cases)
@router.post('/phishing/message')
def phishing_message(r:TextReq):return eng.phishing_message(r.text)
@router.post('/phishing/brand-guard')
def brand_guard(r:BrandReq):return eng.brand_guard(r.host,r.official_domains)
@router.post('/exposure/analyze')
def exposure(r:EventsReq):return eng.exposure(r.events)
@router.post('/investigate')
def investigate(r:InvestigateReq):
 try:return eng.investigate(r.room,r.payload,r.features)
 except ValueError as exc:raise HTTPException(status_code=422,detail=str(exc)) from exc

# v26: evidence-grounded SOC explanation for a supplied room result.
class SOCFindingReq(BaseModel):
 finding:Dict[str,Any]=Field(default_factory=dict)
 analyst_context:Dict[str,Any]=Field(default_factory=dict)
@router.post('/soc/analyze')
def soc_analyze(r:SOCFindingReq):
 from .ai_explanation import analyze_defensive_finding
 return analyze_defensive_finding(r.finding,r.analyst_context)
