# ============================================================

# File Name: case_engine.py

# Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection

# Description: Evidence-aware investigation case management engine for phishing analysis.

# Version: 1.0.0

# ============================================================

from __future__ import annotations

from copy import deepcopy

from datetime import datetime,timezone

from hashlib import sha256

from threading import RLock

from uuid import uuid4

import json

RELATIONSHIP_ENGINE_VERSION="1.0.0"



ENGINE_VERSION="2.0.0"

VALID_STATUSES=("New","Investigating","Evidence Collected","AI Analysis","Analyst Review","Report Generated","Closed")

VALID_SEVERITIES=("Info","Low","Medium","High","Critical")

_CASES={}

_LOCK=RLock()



def _now():

    return datetime.now(timezone.utc).isoformat()



def _fingerprint(data):

    raw=json.dumps(data,sort_keys=True,ensure_ascii=False,default=str,separators=(",",":"))

    return sha256(raw.encode("utf-8")).hexdigest()



def _clean(value,limit=4000):

    if value is None:return None

    text=str(value).strip()

    return text[:limit]



def _severity(value):

    text=str(value or "Info").strip().title()

    return text if text in VALID_SEVERITIES else "Info"



def _status(value):

    text=str(value or "New").strip()

    return text if text in VALID_STATUSES else "New"



def _event(case,event,details=None,actor="system"):

    item={

        "event_id":"EVT-"+uuid4().hex[:12].upper(),

        "timestamp":_now(),

        "event":str(event),

        "actor":str(actor or "system"),

        "details":deepcopy(details or {})

    }

    case["timeline"].append(item)

    case["updated_at"]=item["timestamp"]

    return item



def _refresh(case):

    evidence=case.get("evidence") or []

    iocs=case.get("iocs") or []

    case["statistics"]={

        "evidence_count":len(evidence),

        "ioc_count":len(iocs),

        "note_count":len(case.get("notes") or []),

        "timeline_events":len(case.get("timeline") or [])

    }

    immutable={

        "case_id":case.get("case_id"),

        "target":case.get("target"),

        "created_at":case.get("created_at"),

        "status":case.get("status"),

        "severity":case.get("severity"),

        "evidence":evidence,

        "iocs":iocs,

        "correlation":case.get("correlation"),

        "risk":case.get("risk"),

        "ml":case.get("ml")

    }

    case["evidence_fingerprint"]=_fingerprint(immutable)

    return case



def create_case(target,case_type="Phishing Investigation",title=None,analyst=None,severity="Info",metadata=None):

    target=_clean(target,800)

    if not target:raise ValueError("Target is required.")

    now=_now()

    case_id="CASE-"+datetime.now(timezone.utc).strftime("%Y%m%d")+"-"+uuid4().hex[:8].upper()

    case={

        "case_id":case_id,

        "title":_clean(title,300) or "AI/OSINT Phishing Investigation",

        "case_type":_clean(case_type,200) or "Phishing Investigation",

        "target":target,

        "analyst":_clean(analyst,200),

        "status":"New",

        "severity":_severity(severity),

        "created_at":now,

        "updated_at":now,

        "closed_at":None,

        "metadata":deepcopy(metadata or {}),

        "evidence":[],

        "iocs":[],

        "notes":[],

        "timeline":[],

        "risk":None,

        "ml":None,

        "xai":None,

        "correlation":None,

        "report":None,

        "statistics":{},

        "evidence_fingerprint":None,

        "engine_version":ENGINE_VERSION

    }

    _event(case,"Case created",{"target":target,"type":case["case_type"]},analyst or "system")

    _refresh(case)

    with _LOCK:_CASES[case_id]=case

    return deepcopy(case)



def get_case(case_id):

    with _LOCK:

        case=_CASES.get(str(case_id))

        return deepcopy(case) if case else None



def list_cases(status=None,severity=None,limit=100):

    with _LOCK:cases=list(_CASES.values())

    if status:cases=[c for c in cases if c.get("status")==status]

    if severity:cases=[c for c in cases if c.get("severity")==_severity(severity)]

    cases.sort(key=lambda c:c.get("updated_at",""),reverse=True)

    return deepcopy(cases[:max(1,min(int(limit),500))])



def update_status(case_id,status,actor="system"):

    status=_status(status)

    with _LOCK:

        case=_CASES.get(str(case_id))

        if not case:raise KeyError("Case not found.")

        old=case["status"]

        case["status"]=status

        if status=="Closed":case["closed_at"]=_now()

        elif old=="Closed":case["closed_at"]=None

        _event(case,"Case status changed",{"from":old,"to":status},actor)

        _refresh(case)

        return deepcopy(case)



def set_severity(case_id,severity,actor="system"):

    severity=_severity(severity)

    with _LOCK:

        case=_CASES.get(str(case_id))

        if not case:raise KeyError("Case not found.")

        old=case["severity"]

        case["severity"]=severity

        _event(case,"Case severity changed",{"from":old,"to":severity},actor)

        _refresh(case)

        return deepcopy(case)



def add_evidence(case_id,source,finding,value=None,severity="Info",evidence_id=None,metadata=None,actor="system"):

    with _LOCK:

        case=_CASES.get(str(case_id))

        if not case:raise KeyError("Case not found.")

        evidence_id=_clean(evidence_id,100) or "EVID-"+uuid4().hex[:12].upper()

        if any(x.get("evidence_id")==evidence_id for x in case["evidence"]):

            return deepcopy(next(x for x in case["evidence"] if x.get("evidence_id")==evidence_id))

        item={

            "evidence_id":evidence_id,

            "timestamp":_now(),

            "source":_clean(source,200) or "Unknown",

            "finding":_clean(finding,2000) or "Evidence collected",

            "value":deepcopy(value),

            "severity":_severity(severity),

            "metadata":deepcopy(metadata or {})

        }

        item["fingerprint"]=_fingerprint(item)

        case["evidence"].append(item)

        if case["status"]=="New":case["status"]="Investigating"

        _event(case,"Evidence added",{"evidence_id":evidence_id,"source":item["source"]},actor)

        _refresh(case)

        return deepcopy(item)



def add_ioc(case_id,ioc_type,value,source=None,confidence=None,metadata=None,actor="system"):

    value=_clean(value,2000)

    if not value:raise ValueError("IOC value is required.")

    with _LOCK:

        case=_CASES.get(str(case_id))

        if not case:raise KeyError("Case not found.")

        key=(str(ioc_type).lower(),value.lower())

        for item in case["iocs"]:

            if (str(item.get("type")).lower(),str(item.get("value")).lower())==key:return deepcopy(item)

        item={

            "ioc_id":"IOC-"+uuid4().hex[:12].upper(),

            "type":_clean(ioc_type,100) or "unknown",

            "value":value,

            "source":_clean(source,200),

            "confidence":confidence,

            "first_seen":_now(),

            "metadata":deepcopy(metadata or {})

        }

        case["iocs"].append(item)

        _event(case,"IOC added",{"ioc_id":item["ioc_id"],"type":item["type"]},actor)

        _refresh(case)

        return deepcopy(item)



def add_note(case_id,note,analyst=None):

    note=_clean(note,8000)

    if not note:raise ValueError("Note cannot be empty.")

    with _LOCK:

        case=_CASES.get(str(case_id))

        if not case:raise KeyError("Case not found.")

        item={"note_id":"NOTE-"+uuid4().hex[:10].upper(),"timestamp":_now(),"analyst":_clean(analyst,200),"text":note}

        case["notes"].append(item)

        _event(case,"Analyst note added",{"note_id":item["note_id"]},analyst or "analyst")

        _refresh(case)

        return deepcopy(item)



def attach_analysis(case_id,risk=None,ml=None,xai=None,correlation=None,actor="system"):

    with _LOCK:

        case=_CASES.get(str(case_id))

        if not case:raise KeyError("Case not found.")

        if risk is not None:

            case["risk"]=deepcopy(risk)

            level=str((risk or {}).get("risk_level") or "").title()

            if level in VALID_SEVERITIES:case["severity"]=level

        if ml is not None:case["ml"]=deepcopy(ml)

        if xai is not None:case["xai"]=deepcopy(xai)

        if correlation is not None:case["correlation"]=deepcopy(correlation)

        case["status"]="AI Analysis"

        _event(case,"AI/OSINT analysis attached",{

            "risk_score":(risk or {}).get("risk_score") if isinstance(risk,dict) else None,

            "ml_probability":(ml or {}).get("phishing_probability") if isinstance(ml,dict) else None,

            "correlation_confidence":((correlation or {}).get("confidence") or {}).get("score") if isinstance(correlation,dict) else None

        },actor)

        _refresh(case)

        return deepcopy(case)




def attach_relationship_graph(case_id,graph,actor="system"):
    if not isinstance(graph,dict):raise ValueError("Relationship graph must be a dictionary.")
    if not isinstance(graph.get("nodes"),list) or not isinstance(graph.get("edges"),list):raise ValueError("Relationship graph requires nodes and edges lists.")
    with _LOCK:
        case=_CASES.get(str(case_id))
        if not case:raise KeyError("Case not found.")
        case["relationship_graph"]=deepcopy(graph)
        _event(case,"Relationship graph attached",{"node_count":len(graph["nodes"]),"edge_count":len(graph["edges"]),"graph_fingerprint":graph.get("graph_fingerprint")},actor)
        _refresh(case)
        return deepcopy(case)

def build_relationship_graph(case_id,url_features=None,osint=None,domain_info=None,ssl_info=None,threat_intel=None,actor="system"):
    with _LOCK:
        case=_CASES.get(str(case_id))
        if not case:raise KeyError("Case not found.")
        snapshot=deepcopy(case)
    try:
        from .relationship_engine import build_graph
    except ImportError:
        from relationship_engine import build_graph
    graph=build_graph(snapshot.get("target"),url_features=url_features,osint=osint,domain_info=domain_info,ssl_info=ssl_info,threat_intel=threat_intel,ml=snapshot.get("ml"),xai=snapshot.get("xai"),correlation=snapshot.get("correlation"),case=snapshot)
    attach_relationship_graph(case_id,graph,actor)
    return deepcopy(graph)

def get_relationship_graph(case_id):
    case=get_case(case_id)
    if not case:raise KeyError("Case not found.")
    return deepcopy(case.get("relationship_graph"))

def verify_relationship_graph(case_id):
    case=get_case(case_id)
    if not case:raise KeyError("Case not found.")
    graph=case.get("relationship_graph")
    if not graph:return {"case_id":case_id,"valid":False,"reason":"No relationship graph attached."}
    try:
        from .relationship_engine import verify_graph
    except ImportError:
        from relationship_engine import verify_graph
    result=verify_graph(graph);result["case_id"]=case_id;return result

def relationship_summary(case_id):
    graph=get_relationship_graph(case_id)
    if not graph:return {"case_id":case_id,"available":False,"node_count":0,"edge_count":0}
    s=graph.get("summary") or {}
    return {"case_id":case_id,"available":True,"node_count":s.get("node_count",len(graph.get("nodes") or [])),"edge_count":s.get("edge_count",len(graph.get("edges") or [])),"node_types":deepcopy(s.get("node_types") or {}),"most_connected":deepcopy(s.get("most_connected") or []),"graph_fingerprint":graph.get("graph_fingerprint"),"engine_version":graph.get("engine_version")}

def mark_report_generated(case_id,report_metadata=None,actor="system"):

    with _LOCK:

        case=_CASES.get(str(case_id))

        if not case:raise KeyError("Case not found.")

        case["report"]={"generated_at":_now(),"metadata":deepcopy(report_metadata or {})}

        case["status"]="Report Generated"

        _event(case,"Investigation report generated",case["report"],actor)

        _refresh(case)

        return deepcopy(case)



def timeline(case_id):

    case=get_case(case_id)

    if not case:raise KeyError("Case not found.")

    return case["timeline"]



def verify_evidence(case_id):

    case=get_case(case_id)

    if not case:raise KeyError("Case not found.")

    failures=[]

    for item in case.get("evidence",[]):

        stored=item.get("fingerprint")

        data={k:v for k,v in item.items() if k!="fingerprint"}

        if stored!=_fingerprint(data):failures.append(item.get("evidence_id"))

    return {"case_id":case_id,"valid":not failures,"failed_evidence_ids":failures,"checked":len(case.get("evidence",[]))}



def summary(case_id):

    case=get_case(case_id)

    if not case:raise KeyError("Case not found.")

    correlation=case.get("correlation") or {}

    confidence=correlation.get("confidence") or {}

    return {

        "case_id":case["case_id"],

        "title":case["title"],

        "target":case["target"],

        "status":case["status"],

        "severity":case["severity"],

        "risk_score":(case.get("risk") or {}).get("risk_score"),

        "ml_phishing_probability":(case.get("ml") or {}).get("phishing_probability"),

        "correlation_confidence":confidence.get("score"),

        "evidence_count":len(case.get("evidence") or []),

        "ioc_count":len(case.get("iocs") or []),

        "evidence_fingerprint":case.get("evidence_fingerprint"),

        "updated_at":case.get("updated_at")

    }



def export_case(case_id):

    case=get_case(case_id)

    if not case:raise KeyError("Case not found.")

    return json.dumps(case,indent=2,ensure_ascii=False,default=str)



def clear_cases():

    with _LOCK:

        count=len(_CASES)

        _CASES.clear()

    return {"cleared":count}



def capabilities():

    return {

        "engine_version":ENGINE_VERSION,

        "case_lifecycle":True,

        "evidence_management":True,

        "ioc_management":True,

        "analyst_notes":True,

        "timeline":True,

        "risk_ml_xai_correlation_attachment":True,

        "evidence_fingerprinting":True,

        "persistent_storage":False,

        "note":"Current engine is in-memory. SQLite/PostgreSQL persistence can be added without changing the public case workflow."

    }