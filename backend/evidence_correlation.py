# ============================================================

# File Name: evidence_correlation.py

# Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection

# Description: Evidence-aware multi-source correlation engine combining URL, OSINT,

# domain/RDAP, SSL/TLS, threat intelligence, ML, XAI and risk results without

# fabricating missing evidence.

# Version: 3.0.0

# ============================================================

from __future__ import annotations

from datetime import datetime,timezone

from hashlib import sha256

import json

import math

ENGINE_VERSION="3.0.0"

SOURCE_RELIABILITY={"Threat Intelligence":0.95,"Domain OSINT":0.90,"SSL/TLS":0.90,"DNS / OSINT":0.85,"IP Analysis":0.85,"Email Security":0.75,"URL Analysis":0.75,"Machine Learning":0.75,"XAI":0.70,"Risk Engine":0.80,"Relationship Engine":0.85}

SEVERITY_WEIGHT={"critical":1.00,"high":0.85,"medium":0.60,"low":0.35,"info":0.15}

def _now():return datetime.now(timezone.utc).isoformat()

def _num(v,default=None):

    try:

        n=float(v)

        return n if math.isfinite(n) else default

    except (TypeError,ValueError):return default

def _bool(obj,key):return isinstance(obj,dict) and obj.get(key) is True

def _available(obj,*keys):return isinstance(obj,dict) and any(obj.get(k) is True for k in keys)

def _fingerprint(data):

    raw=json.dumps(data,sort_keys=True,ensure_ascii=False,default=str,separators=(",",":"))

    return sha256(raw.encode("utf-8")).hexdigest()

def _item(source,finding,direction="supporting",severity="info",value=None,reliability=None,evidence_id=None):

    severity=str(severity or "info").lower()

    reliability=_num(reliability,SOURCE_RELIABILITY.get(source,0.70))

    reliability=max(0.0,min(1.0,reliability))

    payload={"source":str(source),"finding":str(finding),"direction":direction,"severity":severity,"value":value,"reliability":round(reliability,3)}

    payload["evidence_id"]=evidence_id or "EC-"+sha256(json.dumps(payload,sort_keys=True,default=str).encode()).hexdigest()[:10].upper()

    return payload

def _dedupe(items):

    out=[];seen=set()

    for item in items:

        key=(str(item.get("source","")),str(item.get("finding","")),json.dumps(item.get("value"),sort_keys=True,default=str))

        if key not in seen:seen.add(key);out.append(item)

    return out

def _normalize_evidence(items,direction):
    out=[]
    for item in items:
        if not isinstance(item,dict):continue
        x=dict(item);x["direction"]=direction;x["category"]=str(x.get("source") or "Unknown")
        x["confidence"]=round(float(x.get("reliability",0.70))*100,1);x["relationship_ready"]=True;out.append(x)
    return out

def _relationship_hints(features,osint,domain_info,ssl_info,threat_intel):
    hints=[];host=osint.get("host") or domain_info.get("domain")
    ips=osint.get("resolved_ips") or []
    if isinstance(ips,str):ips=[ips]
    for ip in ips:
        if host and ip:hints.append({"source":str(host),"target":str(ip),"relation":"resolves_to","evidence_source":"DNS / OSINT"})
    for key,relation in (("ns_records","uses_nameserver"),("mx_records","uses_mail_server")):
        values=osint.get(key) or []
        if isinstance(values,str):values=[values]
        for value in values:
            if isinstance(value,dict):value=value.get("value") or value.get("target") or value.get("host") or value.get("exchange")
            if host and value:hints.append({"source":str(host),"target":str(value).rstrip("."),"relation":relation,"evidence_source":"DNS / OSINT"})
    registrar=domain_info.get("registrar") or domain_info.get("registrar_name")
    if host and registrar:hints.append({"source":str(host),"target":str(registrar),"relation":"registered_to","evidence_source":"Domain OSINT"})
    cert=ssl_info.get("certificate") if isinstance(ssl_info.get("certificate"),dict) else {}
    cert_id=cert.get("serial_number") or ssl_info.get("serial_number") or cert.get("subject") or ssl_info.get("subject")
    if host and cert_id:hints.append({"source":str(host),"target":str(cert_id),"relation":"secured_by","evidence_source":"SSL/TLS"})
    if threat_intel and threat_intel.get("lookup_performed") is True:
        provider=threat_intel.get("provider") or threat_intel.get("source") or "Threat Intelligence"
        if host:hints.append({"source":str(host),"target":str(provider),"relation":"observed_by","evidence_source":"Threat Intelligence"})
    seen=set();out=[]
    for h in hints:
        key=(h["source"],h["target"],h["relation"])
        if key not in seen:seen.add(key);out.append(h)
    return out

def _strength(items):

    total=0.0

    for item in items:

        rel=_num(item.get("reliability"),0.70)

        sev=SEVERITY_WEIGHT.get(str(item.get("severity","info")).lower(),0.15)

        total+=rel*sev

    return total

def _ml_probability(ml):

    value=_num(ml.get("phishing_probability")) if isinstance(ml,dict) else None

    if value is None:return None

    if 0<=value<=1:value*=100

    return max(0.0,min(100.0,value))

def _source_status(features,osint,domain_info,ssl_info,threat_intel,ml,xai):

    ti_status=str(threat_intel.get("status") or "").lower() if isinstance(threat_intel,dict) else ""

    return {"url_features":bool(features),"dns_ip_osint":_available(osint,"lookup_performed","dns_lookup_performed"),"domain_rdap":_available(domain_info,"lookup_performed"),"ssl_tls":_available(ssl_info,"checked","lookup_performed"),"threat_intelligence":_available(threat_intel,"lookup_performed") and ti_status in {"available","checked","completed"},"machine_learning":bool(ml) and ml.get("model_loaded",True) is not False,"xai":bool(xai) and xai.get("available",True) is not False}

def correlate(url_features=None,osint=None,domain_info=None,ssl_info=None,threat_intel=None,ml=None,risk=None,xai=None):

    url_features=url_features or {};osint=osint or {};domain_info=domain_info or {};ssl_info=ssl_info or {};threat_intel=threat_intel or {};ml=ml or {};risk=risk or {};xai=xai or {}

    features=url_features.get("features") if isinstance(url_features,dict) and isinstance(url_features.get("features"),dict) else url_features

    features=features if isinstance(features,dict) else {}

    supporting=[];conflicting=[];neutral=[];gaps=[]

    for c in risk.get("contributions") or []:

        if isinstance(c,dict):supporting.append(_item(c.get("source","Risk Engine"),c.get("indicator","Risk indicator"),"supporting",c.get("severity","info"),c.get("evidence")))

    https=features.get("uses_https",features.get("has_https"))

    if https is True:neutral.append(_item("URL Analysis","HTTPS is used. Encryption is useful context but does not establish site legitimacy.","neutral","info",True,0.55))

    spf=osint.get("spf") if isinstance(osint.get("spf"),dict) else {}

    dmarc=osint.get("dmarc") if isinstance(osint.get("dmarc"),dict) else {}

    if spf.get("present") is True:neutral.append(_item("Email Security","SPF record is present.","neutral","info",spf.get("records"),0.70))

    if dmarc.get("present") is True:neutral.append(_item("Email Security","DMARC record is present.","neutral","info",dmarc.get("policy"),0.75))

    ssl_checked=_available(ssl_info,"checked","lookup_performed")

    ssl_valid=ssl_info.get("valid",ssl_info.get("certificate_valid"))

    hostname_valid=ssl_info.get("hostname_valid",ssl_info.get("hostname_match"))

    if ssl_checked and ssl_valid is True:neutral.append(_item("SSL/TLS","TLS certificate validation succeeded. This confirms transport identity checks, not overall legitimacy.","neutral","info",True,0.70))

    if ssl_checked and hostname_valid is True:neutral.append(_item("SSL/TLS","Certificate hostname matches the analyzed host.","neutral","info",True,0.70))

    if _available(domain_info,"lookup_performed"):

        age=_num(domain_info.get("domain_age_days"))

        if age is not None and age>=365:conflicting.append(_item("Domain OSINT",f"Domain age is approximately {int(age)} days; this is contextual evidence against a newly-created-domain hypothesis.","conflicting","low",age,0.70))

    ti_available=_source_status(features,osint,domain_info,ssl_info,threat_intel,ml,xai)["threat_intelligence"]

    if ti_available:

        malicious=_num(threat_intel.get("malicious_detections",threat_intel.get("malicious")))

        suspicious=_num(threat_intel.get("suspicious_detections",threat_intel.get("suspicious")))

        if malicious==0 and suspicious==0:neutral.append(_item("Threat Intelligence","Available threat-intelligence report contains no malicious or suspicious detections. This is not proof of safety.","neutral","info",{"malicious":0,"suspicious":0},0.80))

    source_status=_source_status(features,osint,domain_info,ssl_info,threat_intel,ml,xai)

    labels={"url_features":"URL feature evidence unavailable","dns_ip_osint":"DNS/IP OSINT unavailable","domain_rdap":"Domain/RDAP evidence unavailable","ssl_tls":"SSL/TLS evidence unavailable","threat_intelligence":"Threat-intelligence evidence unavailable","machine_learning":"ML inference unavailable","xai":"Model explanation unavailable"}

    for key,is_available in source_status.items():

        if not is_available:gaps.append({"source":key,"reason":labels[key],"treated_as_benign":False})

    mlp=_ml_probability(ml);rs=_num(risk.get("risk_score"))

    if mlp is not None:

        if mlp>=70:supporting.append(_item("Machine Learning",f"Model phishing probability is {mlp:.2f}%.","supporting","high",mlp))

        elif mlp<=30:conflicting.append(_item("Machine Learning",f"Model phishing probability is {mlp:.2f}%; model output leans legitimate, subject to model limitations.","conflicting","medium",mlp))

        else:neutral.append(_item("Machine Learning",f"Model phishing probability is inconclusive at {mlp:.2f}%.","neutral","medium",mlp))

    if isinstance(xai,dict) and source_status["xai"]:

        top=xai.get("top_features") or xai.get("features") or []

        if top:neutral.append(_item("XAI",f"Model explanation returned {len(top)} feature contribution item(s).","neutral","info",top[:5]))

    supporting=_dedupe(supporting);conflicting=_dedupe(conflicting);neutral=_dedupe(neutral)

    coverage=round(sum(1 for v in source_status.values() if v)/len(source_status)*100) if source_status else 0

    support_strength=_strength(supporting);conflict_strength=_strength(conflicting);total=support_strength+conflict_strength

    agreement=round(100*support_strength/total) if total else 50

    directional_certainty=abs(agreement-50)*2

    confidence=round(max(0,min(100,coverage*0.60+directional_certainty*0.40)))

    if rs is None:assessment="Insufficient risk-engine data"

    elif rs>=70:assessment="High-risk phishing indicators detected"

    elif rs>=40:assessment="Suspicious indicators require analyst verification"

    else:assessment="No strong phishing indicators detected from currently available evidence"

    conflict_state="mixed" if supporting and conflicting else "supporting_only" if supporting else "conflicting_only" if conflicting else "insufficient_directional_evidence"
    normalized_evidence={"supporting":_normalize_evidence(supporting,"supporting"),"conflicting":_normalize_evidence(conflicting,"conflicting"),"neutral":_normalize_evidence(neutral,"neutral")}
    relationship_hints=_relationship_hints(features,osint,domain_info,ssl_info,threat_intel)

    result={"engine":"evidence_correlation","engine_version":ENGINE_VERSION,"generated_at":_now(),"final_assessment":assessment,"risk_score":rs,"risk_level":risk.get("risk_level"),"ml_phishing_probability":mlp,"confidence":{"score":confidence,"level":"High" if confidence>=75 else "Medium" if confidence>=50 else "Low","evidence_agreement":agreement,"coverage":coverage,"directional_certainty":round(directional_certainty),"interpretation":"Confidence reflects evidence availability and directional agreement; it is not phishing probability."},"correlation":{"state":conflict_state,"support_strength":round(support_strength,3),"conflict_strength":round(conflict_strength,3)},"supporting_evidence":supporting,"conflicting_evidence":conflicting,"neutral_context":neutral,"evidence_gaps":gaps,"source_status":source_status,"counts":{"supporting":len(supporting),"conflicting":len(conflicting),"neutral":len(neutral),"gaps":len(gaps)},"normalized_evidence":normalized_evidence,"relationship_hints":relationship_hints,"relationship_engine":{"compatible":True,"schema":"nodes_edges_v1","hint_count":len(relationship_hints)},"limitations":["Correlation is a defensive investigation aid, not proof of maliciousness.","Unavailable evidence is not treated as benign evidence.","HTTPS, SPF, DMARC or a valid TLS certificate alone do not establish legitimacy.","Threat-intelligence non-detection does not prove that a target is safe.","ML and XAI outputs are supporting evidence and remain subject to model limitations."]}

    result["evidence_fingerprint"]=_fingerprint(result)

    return result

def verify_fingerprint(result):

    if not isinstance(result,dict) or not result.get("evidence_fingerprint"):return False

    supplied=str(result.get("evidence_fingerprint"));copy=dict(result);copy.pop("evidence_fingerprint",None)

    return supplied==_fingerprint(copy)

def build_relationship_graph(url=None,url_features=None,osint=None,domain_info=None,ssl_info=None,threat_intel=None,ml=None,risk=None,xai=None,case=None):
    correlation=correlate(url_features,osint,domain_info,ssl_info,threat_intel,ml,risk,xai)
    try:
        from .relationship_engine import build_graph
    except ImportError:
        from relationship_engine import build_graph
    return build_graph(url,url_features=url_features,osint=osint,domain_info=domain_info,ssl_info=ssl_info,threat_intel=threat_intel,ml=ml,xai=xai,correlation=correlation,case=case)

def capabilities():
    return {"engine_version":ENGINE_VERSION,"multi_source_correlation":True,"evidence_gaps":True,"conflict_detection":True,"neutral_context":True,"source_reliability":True,"severity_weighting":True,"confidence":True,"fingerprinting":True,"fingerprint_verification":True,"normalized_evidence_schema":True,"relationship_hints":True,"relationship_engine_compatible":True,"direct_graph_generation":True,"fabricates_missing_evidence":False}
