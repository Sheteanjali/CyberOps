# File Name: advanced_room_engine.py
# Project: CyberLab AI
# Description: Evidence-grounded defensive room analysis, optional trained ML inference and SOC guidance.
from __future__ import annotations
import hashlib,json,math,os,re,time
from collections import Counter,defaultdict
from datetime import datetime,timezone
from difflib import SequenceMatcher
from pathlib import Path
from typing import Any,Dict,List
VERSION='25.0.0'
COMMON={'password','password123','123456','12345678','qwerty','admin','welcome','letmein'}
def now():return datetime.now(timezone.utc).isoformat()
def clamp(x):return max(0,min(100,int(round(x))))
def fingerprint(obj):return hashlib.sha256(json.dumps(obj,sort_keys=True,default=str,ensure_ascii=False).encode()).hexdigest()
def _sig(label,weight,source='supplied artifact',detail=''):
 return {'indicator':label,'weight':weight,'source':source,'detail':detail}
def result(room,signals,actions,coverage=0,extra=None):
 score=clamp(sum(s['weight'] for s in signals if s['weight']>0)-sum(abs(s['weight']) for s in signals if s['weight']<0)); confidence=clamp(15+min(60,coverage*12)+min(20,len(signals)*3)) if coverage else 10
 evidence=[dict(s) for s in signals]; payload={'engine_version':VERSION,'room':room,'risk_score':score,'evidence_confidence':confidence,'signals':[s['indicator'] for s in signals],'evidence':evidence,'defensive_actions':actions,'evidence_gaps':([] if coverage>=3 else ['Additional independent evidence sources required']),'analysis_method':'deterministic evidence rules; not a trained AI model','generated_at':now()}
 payload.update(extra or {});payload['analysis_id']=fingerprint({'room':room,'evidence':evidence,'extra':extra})[:16];return payload
def _matches(s,rules):
 return [_sig(name,weight,detail='Pattern matched in supplied content') for name,pat,weight in rules if re.search(pat,s,re.I|re.S)]
def xss(code):
 s=code or '';signals=_matches(s,[('unsafe HTML sink',r'\.innerHTML\s*=|\.outerHTML\s*=',28),('document.write sink',r'document\.write\s*\(',26),('dynamic code execution',r'\beval\s*\(|new\s+Function\s*\(',32),('inline event handler',r'\bon(?:load|error|click)\s*=',12),('script markup',r'<\s*script\b',12)])
 if re.search(r'\.textContent\s*=|createTextNode\s*\(',s,re.I):signals.append(_sig('safer text sink observed',-10))
 return result('xss',signals,['Trace untrusted input to DOM sinks','Use contextual encoding and safe DOM APIs','Apply CSP as defense in depth'],int(bool(s)),{'limitations':['Pattern-based source inspection cannot prove exploitability']})
def sqli(query):
 q=query or '';signals=_matches(q,[('SQL string concatenation',r'\b(?:select|insert|update|delete)\b[^\n]*(?:\+|\|\|)',28),('interpolated SQL',r'\b(?:select|insert|update|delete)\b[^\n]*(?:\$\{|\{\w+\})',27),('SQL tautology indicator',r'\bor\s+[\'\"]?\w+[\'\"]?\s*=\s*[\'\"]?\w+',18),('SQL comment token',r'--|/\*',8)])
 if re.search(r'\?|:\w+|%s|\$\d+',q):signals.append(_sig('parameter placeholder observed',-15))
 return result('sqli',signals,['Use prepared statements with bound parameters','Apply least-privilege database permissions','Avoid exposing SQL errors'],int(bool(q)),{'query_structure_changed':'not executed','limitations':['Static heuristic only; no SQL is executed']})
def password(pw):
 p=pw or '';classes=sum(bool(re.search(p,pw or '')) for p in [r'[a-z]',r'[A-Z]',r'\d',r'[^A-Za-z0-9]']);pool=(26 if re.search('[a-z]',p) else 0)+(26 if re.search('[A-Z]',p) else 0)+(10 if re.search(r'\d',p) else 0)+(33 if re.search('[^A-Za-z0-9]',p) else 0);entropy=len(p)*math.log2(pool) if pool else 0
 patterns=[]
 if p.lower() in COMMON or any(w in p.lower() for w in ('password','qwerty','letmein')):patterns.append('common or predictable string')
 if re.search(r'(.)\1{2,}',p):patterns.append('repeated characters')
 if re.search(r'1234|abcd|qwer|9876',p,re.I):patterns.append('sequence')
 score=clamp(len(p)*4+classes*7+min(entropy,80)*.3-len(patterns)*22)
 return {'engine_version':VERSION,'room':'password','strength_score':score,'estimated_entropy_bits':round(entropy,1),'entropy_caution':'Character-pool entropy is an upper-bound approximation, not measured cracking time','length':len(p),'character_classes':classes,'patterns':patterns,'recommendations':['Use long unique passwords or passphrases','Use a password manager','Enable phishing-resistant MFA'],'privacy_note':'Never store or log raw passwords. Do not send real credentials to a demo server.','generated_at':now()}
def malware(artifact):
 a=artifact or {};imports=' '.join(map(str,a.get('imports',[]) or [])).lower();strings=' '.join(map(str,a.get('strings',[]) or [])).lower();signals=[]
 try:entropy=float(a.get('entropy',0) or 0)
 except (ValueError,TypeError):entropy=0
 if entropy>=7.2:signals.append(_sig('high file entropy',20))
 for token,weight in [('powershell',12),('rundll32',10),('regsvr32',10),('schtasks',12),('virtualalloc',12),('writeprocessmemory',18)]:
  if token in imports or token in strings:signals.append(_sig('capability indicator: '+token,weight))
 iocs=a.get('iocs',[]) or []
 if iocs:signals.append(_sig('supplied IOCs',min(20,len(iocs)*4)))
 dna=fingerprint({'imports':sorted(a.get('imports',[]) or []),'strings':sorted((a.get('strings',[]) or []))[:100],'sections':a.get('sections',[])})
 return result('malware',signals,['Preserve sample hash and evidence','Use isolated static triage','Correlate IOCs with endpoint evidence'],sum(k in a for k in ('entropy','imports','strings','iocs')),{'malware_dna':dna,'static_only':True,'limitations':['Capability strings alone do not establish malware behavior']})
def propagation(events):
 edges=[];hosts=set()
 for e in events or []:
  s=str(e.get('source') or '');d=str(e.get('destination') or '')
  if s and d:edges.append({'source':s,'destination':d,'time':str(e.get('time') or '')});hosts.update((s,d))
 out=Counter(e['source'] for e in edges);signals=[_sig('observed host-to-host edges',min(55,len(edges)*7))] if edges else []
 return result('propagation',signals,['Segment affected hosts','Review endpoint and network telemetry','Preserve event provenance'],int(bool(edges)),{'graph':{'nodes':sorted(hosts),'edges':edges},'highest_outbound_host':out.most_common(1)[0][0] if out else None,'highest_outbound_count':out.most_common(1)[0][1] if out else 0})
def ransomware(events):
 events=events or [];ordered=sorted([{'time':str(e.get('time') or ''),'host':str(e.get('host') or 'unknown'),'type':str(e.get('type') or 'event').lower()} for e in events],key=lambda e:e['time']);affected={'file_change','rename','encrypt_like','ransom_note','canary_change'};files=sum(e['type'] in {'file_change','rename','encrypt_like'} for e in ordered);notes=sum(e['type']=='ransom_note' for e in ordered);canaries=sum(e['type']=='canary_change' for e in ordered);hosts={e['host'] for e in ordered if e['type'] in affected};isolated={e['host'] for e in ordered if e['type']=='isolate'};earliest=next((e['host'] for e in ordered if e['type'] in affected),None);signals=[]
 if files:signals.append(_sig('rapid/suspicious file activity observed',min(40,files*2)))
 if notes:signals.append(_sig('ransom note evidence',25))
 if canaries:signals.append(_sig('canary file modification',30))
 return result('ransomware',signals,['Preserve forensic evidence','Isolate affected simulated hosts','Protect unaffected shares','Validate backups before restoration'],sum(bool(x) for x in (files,notes,canaries,hosts)),{'blast_radius':{'observed_hosts':len(hosts),'isolated_hosts':len(hosts & isolated),'file_events':files},'earliest_observed_affected_endpoint':earliest,'timeline':ordered,'caution':'Earliest observed affected endpoint is not proof of initial compromise; counts reflect supplied events only.'})
def social(text):
 t=text or '';categories={'urgency':(['urgent','immediately','asap'],12),'authority':(['ceo','director','manager','it support'],10),'secrecy':(['confidential','do not tell','secret'],18),'financial_request':(['payment','bank','invoice','transfer','gift card'],25),'credential_request':(['password','otp','verification code','mfa code'],30)};matrix={};signals=[]
 for category,(words,weight) in categories.items():
  hits=[w for w in words if re.search(r'(?<!\w)'+re.escape(w)+r'(?!\w)',t,re.I)];matrix[category]=hits
  if hits:signals.append(_sig(category.replace('_',' ')+' language',weight,detail=', '.join(hits)))
 return result('social',signals,['Verify identity through independent official channels','Never disclose OTPs or passwords','Report suspicious requests'],int(bool(t)),{'manipulation_matrix':matrix,'trust_principle':'Persuasive language is not proof of malicious intent or identity.'})
def credentials(events):
 ev=events or [];fail=[e for e in ev if str(e.get('result','')).lower() in ('fail','failed','failure')];users={str(e.get('user')) for e in fail if e.get('user')};ips=Counter(str(e.get('ip')) for e in fail if e.get('ip'));new=sum(bool(e.get('new_device')) for e in ev);mfa=sum(str(e.get('type','')).lower() in ('mfa_prompt','mfa_denied') for e in ev);signals=[]
 if len(fail)>=5:signals.append(_sig('repeated authentication failures',20))
 if len(users)>=4:signals.append(_sig('multi-account failures: investigate spraying',25))
 if ips and ips.most_common(1)[0][1]>=5:signals.append(_sig('single-source repeated failures',15))
 if new:signals.append(_sig('new device observed',15))
 if mfa>=3:signals.append(_sig('repeated MFA activity',20))
 return result('credentials',signals,['Review authentication telemetry','Revoke suspicious simulated sessions','Require MFA','Reset credentials if compromise is verified'],sum(bool(x) for x in (fail,users,new,mfa)),{'event_count':len(ev),'affected_users':sorted({str(e.get('user')) for e in ev if e.get('user')}),'failed_attempts':len(fail),'new_device_events':new,'mfa_events':mfa})
def correlate(cases):
 buckets=defaultdict(set)
 for i,c in enumerate(cases or []):
  identity=str(c.get('case_id') or c.get('id') or f'case-{i+1}')
  for key in ('domains','ips','hashes','users','hosts'):
   for v in c.get(key,[]) or []:
    if str(v).strip():buckets[f'{key}:{str(v).strip().lower()}'].add(identity)
 shared={k:sorted(v) for k,v in buckets.items() if len(v)>1};return {'engine_version':VERSION,'shared_evidence':shared,'cross_room_links':len(shared),'confidence':clamp(20+len(shared)*8),'caution':'Shared infrastructure or identifiers do not prove common attacker identity.','fingerprint':fingerprint(shared),'generated_at':now()}
def phishing_message(text):
 t=text or '';urls=re.findall(r'https?://[^\s<>\'\"]+',t,re.I);emails=re.findall(r'[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}',t,re.I);s=social(t);signals=list(s['evidence'])
 if urls:signals.append(_sig('URL(s) in message',min(20,len(urls)*5)))
 return result('phishing',signals,['Investigate URLs passively','Verify sender independently','Correlate DNS, TLS and threat intelligence'],int(bool(t)),{'iocs':{'urls':urls,'emails':emails},'manipulation_matrix':s['manipulation_matrix']})
def brand_guard(host,official_domains):
 h=(host or '').strip().lower().rstrip('.');best=None;ratio=0
 for domain in official_domains or []:
  d=str(domain).lower().strip().rstrip('.');r=SequenceMatcher(None,h,d).ratio()
  if r>ratio:ratio=r;best=d
 puny='xn--' in h;signals=[]
 if best and h!=best and ratio>=.65:signals.append(_sig('lookalike similarity to configured domain',clamp(ratio*65),detail=best))
 if puny:signals.append(_sig('IDN/Punycode hostname',15))
 return result('brand-guard',signals,['Verify against maintained official domains','Do not treat string similarity as proof of phishing'],int(bool(h))+int(bool(official_domains)),{'closest_official_domain':best,'similarity_percent':round(ratio*100,1),'punycode':puny})
def exposure(events):
 sig=[];classes=Counter()
 for e in events or []:
  cls=str(e.get('classification','unknown')).lower();access=str(e.get('access','private')).lower();classes[cls]+=1;name=str(e.get('name','item'))[:120]
  if access in ('public','anonymous','anyone'):sig.append(_sig('public access: '+name,25))
  if cls in ('confidential','restricted','sensitive') and access not in ('private','restricted'):sig.append(_sig('sensitive item has broad access: '+name,20))
  if e.get('contains_secret'):sig.append(_sig('secret indicator: '+name,25))
  if cls in ('confidential','restricted','sensitive') and not e.get('encrypted'):sig.append(_sig('sensitive item lacks encryption evidence: '+name,10))
 return result('data-exposure',sig,['Apply least privilege','Remove unnecessary public access','Rotate verified exposed secrets','Classify and encrypt sensitive data'],int(bool(events)),{'items_analyzed':len(events or []),'classification_counts':dict(classes)})
# Optional ML inference is never fabricated: absent models report unavailable.
_MODEL_CACHE={}
def ml_infer(room,features):
 path=Path(os.environ.get('CYBERLAB_ADVANCED_MODEL_DIR',str(Path(__file__).resolve().parent.parent/'models')))/(room+'.joblib')
 if not path.is_file():return {'status':'unavailable','reason':'No trained model artifact configured for this room'}
 try:
  import joblib
  model=_MODEL_CACHE.get(str(path))
  if model is None:model=joblib.load(path);_MODEL_CACHE[str(path)]=model
  names=list(getattr(model,'feature_names_in_',[]))
  if not names:return {'status':'unavailable','reason':'Model feature schema is missing; inference skipped'}
  import pandas as pd
  if any(n not in features for n in names):return {'status':'unavailable','reason':'Missing required model features','missing_features':[n for n in names if n not in features]}
  frame=pd.DataFrame([{n:features[n] for n in names}]);prediction=model.predict(frame)[0];out={'status':'available','prediction':str(prediction),'model_file':path.name,'features_used':names}
  if hasattr(model,'predict_proba'):out['class_probabilities']={str(c):round(float(p),6) for c,p in zip(model.classes_,model.predict_proba(frame)[0])}
  return out
 except Exception as exc:return {'status':'error','reason':type(exc).__name__+': '+str(exc)[:180]}
def investigate(room,payload,features=None):
 start=time.perf_counter();mapping={'xss':lambda:xss(payload.get('text','')),'sqli':lambda:sqli(payload.get('query','')),'password':lambda:password(payload.get('password','')),'malware':lambda:malware(payload.get('artifact',{})),'propagation':lambda:propagation(payload.get('events',[])),'ransomware':lambda:ransomware(payload.get('events',[])),'social':lambda:social(payload.get('text','')),'credentials':lambda:credentials(payload.get('events',[])),'phishing':lambda:phishing_message(payload.get('text','')),'brand-guard':lambda:brand_guard(payload.get('host',''),payload.get('official_domains',[])),'exposure':lambda:exposure(payload.get('events',[]))}
 if room not in mapping:raise ValueError('Unsupported room')
 finding=mapping[room]();ml=ml_infer(room,features or {});finding['ml_inference']=ml;finding['soc_analyst']={'assessment':'Review observed indicators; this is a triage finding, not proof of compromise.','strongest_evidence':finding.get('evidence',[])[:5],'evidence_gaps':finding.get('evidence_gaps',['No independent validation provided']),'recommended_actions':finding.get('defensive_actions',[]),'explanation_type':'evidence-grounded template; no generative AI claim'};finding['latency_ms']=round((time.perf_counter()-start)*1000,2);return finding

# v26: preserve existing analysis and attach explicit evidence-grounded SOC assessment.
_investigate_v25 = investigate
VERSION = '26.0.0'
def investigate(room, payload, features=None):
    finding = _investigate_v25(room, payload, features)
    try:
        from .ai_explanation import analyze_defensive_finding
        finding['soc_analyst'] = analyze_defensive_finding(finding)
    except ImportError:
        finding['soc_analyst']['integration_status'] = 'unavailable'
    finding['engine_version'] = VERSION
    return finding
