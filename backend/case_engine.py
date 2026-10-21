"""CyberLab AI case management v3.0. Persistent SQLite cases with tamper-evident audit events.

Preserves the public v2 case workflow. No network access. SQLite is local to this project.
Audit hashes detect accidental or unauthorized changes when trusted reference hashes are retained;
this is not an immutable or externally notarized evidence store.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from threading import RLock
from uuid import uuid4
import ipaddress
import json
import os
import sqlite3
from urllib.parse import urlsplit

ENGINE_VERSION = '3.0.0'
RELATIONSHIP_ENGINE_VERSION = '1.0.0'
VALID_STATUSES = ('New','Investigating','Evidence Collected','AI Analysis','Analyst Review','Report Generated','Closed')
VALID_SEVERITIES = ('Info','Low','Medium','High','Critical')
_LOCK = RLock()
_DB_PATH = Path(os.getenv('CYBERLAB_CASE_DB', str(Path(__file__).resolve().parent.parent / 'data' / 'cases.sqlite3'))).expanduser()
_MAX_JSON = 2_000_000


def _now():
    return datetime.now(timezone.utc).isoformat()


def _json(obj):
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, separators=(',', ':'), default=str, allow_nan=False)


def _fingerprint(data):
    return sha256(_json(data).encode('utf-8')).hexdigest()


def _clean(value, limit=4000):
    return str(value).strip()[:limit] if value is not None else None


def _severity(value):
    v = str(value or 'Info').strip().title()
    return v if v in VALID_SEVERITIES else 'Info'


def _status(value):
    v = str(value or 'New').strip()
    return v if v in VALID_STATUSES else 'New'


def _db():
    _DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(_DB_PATH), timeout=15)
    connection.row_factory = sqlite3.Row
    connection.execute('PRAGMA busy_timeout=15000')
    connection.execute('CREATE TABLE IF NOT EXISTS cases (case_id TEXT PRIMARY KEY, updated_at TEXT NOT NULL, status TEXT NOT NULL, severity TEXT NOT NULL, payload TEXT NOT NULL)')
    connection.execute('CREATE INDEX IF NOT EXISTS idx_case_updated ON cases(updated_at)')
    connection.execute('CREATE INDEX IF NOT EXISTS idx_case_status ON cases(status)')
    return connection


def _load(conn, case_id):
    row = conn.execute('SELECT payload FROM cases WHERE case_id=?', (str(case_id),)).fetchone()
    if row is None:
        raise KeyError('Case not found.')
    return json.loads(row['payload'])


def _save(conn, case):
    payload = _json(case)
    if len(payload.encode('utf-8')) > _MAX_JSON:
        raise ValueError('Case exceeds storage size limit.')
    conn.execute('INSERT INTO cases(case_id,updated_at,status,severity,payload) VALUES(?,?,?,?,?) ON CONFLICT(case_id) DO UPDATE SET updated_at=excluded.updated_at,status=excluded.status,severity=excluded.severity,payload=excluded.payload', (case['case_id'],case['updated_at'],case['status'],case['severity'],payload))


def _event(case, event, details=None, actor='system'):
    timeline = case.setdefault('timeline', [])
    previous = timeline[-1].get('event_hash') if timeline else None
    entry = {'event_id':'EVT-'+uuid4().hex[:12].upper(), 'timestamp':_now(), 'event':str(event), 'actor':_clean(actor,200) or 'system', 'details':deepcopy(details or {}), 'previous_hash':previous}
    entry['event_hash'] = _fingerprint(entry)
    timeline.append(entry)
    case['updated_at'] = entry['timestamp']
    return entry


def _refresh(case):
    case['statistics'] = {'evidence_count':len(case.get('evidence') or []), 'ioc_count':len(case.get('iocs') or []), 'note_count':len(case.get('notes') or []), 'timeline_events':len(case.get('timeline') or [])}
    snapshot = {k:v for k,v in case.items() if k not in ('evidence_fingerprint','statistics')}
    case['evidence_fingerprint'] = _fingerprint(snapshot)
    return case


def _modify(case_id, callback):
    with _LOCK:
        with _db() as conn:
            case = _load(conn, case_id)
            result = callback(case)
            _refresh(case)
            _save(conn, case)
            return deepcopy(result if result is not None else case)


def create_case(target, case_type='Phishing Investigation', title=None, analyst=None, severity='Info', metadata=None):
    target = _clean(target,800)
    if not target:
        raise ValueError('Target is required.')
    if metadata is not None and not isinstance(metadata,dict):
        raise ValueError('metadata must be a dictionary.')
    now = _now()
    case = {'case_id':'CASE-'+datetime.now(timezone.utc).strftime('%Y%m%d')+'-'+uuid4().hex[:8].upper(), 'title':_clean(title,300) or 'AI/OSINT Phishing Investigation', 'case_type':_clean(case_type,200) or 'Phishing Investigation', 'target':target, 'analyst':_clean(analyst,200), 'status':'New', 'severity':_severity(severity), 'created_at':now, 'updated_at':now, 'closed_at':None, 'metadata':deepcopy(metadata or {}), 'evidence':[], 'iocs':[], 'notes':[], 'timeline':[], 'risk':None, 'ml':None, 'xai':None, 'correlation':None, 'relationship_graph':None, 'report':None, 'statistics':{}, 'evidence_fingerprint':None, 'engine_version':ENGINE_VERSION}
    _event(case,'Case created',{'target_sha256':_fingerprint(target),'type':case['case_type']},analyst or 'system')
    _refresh(case)
    with _LOCK:
        with _db() as conn:
            _save(conn,case)
    return deepcopy(case)


def get_case(case_id):
    with _LOCK:
        with _db() as conn:
            row = conn.execute('SELECT payload FROM cases WHERE case_id=?',(str(case_id),)).fetchone()
            return json.loads(row['payload']) if row else None


def list_cases(status=None, severity=None, limit=100):
    limit = max(1,min(int(limit),500))
    clauses, args = [], []
    if status:
        clauses.append('status=?'); args.append(str(status))
    if severity:
        clauses.append('severity=?'); args.append(_severity(severity))
    where = ' WHERE '+' AND '.join(clauses) if clauses else ''
    with _LOCK:
        with _db() as conn:
            rows = conn.execute('SELECT payload FROM cases'+where+' ORDER BY updated_at DESC LIMIT ?',(*args,limit)).fetchall()
    return [json.loads(row['payload']) for row in rows]


def update_status(case_id,status,actor='system'):
    status = _status(status)
    def edit(case):
        old = case['status']; case['status'] = status
        if status == 'Closed': case['closed_at'] = _now()
        elif old == 'Closed': case['closed_at'] = None
        _event(case,'Case status changed',{'from':old,'to':status},actor)
    return _modify(case_id,edit)


def set_severity(case_id,severity,actor='system'):
    severity = _severity(severity)
    def edit(case):
        old = case['severity']; case['severity'] = severity
        _event(case,'Case severity changed',{'from':old,'to':severity},actor)
    return _modify(case_id,edit)


def assign_case(case_id,analyst,actor='system'):
    analyst = _clean(analyst,200)
    if not analyst: raise ValueError('Analyst is required.')
    def edit(case):
        old = case.get('analyst'); case['analyst'] = analyst
        _event(case,'Case assigned',{'from':old,'to':analyst},actor)
    return _modify(case_id,edit)


def add_evidence(case_id,source,finding,value=None,severity='Info',evidence_id=None,metadata=None,actor='system'):
    if metadata is not None and not isinstance(metadata,dict): raise ValueError('metadata must be a dictionary.')
    eid = _clean(evidence_id,100) or 'EVID-'+uuid4().hex[:12].upper()
    def edit(case):
        for existing in case['evidence']:
            if existing['evidence_id'] == eid: return existing
        item = {'evidence_id':eid,'timestamp':_now(),'source':_clean(source,200) or 'Unknown','finding':_clean(finding,2000) or 'Evidence collected','value':deepcopy(value),'severity':_severity(severity),'metadata':deepcopy(metadata or {})}
        item['fingerprint'] = _fingerprint(item)
        case['evidence'].append(item)
        if case['status'] == 'New': case['status'] = 'Investigating'
        _event(case,'Evidence added',{'evidence_id':eid,'source':item['source'],'fingerprint':item['fingerprint']},actor)
        return item
    return _modify(case_id,edit)


def _normalize_ioc(ioc_type,value):
    kind = str(ioc_type or 'unknown').strip().lower()
    text = _clean(value,2000)
    if not text: raise ValueError('IOC value is required.')
    if kind in ('ip','ipv4','ipv6'):
        try: text = str(ipaddress.ip_address(text))
        except ValueError: raise ValueError('Invalid IP address.')
    elif kind in ('domain','hostname','email_domain'):
        text = text.lower().rstrip('.')
        if not text or any(c.isspace() for c in text): raise ValueError('Invalid domain IOC.')
    elif kind in ('sha256','md5','sha1'):
        lengths = {'sha256':64,'md5':32,'sha1':40}
        text = text.lower()
        if len(text) != lengths[kind] or any(c not in '0123456789abcdef' for c in text): raise ValueError('Invalid hash IOC.')
    return kind,text


def add_ioc(case_id,ioc_type,value,source=None,confidence=None,metadata=None,actor='system'):
    kind,value = _normalize_ioc(ioc_type,value)
    if confidence is not None:
        confidence = float(confidence)
        if not 0 <= confidence <= 1: raise ValueError('confidence must be between 0 and 1.')
    def edit(case):
        for item in case['iocs']:
            if (item['type'].lower(),item['value'].lower()) == (kind,value.lower()): return item
        item = {'ioc_id':'IOC-'+uuid4().hex[:12].upper(),'type':kind,'value':value,'source':_clean(source,200),'confidence':confidence,'first_seen':_now(),'metadata':deepcopy(metadata or {})}
        case['iocs'].append(item)
        _event(case,'IOC added',{'ioc_id':item['ioc_id'],'type':kind,'value_sha256':_fingerprint(value)},actor)
        return item
    return _modify(case_id,edit)


def add_note(case_id,note,analyst=None):
    note = _clean(note,8000)
    if not note: raise ValueError('Note cannot be empty.')
    def edit(case):
        item = {'note_id':'NOTE-'+uuid4().hex[:10].upper(),'timestamp':_now(),'analyst':_clean(analyst,200),'text':note}
        case['notes'].append(item)
        _event(case,'Analyst note added',{'note_id':item['note_id']},analyst or 'analyst')
        return item
    return _modify(case_id,edit)


def attach_analysis(case_id,risk=None,ml=None,xai=None,correlation=None,actor='system'):
    for name,value in (('risk',risk),('ml',ml),('xai',xai),('correlation',correlation)):
        if value is not None and not isinstance(value,dict): raise ValueError(name+' must be a dictionary.')
    def edit(case):
        for name,value in (('risk',risk),('ml',ml),('xai',xai),('correlation',correlation)):
            if value is not None: case[name] = deepcopy(value)
        if risk is not None:
            level = str(risk.get('risk_level') or '').title()
            if level in VALID_SEVERITIES: case['severity'] = level
        case['status'] = 'AI Analysis'
        _event(case,'AI/OSINT analysis attached',{'risk_score':(risk or {}).get('risk_score'),'ml_probability':(ml or {}).get('phishing_probability'),'correlation_confidence':((correlation or {}).get('confidence') or {}).get('score') if isinstance((correlation or {}).get('confidence'),dict) else None},actor)
    return _modify(case_id,edit)


def attach_relationship_graph(case_id,graph,actor='system'):
    if not isinstance(graph,dict) or not isinstance(graph.get('nodes'),list) or not isinstance(graph.get('edges'),list):
        raise ValueError('Relationship graph requires nodes and edges lists.')
    def edit(case):
        case['relationship_graph'] = deepcopy(graph)
        _event(case,'Relationship graph attached',{'node_count':len(graph['nodes']),'edge_count':len(graph['edges']),'graph_fingerprint':graph.get('graph_fingerprint')},actor)
    return _modify(case_id,edit)


def build_relationship_graph(case_id,url_features=None,osint=None,domain_info=None,ssl_info=None,threat_intel=None,actor='system'):
    snapshot = get_case(case_id)
    if snapshot is None: raise KeyError('Case not found.')
    try:
        from .relationship_engine import build_graph
    except ImportError:
        from backend.relationship_engine import build_graph
    graph = build_graph(snapshot['target'],url_features=url_features,osint=osint,domain_info=domain_info,ssl_info=ssl_info,threat_intel=threat_intel,ml=snapshot.get('ml'),xai=snapshot.get('xai'),correlation=snapshot.get('correlation'),case=snapshot)
    attach_relationship_graph(case_id,graph,actor)
    return deepcopy(graph)


def get_relationship_graph(case_id):
    case = get_case(case_id)
    if case is None: raise KeyError('Case not found.')
    return deepcopy(case.get('relationship_graph'))


def verify_relationship_graph(case_id):
    graph = get_relationship_graph(case_id)
    if not graph: return {'case_id':case_id,'valid':False,'reason':'No relationship graph attached.'}
    try:
        from .relationship_engine import verify_graph
    except ImportError:
        from backend.relationship_engine import verify_graph
    result = verify_graph(graph); result['case_id'] = case_id
    return result


def relationship_summary(case_id):
    graph = get_relationship_graph(case_id)
    if not graph: return {'case_id':case_id,'available':False,'node_count':0,'edge_count':0}
    s = graph.get('summary') or {}
    return {'case_id':case_id,'available':True,'node_count':s.get('node_count',len(graph.get('nodes') or [])),'edge_count':s.get('edge_count',len(graph.get('edges') or [])),'node_types':deepcopy(s.get('node_types') or {}),'most_connected':deepcopy(s.get('most_connected') or []),'graph_fingerprint':graph.get('graph_fingerprint'),'engine_version':graph.get('engine_version')}


def mark_report_generated(case_id,report_metadata=None,actor='system'):
    def edit(case):
        case['report'] = {'generated_at':_now(),'metadata':deepcopy(report_metadata or {})}
        case['status'] = 'Report Generated'
        _event(case,'Investigation report generated',case['report'],actor)
    return _modify(case_id,edit)


def timeline(case_id):
    case = get_case(case_id)
    if case is None: raise KeyError('Case not found.')
    return case['timeline']


def verify_evidence(case_id):
    case = get_case(case_id)
    if case is None: raise KeyError('Case not found.')
    failures = [item.get('evidence_id') for item in case.get('evidence',[]) if item.get('fingerprint') != _fingerprint({k:v for k,v in item.items() if k != 'fingerprint'})]
    return {'case_id':case_id,'valid':not failures,'failed_evidence_ids':failures,'checked':len(case.get('evidence',[]))}


def verify_audit_chain(case_id):
    case = get_case(case_id)
    if case is None: raise KeyError('Case not found.')
    errors = []; previous = None
    for index,item in enumerate(case.get('timeline',[])):
        if 'event_hash' not in item:
            errors.append({'index':index,'reason':'Legacy event without audit hash'})
        else:
            if item.get('previous_hash') != previous:
                errors.append({'index':index,'reason':'Previous hash mismatch'})
            if item['event_hash'] != _fingerprint({k:v for k,v in item.items() if k != 'event_hash'}):
                errors.append({'index':index,'reason':'Event hash mismatch'})
        previous = item.get('event_hash')
    return {'case_id':case_id,'valid':not errors,'checked':len(case.get('timeline',[])),'errors':errors,'chain_head':previous}


def verify_case_integrity(case_id):
    case = get_case(case_id)
    if case is None: raise KeyError('Case not found.')
    expected = _fingerprint({k:v for k,v in case.items() if k not in ('evidence_fingerprint','statistics')})
    evidence = verify_evidence(case_id)
    audit = verify_audit_chain(case_id)
    return {'case_id':case_id,'valid':case.get('evidence_fingerprint') == expected and evidence['valid'] and audit['valid'],'snapshot_valid':case.get('evidence_fingerprint') == expected,'evidence':evidence,'audit_chain':audit}


def summary(case_id):
    case = get_case(case_id)
    if case is None: raise KeyError('Case not found.')
    correlation = case.get('correlation') or {}
    confidence = correlation.get('confidence') or {}
    return {'case_id':case['case_id'],'title':case['title'],'target':case['target'],'status':case['status'],'severity':case['severity'],'analyst':case.get('analyst'),'risk_score':(case.get('risk') or {}).get('risk_score'),'ml_phishing_probability':(case.get('ml') or {}).get('phishing_probability'),'correlation_confidence':confidence.get('score') if isinstance(confidence,dict) else None,'evidence_count':len(case.get('evidence') or []),'ioc_count':len(case.get('iocs') or []),'evidence_fingerprint':case.get('evidence_fingerprint'),'updated_at':case.get('updated_at')}


def search_cases(query='',status=None,severity=None,analyst=None,limit=100):
    query = str(query).casefold().strip()
    matches = []
    # Bounded result set, but scanning all cases may be slow on very large stores.
    for case in list_cases(status=status,severity=severity,limit=500):
        if analyst and str(case.get('analyst') or '').casefold() != str(analyst).casefold(): continue
        if query and not any(query in str(case.get(k) or '').casefold() for k in ('case_id','title','target','case_type')): continue
        matches.append(summary(case['case_id']))
        if len(matches) >= max(1,min(int(limit),500)): break
    return matches


def export_case(case_id):
    case = get_case(case_id)
    if case is None: raise KeyError('Case not found.')
    return json.dumps(case,indent=2,ensure_ascii=False,default=str)


def clear_cases():
    """Destructive administrative operation. Deletes all locally stored cases."""
    with _LOCK:
        with _db() as conn:
            count = conn.execute('SELECT COUNT(*) FROM cases').fetchone()[0]
            conn.execute('DELETE FROM cases')
    return {'cleared':count}


def capabilities():
    return {'engine_version':ENGINE_VERSION,'case_lifecycle':True,'evidence_management':True,'ioc_management':True,'analyst_notes':True,'timeline':True,'risk_ml_xai_correlation_attachment':True,'relationship_graphs':True,'evidence_fingerprinting':True,'audit_hash_chain':True,'case_integrity_verification':True,'case_search':True,'analyst_assignment':True,'persistent_storage':True,'storage_backend':'SQLite','note':'Local SQLite persistence and hash chains are not immutable or externally notarized; authentication and authorization must be enforced by the API.'}
