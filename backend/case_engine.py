"""CyberLab AI case management v3.0. Persistent SQLite cases with tamper-evident audit events.

Preserves the public v2 case workflow. No network access. SQLite is local to this project.
Audit hashes detect accidental or unauthorized changes when trusted reference hashes are retained;
this is not an immutable or externally notarized evidence store.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from hashlib import sha256
from threading import RLock
from uuid import uuid4
import ipaddress
import json

from sqlalchemy import select

from .database import db_session, init_db
from .models.event import SecurityEvent
from .models.incident import (
    CaseEvidenceRecord,
    CaseTimelineEntry,
    InvestigationCase,
    SecurityAlert,
    case_timeline_record_id,
)

ENGINE_VERSION = '3.0.0'
RELATIONSHIP_ENGINE_VERSION = '1.0.0'
VALID_STATUSES = (
    'New',
    'Open',
    'Investigating',
    'In Progress',
    'Evidence Collected',
    'Pending',
    'AI Analysis',
    'Analyst Review',
    'Report Generated',
    'Resolved',
    'Closed',
)
VALID_SEVERITIES = ('Info','Low','Medium','High','Critical')
_LOCK = RLock()
_MAX_JSON = 2_000_000
_CASE_ENGINE_KEY = '_case_engine'
_LEGACY_TO_DATABASE_STATUS = {
    'New': 'open',
    'Open': 'open',
    'Investigating': 'investigating',
    'In Progress': 'investigating',
    'Evidence Collected': 'evidence_collected',
    'Pending': 'pending',
    'AI Analysis': 'analysis',
    'Analyst Review': 'review',
    'Report Generated': 'report_generated',
    'Resolved': 'resolved',
    'Closed': 'closed',
}
_DATABASE_TO_LEGACY_STATUS = {
    value: key for key, value in _LEGACY_TO_DATABASE_STATUS.items()
}

STATUS_ALIASES = {
    'open': 'Open',
    'new': 'Open',
    'in progress': 'In Progress',
    'investigating': 'In Progress',
    'pending': 'Pending',
    'evidence collected': 'Pending',
    'ai analysis': 'In Progress',
    'analyst review': 'In Progress',
    'report generated': 'Resolved',
    'resolved': 'Resolved',
    'closed': 'Closed',
}

VALID_STATUS_TRANSITIONS = {
    'Open': ('In Progress', 'Pending', 'Resolved', 'Closed'),
    'In Progress': ('Open', 'Pending', 'Resolved', 'Closed'),
    'Pending': ('Open', 'In Progress', 'Resolved', 'Closed'),
    'Resolved': ('Closed', 'In Progress'),
    'Closed': ('In Progress',),
}


def normalize_case_status(value):
    raw = str(value or '').strip()
    canonical = STATUS_ALIASES.get(raw.casefold())
    if canonical:
        return canonical
    if raw in VALID_STATUSES:
        return raw
    raise ValueError(
        'Invalid case status. Allowed: Open, In Progress, Pending, '
        'Resolved, Closed.'
    )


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


def _parse_timestamp(value):
    if isinstance(value, datetime):
        parsed = value
    else:
        try:
            parsed = datetime.fromisoformat(
                str(value).replace('Z', '+00:00')
            )
        except (TypeError, ValueError, OverflowError):
            return datetime.now(timezone.utc)
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _metadata_parts(row):
    metadata = row.case_metadata if isinstance(row.case_metadata, dict) else {}
    extension = metadata.get(_CASE_ENGINE_KEY)
    if not isinstance(extension, dict):
        extension = {}
    fields = extension.get('fields')
    return metadata, extension, fields if isinstance(fields, dict) else {}


def _serialize_evidence(record):
    return {
        'evidence_id': record.source_record_id or record.id,
        'timestamp': record.original_timestamp,
        'source': record.source,
        'finding': record.finding,
        'value': deepcopy(record.value),
        'severity': record.severity,
        'metadata': deepcopy(record.provenance or {}),
        'fingerprint': record.fingerprint,
    }


def _serialize_case(db, row):
    metadata, extension, fields = _metadata_parts(row)
    case = deepcopy(fields)
    evidence = db.scalars(
        select(CaseEvidenceRecord)
        .where(CaseEvidenceRecord.case_id == row.id)
        .order_by(CaseEvidenceRecord.observed_at, CaseEvidenceRecord.id)
    ).all()

    hidden_metadata = {
        '_case_engine',
        'legacy_migration',
        '_case_evidence_import',
    }
    public_metadata = {
        key: deepcopy(value)
        for key, value in metadata.items()
        if key not in hidden_metadata
    }
    case.update({
        'case_id': row.id,
        'title': extension.get('title') or row.title,
        'case_type': fields.get('case_type') or row.case_type or row.source,
        'target': fields.get('target') or public_metadata.get('target'),
        'analyst': fields.get('analyst') or row.assigned_to,
        'status': (
            extension.get('status')
            or _DATABASE_TO_LEGACY_STATUS.get(row.status, 'Open')
        ),
        'severity': extension.get('severity') or _severity(row.severity),
        'created_at': extension.get('created_at') or row.created_at.isoformat(),
        'updated_at': extension.get('updated_at') or row.updated_at.isoformat(),
        'metadata': fields.get('metadata', public_metadata),
        'description': (
            fields.get('description')
            or public_metadata.get('description')
            or row.description
        ),
        'evidence': [_serialize_evidence(item) for item in evidence],
    })

    for key, default in (
        ('closed_at', None),
        ('iocs', []),
        ('notes', []),
        ('timeline', []),
        ('risk', None),
        ('ml', None),
        ('xai', None),
        ('correlation', None),
        ('relationship_graph', None),
        ('report', None),
        ('statistics', {}),
        ('evidence_fingerprint', None),
        ('resolution_summary', None),
        ('resolved_at', None),
        ('engine_version', ENGINE_VERSION),
    ):
        case.setdefault(key, deepcopy(default))

    if not case.get('evidence_fingerprint'):
        _refresh(case)
    return case


def _save(db, case, row=None):
    payload = _json(case)
    if len(payload.encode('utf-8')) > _MAX_JSON:
        raise ValueError('Case exceeds storage size limit.')

    row = row or db.get(InvestigationCase, case['case_id'])
    if row is None:
        row = InvestigationCase(id=case['case_id'])
        db.add(row)

    existing_metadata, _, _ = _metadata_parts(row)
    reserved_metadata = {
        key: deepcopy(value)
        for key, value in existing_metadata.items()
        if key in {'legacy_migration', '_case_evidence_import'}
    }
    public_metadata = case.get('metadata')
    if isinstance(public_metadata, dict):
        reserved_metadata.update(
            {
                key: deepcopy(value)
                for key, value in public_metadata.items()
                if key not in {'_case_engine', 'legacy_migration'}
            }
        )

    fields = {
        key: deepcopy(value)
        for key, value in case.items()
        if key not in {
            'case_id',
            'title',
            'status',
            'severity',
            'created_at',
            'updated_at',
            'evidence',
        }
    }
    reserved_metadata[_CASE_ENGINE_KEY] = {
        'fields': fields,
        'title': case['title'],
        'severity': case['severity'],
        'status': case['status'],
        'created_at': case['created_at'],
        'updated_at': case['updated_at'],
    }

    row.title = str(case['title'])[:255]
    row.description = (
        str(case.get('target'))[:2000]
        if case.get('target') is not None
        else row.description
    )
    row.severity = str(case['severity']).lower()[:20]
    row.status = _LEGACY_TO_DATABASE_STATUS.get(case['status'], 'open')
    case_type = str(case.get('case_type') or row.source or 'phishing_analysis')
    row.case_type = case_type[:100]
    row.source = (
        'phishing_analysis'
        if 'phishing' in case_type.casefold()
        else case_type[:100]
    )
    row.assigned_to = (
        str(case['analyst'])[:150]
        if case.get('analyst')
        else None
    )
    row.created_at = _parse_timestamp(case['created_at'])
    row.updated_at = _parse_timestamp(case['updated_at'])
    row.case_metadata = reserved_metadata
    row.evidence = {}

    for item in case.get('evidence') or []:
        evidence_id = str(item.get('evidence_id') or '').strip()
        if not evidence_id:
            raise ValueError('Evidence record is missing its stable evidence ID.')
        record_id = item.get('record_id')
        if not record_id:
            candidates = db.scalars(
                select(CaseEvidenceRecord).where(
                    CaseEvidenceRecord.case_id == row.id,
                    CaseEvidenceRecord.source_record_id == evidence_id,
                )
            ).all()
            matching_candidates = [
                candidate
                for candidate in candidates
                if candidate.fingerprint == item.get('fingerprint')
                and candidate.source == str(item.get('source') or 'Unknown')
                and candidate.original_timestamp == (
                    str(item.get('timestamp') or '')[:80] or None
                )
            ]
            if len(matching_candidates) > 1:
                raise RuntimeError(
                    'Evidence ID is ambiguous within the case.'
                )
            record_id = (
                matching_candidates[0].id
                if matching_candidates
                else evidence_id
            )
        record_id = str(record_id)[:128]
        record = db.get(CaseEvidenceRecord, record_id)
        if record is not None and record.case_id != row.id:
            if item.get('record_id'):
                raise ValueError(
                    'Stable evidence record ID already belongs to another case.'
                )
            record_id = 'EVID-' + uuid4().hex.upper()
            record = None
        if record is None:
            record = CaseEvidenceRecord(id=record_id, case_id=row.id)
            db.add(record)
        record.case_id = row.id
        record.evidence_type = str(
            (item.get('metadata') or {}).get(
                'evidence_type', 'case_evidence'
            )
        )[:80]
        record.source = str(item.get('source') or 'Unknown')[:200]
        record.source_record_id = evidence_id[:200]
        record.original_timestamp = str(item.get('timestamp') or '')[:80] or None
        record.observed_at = _parse_timestamp(
            item.get('observed_at')
            or item.get('timestamp')
            or _now()
        )
        record.finding = str(item.get('finding') or 'Evidence collected')
        record.value = deepcopy(item.get('value'))
        record.severity = str(item.get('severity') or 'Info')[:20]
        record.provenance = deepcopy(item.get('metadata') or {})
        record.fingerprint = item.get('fingerprint')
        record.source_event_id = (
            str(item['source_event_id'])
            if item.get('source_event_id')
            and db.get(SecurityEvent, str(item['source_event_id']))
            else None
        )
        record.source_alert_id = (
            str(item['source_alert_id'])
            if item.get('source_alert_id')
            and db.get(SecurityAlert, str(item['source_alert_id']))
            else None
        )
        record.integrity_metadata = deepcopy(
            item.get('integrity_metadata') or {}
        )

    db.flush()
    timeline = case.get('timeline') or []
    if not isinstance(timeline, list):
        raise ValueError('Case timeline must be a list.')
    for index, item in enumerate(timeline):
        if not isinstance(item, dict):
            raise ValueError(
                f'Case timeline entry at index {index} must be an object.'
            )

        source_record_id = item.get('event_id') or item.get('id')
        record_id = case_timeline_record_id(
            row.id,
            str(source_record_id) if source_record_id is not None else None,
            index,
        )
        timeline_record = db.get(CaseTimelineEntry, record_id)
        if timeline_record is None:
            timeline_record = CaseTimelineEntry(
                id=record_id,
                case_id=row.id,
            )
            db.add(timeline_record)

        event_id = item.get('security_event_id')
        event = db.get(SecurityEvent, str(event_id)) if event_id else None
        alert_id = item.get('alert_id')
        alert = db.get(SecurityAlert, str(alert_id)) if alert_id else None
        evidence_id = item.get('evidence_record_id')
        evidence = (
            db.get(CaseEvidenceRecord, str(evidence_id))
            if evidence_id
            else None
        )
        timeline_record.event_id = (
            event.id
            if event is not None and event.case_id in (None, row.id)
            else None
        )
        timeline_record.alert_id = (
            alert.id
            if alert is not None and alert.case_id in (None, row.id)
            else None
        )
        timeline_record.evidence_id = (
            evidence.id
            if evidence is not None and evidence.case_id == row.id
            else None
        )
        timeline_record.source_record_id = (
            str(source_record_id)[:200]
            if source_record_id is not None
            else None
        )
        timeline_record.original_timestamp = (
            str(item['timestamp'])[:80]
            if item.get('timestamp') is not None
            else None
        )
        if timeline_record.recorded_at is None:
            timeline_record.recorded_at = _parse_timestamp(
                item.get('recorded_at') or _now()
            )
        timeline_record.activity_type = (
            str(item.get('activity_type') or item.get('event'))[:100]
            if item.get('activity_type') or item.get('event')
            else None
        )
        timeline_record.description = (
            str(item.get('description') or item.get('event'))
            if item.get('description') or item.get('event')
            else None
        )
        timeline_record.provenance = {
            'origin': item.get('origin') or 'case_engine_timeline',
            'actor': item.get('actor'),
            'details': deepcopy(item.get('details') or {}),
            'event_hash': item.get('event_hash'),
            'previous_hash': item.get('previous_hash'),
        }
    return row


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


def _modify(case_id, callback, db=None):
    init_db()

    def apply(session):
        row = session.get(InvestigationCase, str(case_id))
        if row is None:
            raise KeyError('Case not found.')
        case = _serialize_case(session, row)
        result = callback(case)
        _refresh(case)
        _save(session, case, row)
        return deepcopy(result if result is not None else case)

    with _LOCK:
        if db is not None:
            return apply(db)
        with db_session() as session:
            return apply(session)


def create_case(target, case_type='Phishing Investigation', title=None, analyst=None, severity='Info', metadata=None):
    target = _clean(target,800)
    if not target:
        raise ValueError('Target is required.')
    if metadata is not None and not isinstance(metadata,dict):
        raise ValueError('metadata must be a dictionary.')
    now = _now()
    case = {'case_id':'CASE-'+datetime.now(timezone.utc).strftime('%Y%m%d')+'-'+uuid4().hex[:8].upper(), 'title':_clean(title,300) or 'AI/OSINT Phishing Investigation', 'case_type':_clean(case_type,200) or 'Phishing Investigation', 'target':target, 'analyst':_clean(analyst,200), 'status':'Open', 'severity':_severity(severity), 'created_at':now, 'updated_at':now, 'closed_at':None, 'resolution_summary':None, 'resolved_at':None, 'metadata':deepcopy(metadata or {}), 'evidence':[], 'iocs':[], 'notes':[], 'timeline':[], 'risk':None, 'ml':None, 'xai':None, 'correlation':None, 'relationship_graph':None, 'report':None, 'statistics':{}, 'evidence_fingerprint':None, 'engine_version':ENGINE_VERSION}
    _event(case,'Case created',{'target_sha256':_fingerprint(target),'type':case['case_type']},analyst or 'system')
    _refresh(case)
    init_db()
    with _LOCK:
        with db_session() as db:
            _save(db, case)
    return deepcopy(case)


def get_case(case_id):
    init_db()
    with _LOCK:
        with db_session() as db:
            row = db.get(InvestigationCase, str(case_id))
            return _serialize_case(db, row) if row else None


def list_cases(status=None, severity=None, limit=100):
    limit = max(1,min(int(limit),500))
    init_db()
    with _LOCK:
        with db_session() as db:
            statement = select(InvestigationCase).order_by(
                InvestigationCase.updated_at.desc()
            )
            if status:
                database_status = _LEGACY_TO_DATABASE_STATUS.get(
                    str(status), str(status).lower()
                )
                statement = statement.where(
                    InvestigationCase.status == database_status
                )
            if severity:
                statement = statement.where(
                    InvestigationCase.severity == _severity(severity).lower()
                )
            rows = db.scalars(statement.limit(limit)).all()
            return [_serialize_case(db, row) for row in rows]


def update_status(case_id, status, actor='system', resolution_summary=None, db=None):
    requested = normalize_case_status(status)
    if requested in ('Resolved', 'Closed'):
        summary = _clean(resolution_summary, 8000)
        if not summary:
            raise ValueError(
                'A meaningful resolution summary is required to resolve or close a case.'
            )
    else:
        summary = None

    def edit(case):
        old = normalize_case_status(case.get('status') or 'Open')
        if requested not in VALID_STATUS_TRANSITIONS.get(old, ()):
            raise ValueError(
                f'Invalid case status transition: {old} -> {requested}.'
            )
        case['status'] = requested
        if requested in ('Resolved', 'Closed'):
            now = _now()
            case['resolution_summary'] = summary
            case['resolved_at'] = now
            if requested == 'Closed':
                case['closed_at'] = now
        else:
            if old in ('Resolved', 'Closed'):
                case['resolution_summary'] = None
                case['resolved_at'] = None
                case['closed_at'] = None
        _event(
            case,
            'Case status changed',
            {
                'from': old,
                'to': requested,
                'resolution_summary': summary,
            },
            actor,
        )
    return _modify(case_id, edit, db=db)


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


def add_evidence(case_id,source,finding,value=None,severity='Info',evidence_id=None,metadata=None,actor='system',db=None):
    if metadata is not None and not isinstance(metadata,dict): raise ValueError('metadata must be a dictionary.')
    eid = _clean(evidence_id,100) or 'EVID-'+uuid4().hex[:12].upper()
    def edit(case):
        for existing in case['evidence']:
            if existing['evidence_id'] == eid: return existing
        item = {'evidence_id':eid,'timestamp':_now(),'source':_clean(source,200) or 'Unknown','finding':_clean(finding,2000) or 'Evidence collected','value':deepcopy(value),'severity':_severity(severity),'metadata':deepcopy(metadata or {})}
        item['fingerprint'] = _fingerprint(item)
        case['evidence'].append(item)
        if normalize_case_status(case.get('status') or 'Open') == 'Open':
            case['status'] = 'In Progress'
        _event(case,'Evidence added',{'evidence_id':eid,'source':item['source'],'fingerprint':item['fingerprint']},actor)
        return item
    return _modify(case_id,edit,db=db)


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
        case['status'] = 'In Progress'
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
        case['status'] = 'In Progress'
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
    expected = _fingerprint({
        k: v
        for k, v in case.items()
        if k not in (
            'evidence_fingerprint',
            'statistics',
            'description',
            'resolution_summary',
            'resolved_at',
        )
    })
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
    init_db()
    with _LOCK:
        with db_session() as db:
            rows = db.scalars(
                select(InvestigationCase)
            ).all()
            legacy_rows = [
                row
                for row in rows
                if _CASE_ENGINE_KEY in (row.case_metadata or {})
            ]
            for row in legacy_rows:
                alerts = db.scalars(
                    select(SecurityAlert).where(
                        SecurityAlert.case_id == row.id
                    )
                ).all()
                for alert in alerts:
                    db.delete(alert)
                db.delete(row)
    return {'cleared': len(legacy_rows)}


def capabilities():
    return {'engine_version':ENGINE_VERSION,'case_lifecycle':True,'evidence_management':True,'ioc_management':True,'analyst_notes':True,'timeline':True,'risk_ml_xai_correlation_attachment':True,'relationship_graphs':True,'evidence_fingerprinting':True,'audit_hash_chain':True,'case_integrity_verification':True,'case_search':True,'analyst_assignment':True,'persistent_storage':True,'storage_backend':'shared_sqlalchemy_store','note':'Case records use the shared SQLAlchemy store; local SQLite persistence and hash chains are not immutable or externally notarized; authentication and authorization must be enforced by the API.'}
