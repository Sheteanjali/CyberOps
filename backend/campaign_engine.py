"""CyberLab AI defensive phishing campaign correlation engine, v3.0.

Pure offline analysis. No network access, no attribution claims.
Public API: correlate(samples), correlate_batch(samples), capabilities().
"""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from hashlib import sha256
from itertools import combinations
from ipaddress import ip_address
from math import exp, log1p
from urllib.parse import urlsplit
import json
import re

VERSION = '3.0.0'
WEIGHTS = {'ip': .85, 'certificate': .90, 'nameserver': .65, 'mail_server': .65,
           'registrar': .35, 'email_domain': .55, 'url_host': .70,
           'redirect_host': .65, 'asn': .25, 'favicon_hash': .60,
           'page_hash': .85, 'wallet': .80, 'sender_domain': .55}
COMMON_REGISTRARS = {'namecheap', 'godaddy', 'cloudflare', 'tucows', 'enom', 'hostinger'}
COMMON_INFRA = {'cloudflare.com', 'google.com', 'googlemail.com', 'outlook.com',
                'microsoft.com', 'amazonaws.com', 'registrar-servers.com',
                'domaincontrol.com', 'googlehosted.com'}
MAX_SAMPLES = 5000
MAX_VALUES_PER_FAMILY = 100
MAX_VALUE_LENGTH = 512
MAX_PAIR_EVIDENCE = 30
MAX_LINKS = 20000


def _as_list(value):
    if value is None or value == '':
        return []
    return value if isinstance(value, (list, tuple, set)) else [value]


def _dict(value):
    return value if isinstance(value, dict) else {}


def _get_path(obj, path):
    for key in path.split('.'):
        if not isinstance(obj, dict):
            return None
        obj = obj.get(key)
    return obj


def _flatten(value):
    for item in _as_list(value):
        if isinstance(item, dict):
            found = next((item[k] for k in ('value', 'target', 'host', 'exchange', 'ip', 'address', 'domain', 'name', 'serial_number', 'asn') if item.get(k)), None)
            if found is not None:
                yield found
        elif isinstance(item, (str, int, float)) and not isinstance(item, bool):
            yield item


def _host(value):
    value = str(value).strip()
    if not value:
        return ''
    try:
        parsed = urlsplit(value if '://' in value else 'https://' + value)
        return (parsed.hostname or '').lower().rstrip('.')
    except ValueError:
        return ''


def _normalize(family, value):
    text = str(value).strip().lower().rstrip('.')
    if not text or len(text) > MAX_VALUE_LENGTH:
        return ''
    if family in ('ip',):
        try:
            return str(ip_address(text))
        except ValueError:
            return ''
    if family in ('url_host', 'redirect_host', 'sender_domain'):
        text = _host(text)
    elif family in ('nameserver', 'mail_server', 'email_domain'):
        text = text.split()[-1].rstrip('.') if text.split() else ''
        if '@' in text:
            text = text.rsplit('@', 1)[-1]
        if '://' in text:
            text = _host(text)
    elif family == 'certificate':
        text = re.sub(r'[^0-9a-f]', '', text.removeprefix('0x'))
        if len(text) < 4:
            return ''
    elif family == 'registrar':
        text = re.sub(r'\s+', ' ', text)
    elif family in ('page_hash', 'favicon_hash'):
        text = text.removeprefix('sha256:').removeprefix('md5:')
        if not re.fullmatch(r'[a-f0-9]{8,128}', text):
            return ''
    elif family == 'asn':
        text = text.removeprefix('as')
        if not text.isdigit():
            return ''
        text = 'as' + str(int(text))
    return text


def _extract(sample):
    osint = _dict(sample.get('osint'))
    domain = _dict(sample.get('domain'))
    ssl = _dict(sample.get('ssl'))
    email = _dict(sample.get('email'))
    iocs = _dict(email.get('iocs'))
    url = _dict(sample.get('url_analysis'))
    certificate = _dict(ssl.get('certificate'))
    mapping = {
        'ip': [osint.get('resolved_ips'), osint.get('ips'), domain.get('ip_addresses')],
        'nameserver': [osint.get('ns_records'), domain.get('nameservers')],
        'mail_server': [osint.get('mx_records'), domain.get('mx_records')],
        'registrar': [domain.get('registrar'), domain.get('registrar_name')],
        'certificate': [ssl.get('serial_number'), certificate.get('serial_number')],
        'email_domain': [iocs.get('domains')],
        'url_host': [sample.get('url'), url.get('host'), url.get('registered_domain')],
        'redirect_host': [osint.get('redirect_chain'), sample.get('redirect_chain')],
        'asn': [osint.get('asn'), domain.get('asn')],
        'favicon_hash': [osint.get('favicon_hash'), sample.get('favicon_hash')],
        'page_hash': [osint.get('page_hash'), sample.get('page_hash')],
        'wallet': [iocs.get('wallets')],
        'sender_domain': [email.get('sender_domain'), email.get('from_domain')],
    }
    out = {}
    for family, sources in mapping.items():
        vals = set()
        for source in sources:
            for item in _flatten(source):
                normalized = _normalize(family, item)
                if normalized:
                    vals.add(normalized)
                if len(vals) >= MAX_VALUES_PER_FAMILY:
                    break
        if vals:
            out[family] = sorted(vals)
    return out


def _parse_time(value):
    if value is None or isinstance(value, bool):
        return None
    try:
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value, tz=timezone.utc)
        text = str(value).strip()
        if not text:
            return None
        return datetime.fromisoformat(text.replace('Z', '+00:00')).astimezone(timezone.utc)
    except (ValueError, OverflowError, OSError):
        return None


def _timestamp(sample):
    for key in ('observed_at', 'timestamp', 'first_seen', 'created_at', 'detected_at'):
        t = _parse_time(sample.get(key))
        if t:
            return t
    return None


def _generic(family, value):
    if family == 'registrar':
        return any(x in value for x in COMMON_REGISTRARS)
    if family in ('nameserver', 'mail_server', 'email_domain', 'sender_domain'):
        return any(value == d or value.endswith('.' + d) for d in COMMON_INFRA)
    return False


def _pair_score(evidence, times):
    # Evidence families are capped to prevent many IOCs of one type
    # from overpowering independent corroboration.
    by_family = defaultdict(list)
    for item in evidence:
        by_family[item['type']].append(item['adjusted_weight'])
    family_strengths = {k: min(1., max(v) + min(.15, .05 * (len(v) - 1)))
                        for k, v in by_family.items()}
    independent = len(family_strengths)
    # Bounded, explainable correlation score; NOT a probability.
    combined = 1.
    for strength in family_strengths.values():
        combined *= (1. - min(.95, strength * .65))
    score = 100 * (1 - combined)
    if independent >= 2:
        score += min(12., 4. * (independent - 1))
    delta_days = None
    if all(times):
        delta_days = round(abs((times[0] - times[1]).total_seconds()) / 86400, 2)
        if delta_days <= 7:
            score += 5
        elif delta_days > 180:
            score *= .90
    score = round(min(100., max(0., score)), 1)
    return score, family_strengths, delta_days


def correlate(samples):
    """Correlate defensive investigation records without network activity.

    Returns legacy keys plus campaigns, metrics, and evidence explanations.
    Shared infrastructure is not proof of a common actor.
    """
    if samples is None:
        samples = []
    if not isinstance(samples, (list, tuple)):
        raise TypeError('samples must be a list or tuple of dictionaries')
    if len(samples) > MAX_SAMPLES:
        raise ValueError(f'At most {MAX_SAMPLES} samples are supported')

    indexes = defaultdict(lambda: defaultdict(set))
    times = {}
    sample_ids = []
    invalid_samples = []
    duplicate_ids = []
    seen = set()
    extracted = {}

    for i, sample in enumerate(samples):
        if not isinstance(sample, dict):
            invalid_samples.append(i)
            continue
        sid = str(sample.get('id') or f'SAMPLE-{i + 1}')
        if sid in seen:
            duplicate_ids.append(sid)
            sid = f'{sid}__{i + 1}'
        seen.add(sid)
        sample_ids.append(sid)
        times[sid] = _timestamp(sample)
        families = _extract(sample)
        extracted[sid] = families
        for family, values in families.items():
            for value in values:
                indexes[family][value].add(sid)

    overlaps = []
    pair_evidence = defaultdict(list)
    n = len(sample_ids)
    for family in sorted(indexes):
        for value, holders in sorted(indexes[family].items()):
            ids = sorted(holders)
            if len(ids) <= 1:
                continue
            # High-prevalence infrastructure is weak evidence.
            prevalence = len(ids) / max(n, 1)
            rarity = max(.18, 1. / (1. + .22 * max(0, len(ids) - 2)))
            generic = _generic(family, value)
            adjusted = round(WEIGHTS[family] * rarity * (.3 if generic else 1.), 4)
            item = {
                'type': family, 'value': value, 'samples': ids,
                'weight': WEIGHTS[family], 'adjusted_weight': adjusted,
                'sample_frequency': len(ids), 'prevalence': round(prevalence, 4),
                'generic_infrastructure': generic,
                'evidence_id': sha256(f'{family}:{value}'.encode()).hexdigest()[:16],
            }
            overlaps.append(item)
            for a, b in combinations(ids, 2):
                pair_evidence[(a, b)].append(item)

    links = []
    for (a, b), evidence in pair_evidence.items():
        score, families, delta = _pair_score(evidence, (times[a], times[b]))
        if score >= 70 and len(families) >= 2:
            level = 'strong'
        elif score >= 40:
            level = 'moderate'
        else:
            level = 'weak'
        links.append({
            'samples': [a, b], 'correlation_score': score,
            'strength': level, 'independent_evidence_families': len(families),
            'family_strengths': {k: round(v, 4) for k, v in sorted(families.items())},
            'shared_evidence_count': len(evidence),
            'evidence_ids': [e['evidence_id'] for e in evidence[:MAX_PAIR_EVIDENCE]],
            'evidence_truncated': len(evidence) > MAX_PAIR_EVIDENCE,
            'observation_gap_days': delta,
            'review_priority': 'high' if level == 'strong' else ('medium' if level == 'moderate' else 'low'),
        })
    links.sort(key=lambda item: (-item['correlation_score'], item['samples']))
    all_link_count = len(links)

    # Union-find components only over moderate/strong links.
    parent = {sid: sid for sid in sample_ids}
    def root(sid):
        while parent[sid] != sid:
            parent[sid] = parent[parent[sid]]
            sid = parent[sid]
        return sid
    def union(a, b):
        ra, rb = root(a), root(b)
        if ra != rb:
            parent[max(ra, rb)] = min(ra, rb)
    for link in links:
        if link['strength'] in ('moderate', 'strong'):
            union(*link['samples'])
    groups = defaultdict(list)
    for sid in sample_ids:
        groups[root(sid)].append(sid)
    campaigns = []
    for ids in groups.values():
        ids.sort()
        if len(ids) < 2:
            continue
        members = set(ids)
        internal = [link for link in links if set(link['samples']).issubset(members)]
        scores = [link['correlation_score'] for link in internal]
        first = min((times[s] for s in ids if times[s]), default=None)
        last = max((times[s] for s in ids if times[s]), default=None)
        shared = [o for o in overlaps if len(members.intersection(o['samples'])) >= 2]
        campaigns.append({
            'campaign_id': 'CAMP-' + sha256('|'.join(ids).encode()).hexdigest()[:12].upper(),
            'samples': ids, 'sample_count': len(ids),
            'link_count': len(internal),
            'average_link_score': round(sum(scores) / len(scores), 1) if scores else 0.,
            'max_link_score': max(scores, default=0.),
            'first_observed': first.isoformat() if first else None,
            'last_observed': last.isoformat() if last else None,
            'shared_evidence_families': sorted({o['type'] for o in shared}),
            'shared_evidence_count': len(shared),
            'interpretation': 'Correlated investigation cluster; attacker attribution is not established.',
        })
    campaigns.sort(key=lambda c: (-c['sample_count'], -c['average_link_score'], c['campaign_id']))

    overlaps.sort(key=lambda o: (-o['adjusted_weight'], o['type'], o['value']))
    family_counts = Counter(o['type'] for o in overlaps)
    payload = {
        'engine': 'CyberLab AI Campaign Correlation', 'version': VERSION,
        'sample_count': len(samples), 'valid_sample_count': len(sample_ids),
        'shared_evidence': overlaps, 'links': links[:MAX_LINKS],
        'campaigns': campaigns,
        'metrics': {
            'shared_evidence_count': len(overlaps),
            'link_count': all_link_count,
            'returned_link_count': min(all_link_count, MAX_LINKS),
            'links_truncated': all_link_count > MAX_LINKS,
            'campaign_count': len(campaigns),
            'isolated_sample_count': sum(len(g) == 1 for g in groups.values()),
            'evidence_family_counts': dict(sorted(family_counts.items())),
            'invalid_sample_indices': invalid_samples,
            'duplicate_sample_ids': duplicate_ids,
        },
        'methodology': {
            'correlation': 'shared normalized IOCs with rarity and generic-infrastructure discounts',
            'scoring': 'bounded heuristic, not a calibrated probability',
            'campaigns': 'connected components of moderate/strong links',
            'network_requests': False,
        },
        'interpretation': 'Shared infrastructure supports correlation but does not prove common attacker identity.',
        'limitations': [
            'Shared cloud infrastructure and popular registrars can produce false positives.',
            'Connected components may merge distinct campaigns through intermediary samples.',
            'Temporal proximity is weak corroboration and missing timestamps are not inferred.',
            'This engine does not perform live DNS, WHOIS, TLS or threat-intelligence lookups.',
        ],
    }
    payload['fingerprint'] = sha256(json.dumps(payload, sort_keys=True, default=str,
                                              separators=(',', ':')).encode()).hexdigest()
    return payload


def correlate_batch(samples):
    return correlate(samples)


def capabilities():
    return {'engine': 'CyberLab AI Campaign Correlation', 'version': VERSION,
            'input': 'list[dict]', 'api': ['correlate', 'correlate_batch', 'capabilities'],
            'evidence_families': sorted(WEIGHTS), 'max_samples': MAX_SAMPLES,
            'offline': True, 'attribution': False}
