# ============================================================

# File Name: relationship_engine.py

# Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection

# Description: Builds a normalized, evidence-grounded relationship graph from

#              passive URL, DNS/IP, RDAP, SSL/TLS, threat-intelligence, ML,

#              XAI and correlation results. No scanning or exploitation.

# Version: 1.0.0

# ============================================================



from __future__ import annotations

from datetime import datetime, timezone

from hashlib import sha256

from urllib.parse import urlparse

from typing import Any, Dict, List, Optional

import ipaddress

import json

import math

import re



ENGINE_VERSION = "1.0.0"

GRAPH_SCHEMA_VERSION = "1.0"



NODE_TYPES = {

    "url", "domain", "ip", "network", "organization", "nameserver",

    "mail_server", "certificate", "threat_intel", "ml_model",

    "xai_feature", "evidence", "case"

}

EDGE_TYPES = {

    "resolves_to", "uses_nameserver", "uses_mail_server", "belongs_to_network",

    "registered_to", "secured_by", "observed_by", "predicted_by",

    "explained_by", "supported_by", "conflicted_by", "part_of_case"

}



def _now() -> str:

    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")



def _safe(value: Any) -> Any:

    if value is None or isinstance(value, (str, int, bool)):

        return value

    if isinstance(value, float):

        return value if math.isfinite(value) else None

    if isinstance(value, dict):

        return {str(k): _safe(v) for k, v in value.items()}

    if isinstance(value, (list, tuple, set)):

        return [_safe(v) for v in value]

    return str(value)



def _obj(value: Any) -> Dict[str, Any]:

    return value if isinstance(value, dict) else {}



def _arr(value: Any) -> List[Any]:

    if value is None:

        return []

    return value if isinstance(value, list) else [value]



def _text(value: Any) -> Optional[str]:

    if value is None:

        return None

    value = str(value).strip()

    return value or None



def _slug(value: Any) -> str:

    text = re.sub(r"[^a-zA-Z0-9._:-]+", "-", str(value or "").strip().lower())

    return text.strip("-")[:180] or "unknown"



def _fingerprint(value: Any) -> str:

    raw = json.dumps(_safe(value), sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    return sha256(raw.encode("utf-8")).hexdigest()



def _host_from_url(url: Optional[str]) -> Optional[str]:

    if not url:

        return None

    try:

        parsed = urlparse(url if "://" in url else "https://" + url)

        host = (parsed.hostname or "").rstrip(".").lower()

        return host or None

    except Exception:

        return None



def _is_ip(value: Optional[str]) -> bool:

    try:

        ipaddress.ip_address(str(value))

        return True

    except ValueError:

        return False



def _status_available(data: Dict[str, Any]) -> bool:

    status = str(data.get("status") or data.get("lookup_status") or "").lower()

    if status in {"unavailable", "error", "failed", "not configured", "not_configured"}:

        return False

    return bool(data)



class RelationshipGraph:

    def __init__(self) -> None:

        self.nodes: Dict[str, Dict[str, Any]] = {}

        self.edges: Dict[str, Dict[str, Any]] = {}



    def add_node(

        self,

        node_type: str,

        value: Any,

        *,

        label: Optional[str] = None,

        source: Optional[str] = None,

        confidence: Optional[float] = None,

        properties: Optional[Dict[str, Any]] = None,

    ) -> Optional[str]:

        value = _text(value)

        if not value:

            return None

        node_type = node_type if node_type in NODE_TYPES else "evidence"

        node_id = f"{node_type}:{_slug(value)}"

        existing = self.nodes.get(node_id)

        sources = set(_arr(existing.get("sources")) if existing else [])

        if source:

            sources.add(source)

        node = {

            "id": node_id,

            "type": node_type,

            "label": label or value,

            "value": value,

            "sources": sorted(sources),

            "confidence": confidence if confidence is not None else (existing or {}).get("confidence"),

            "properties": {**_obj((existing or {}).get("properties")), **_obj(properties)},

        }

        self.nodes[node_id] = _safe(node)

        return node_id



    def add_edge(

        self,

        source_id: Optional[str],

        target_id: Optional[str],

        relation: str,

        *,

        evidence_source: Optional[str] = None,

        confidence: Optional[float] = None,

        properties: Optional[Dict[str, Any]] = None,

    ) -> Optional[str]:

        if not source_id or not target_id or source_id == target_id:

            return None

        relation = relation if relation in EDGE_TYPES else "supported_by"

        edge_id = "edge:" + _fingerprint([source_id, target_id, relation])[:20]

        existing = self.edges.get(edge_id)

        sources = set(_arr(existing.get("evidence_sources")) if existing else [])

        if evidence_source:

            sources.add(evidence_source)

        self.edges[edge_id] = _safe({

            "id": edge_id,

            "source": source_id,

            "target": target_id,

            "relation": relation,

            "evidence_sources": sorted(sources),

            "confidence": confidence if confidence is not None else (existing or {}).get("confidence"),

            "properties": {**_obj((existing or {}).get("properties")), **_obj(properties)},

        })

        return edge_id



    def export(self) -> Dict[str, Any]:

        nodes = sorted(self.nodes.values(), key=lambda x: (x["type"], x["label"]))

        edges = sorted(self.edges.values(), key=lambda x: (x["relation"], x["source"], x["target"]))

        degrees = {node["id"]: 0 for node in nodes}

        for edge in edges:

            degrees[edge["source"]] = degrees.get(edge["source"], 0) + 1

            degrees[edge["target"]] = degrees.get(edge["target"], 0) + 1

        central = sorted(

            [{"node_id": k, "degree": v} for k, v in degrees.items()],

            key=lambda x: (-x["degree"], x["node_id"])

        )[:10]

        type_counts: Dict[str, int] = {}

        for node in nodes:

            type_counts[node["type"]] = type_counts.get(node["type"], 0) + 1

        result = {

            "engine": "CyberLab Relationship Engine",

            "engine_version": ENGINE_VERSION,

            "schema_version": GRAPH_SCHEMA_VERSION,

            "generated_at": _now(),

            "nodes": nodes,

            "edges": edges,

            "summary": {

                "node_count": len(nodes),

                "edge_count": len(edges),

                "node_types": type_counts,

                "most_connected": central,

            },

        }

        result["graph_fingerprint"] = _fingerprint({"nodes": nodes, "edges": edges})

        return result



def _dns_values(osint: Dict[str, Any], key: str) -> List[str]:

    values = osint.get(key)

    if values is None:

        values = _obj(osint.get("dns")).get(key)

    result = []

    for item in _arr(values):

        if isinstance(item, dict):

            value = item.get("value") or item.get("host") or item.get("target") or item.get("exchange")

        else:

            value = item

        value = _text(value)

        if value and value not in result:

            result.append(value.rstrip("."))

    return result



def build_graph(

    url: Optional[str] = None,

    *,

    url_features: Optional[Dict[str, Any]] = None,

    osint: Optional[Dict[str, Any]] = None,

    domain_info: Optional[Dict[str, Any]] = None,

    ssl_info: Optional[Dict[str, Any]] = None,

    threat_intel: Optional[Dict[str, Any]] = None,

    ml: Optional[Dict[str, Any]] = None,

    xai: Optional[Dict[str, Any]] = None,

    correlation: Optional[Dict[str, Any]] = None,

    case: Optional[Dict[str, Any]] = None,

) -> Dict[str, Any]:

    """Build a passive investigation relationship graph.



    Missing evidence is omitted rather than represented as a clean/benign result.

    The function performs no network requests; it only correlates supplied evidence.

    """

    url_features, osint, domain_info = _obj(url_features), _obj(osint), _obj(domain_info)

    ssl_info, threat_intel, ml = _obj(ssl_info), _obj(threat_intel), _obj(ml)

    xai, correlation, case = _obj(xai), _obj(correlation), _obj(case)

    graph = RelationshipGraph()



    target_url = url or osint.get("target_url") or url_features.get("url")

    host = _host_from_url(target_url) or _text(osint.get("host")) or _text(domain_info.get("domain"))

    url_id = graph.add_node("url", target_url, source="URL Analysis", properties={

        "scheme": urlparse(target_url).scheme if target_url and "://" in target_url else None

    }) if target_url else None

    host_type = "ip" if _is_ip(host) else "domain"

    host_id = graph.add_node(host_type, host, source="URL Analysis") if host else None

    if url_id and host_id:

        graph.add_edge(url_id, host_id, "resolves_to" if host_type == "ip" else "supported_by",

                       evidence_source="URL Analysis", properties={"meaning": "URL host"})



    # DNS/IP evidence

    ips = []

    for value in _arr(osint.get("resolved_ips")) + _dns_values(osint, "a_records") + _dns_values(osint, "aaaa_records"):

        value = _text(value)

        if value and _is_ip(value) and value not in ips:

            ips.append(value)

    ip_nodes = {}

    for ip in ips:

        ip_id = graph.add_node("ip", ip, source="DNS/IP OSINT")

        ip_nodes[ip] = ip_id

        if host_id and host_type == "domain":

            graph.add_edge(host_id, ip_id, "resolves_to", evidence_source="DNS/IP OSINT")



    for ns in _dns_values(osint, "ns_records"):

        ns_id = graph.add_node("nameserver", ns, source="DNS/IP OSINT")

        graph.add_edge(host_id, ns_id, "uses_nameserver", evidence_source="DNS/IP OSINT")

    for mx in _dns_values(osint, "mx_records"):

        mx_id = graph.add_node("mail_server", mx, source="DNS/IP OSINT")

        graph.add_edge(host_id, mx_id, "uses_mail_server", evidence_source="DNS/IP OSINT")



    # IP RDAP / network ownership

    for detail in _arr(osint.get("ip_details")):

        if not isinstance(detail, dict):

            continue

        ip = _text(detail.get("ip") or detail.get("address"))

        ip_id = ip_nodes.get(ip) or graph.add_node("ip", ip, source="IP RDAP")

        rdap = _obj(detail.get("rdap"))

        network = _text(rdap.get("name") or detail.get("network") or detail.get("network_name"))

        org = _text(rdap.get("organization") or detail.get("organization") or detail.get("org"))

        if network:

            network_id = graph.add_node("network", network, source="IP RDAP", properties={

                "country": rdap.get("country") or detail.get("country"),

                "cidr": rdap.get("cidr") or detail.get("cidr")

            })

            graph.add_edge(ip_id, network_id, "belongs_to_network", evidence_source="IP RDAP")

        if org:

            org_id = graph.add_node("organization", org, source="IP RDAP")

            graph.add_edge(ip_id, org_id, "registered_to", evidence_source="IP RDAP")



    # Domain RDAP

    if _status_available(domain_info) and host_id:

        registrar = _text(domain_info.get("registrar") or domain_info.get("registrar_name"))

        registrant = _text(domain_info.get("organization") or domain_info.get("registrant_organization"))

        if registrar:

            org_id = graph.add_node("organization", registrar, label=f"Registrar: {registrar}",

                                    source="Domain RDAP", properties={"role": "registrar"})

            graph.add_edge(host_id, org_id, "registered_to", evidence_source="Domain RDAP")

        if registrant:

            org_id = graph.add_node("organization", registrant, source="Domain RDAP",

                                    properties={"role": "registrant"})

            graph.add_edge(host_id, org_id, "registered_to", evidence_source="Domain RDAP")



    # TLS certificate

    if _status_available(ssl_info) and host_id:

        cert = _obj(ssl_info.get("certificate"))

        subject = _text(cert.get("subject") or ssl_info.get("subject"))

        issuer = _text(cert.get("issuer") or ssl_info.get("issuer"))

        serial = _text(cert.get("serial_number") or ssl_info.get("serial_number"))

        cert_value = serial or subject or issuer

        if cert_value:

            cert_id = graph.add_node("certificate", cert_value, label=subject or f"Certificate {cert_value}",

                                     source="SSL/TLS", properties={

                                         "issuer": issuer,

                                         "valid": ssl_info.get("valid"),

                                         "hostname_match": ssl_info.get("hostname_match"),

                                         "not_after": cert.get("not_after") or ssl_info.get("not_after")

                                     })

            graph.add_edge(host_id, cert_id, "secured_by", evidence_source="SSL/TLS")



    # Threat intelligence - only when lookup was actually performed/available.

    if threat_intel and (threat_intel.get("lookup_performed") is True or _status_available(threat_intel)):

        provider = _text(threat_intel.get("provider") or threat_intel.get("source") or "Threat Intelligence")

        ti_id = graph.add_node("threat_intel", provider, source="Threat Intelligence", properties={

            "malicious": threat_intel.get("malicious"),

            "suspicious": threat_intel.get("suspicious"),

            "reputation": threat_intel.get("reputation"),

            "status": threat_intel.get("status")

        })

        graph.add_edge(url_id or host_id, ti_id, "observed_by", evidence_source="Threat Intelligence")



    # ML and XAI are represented as analytical relationships, not OSINT facts.

    if ml:

        model_name = _text(ml.get("model_type") or ml.get("model_file") or "Phishing ML Model")

        model_id = graph.add_node("ml_model", model_name, source="Machine Learning", properties={

            "phishing_probability": ml.get("phishing_probability"),

            "prediction": ml.get("prediction"),

            "confidence": ml.get("confidence")

        })

        graph.add_edge(url_id or host_id, model_id, "predicted_by", evidence_source="Machine Learning")



    xai_rows = _arr(xai.get("top_features") or xai.get("top_contributors") or xai.get("contributions"))

    for item in xai_rows[:12]:

        if not isinstance(item, dict):

            continue

        name = _text(item.get("feature") or item.get("name") or item.get("label"))

        if not name:

            continue

        feature_id = graph.add_node("xai_feature", name, source="XAI", properties={

            "value": item.get("value") or item.get("feature_value"),

            "contribution": item.get("contribution") or item.get("importance") or item.get("shap_value")

        })

        graph.add_edge(url_id or host_id, feature_id, "explained_by", evidence_source="XAI")



    # Correlation evidence

    for direction, relation in (("supporting_evidence", "supported_by"),

                                ("conflicting_evidence", "conflicted_by")):

        for item in _arr(correlation.get(direction))[:25]:

            if not isinstance(item, dict):

                continue

            finding = _text(item.get("finding") or item.get("indicator") or item.get("description"))

            if not finding:

                continue

            ev_id = graph.add_node("evidence", finding, source=_text(item.get("source")) or "Correlation",

                                   properties={"direction": direction, "severity": item.get("severity"),

                                               "confidence": item.get("confidence")})

            graph.add_edge(url_id or host_id, ev_id, relation, evidence_source="Evidence Correlation")



    # Case relationship

    case_id_value = _text(case.get("case_id") or case.get("id"))

    if case_id_value:

        case_id = graph.add_node("case", case_id_value, source="Case Engine", properties={

            "status": case.get("status"), "severity": case.get("severity")

        })

        for entity_id in list(graph.nodes):

            if entity_id != case_id and not entity_id.startswith("case:"):

                graph.add_edge(entity_id, case_id, "part_of_case", evidence_source="Case Engine")



    result = graph.export()

    result["target"] = {"url": target_url, "host": host}

    result["source_status"] = {

        "url": bool(target_url),

        "dns_ip": bool(osint),

        "domain_rdap": bool(domain_info),

        "ssl_tls": bool(ssl_info),

        "threat_intelligence": bool(threat_intel),

        "machine_learning": bool(ml),

        "xai": bool(xai),

        "correlation": bool(correlation),

        "case": bool(case),

    }

    result["safety"] = {

        "passive_only": True,

        "network_requests_performed": False,

        "scanning": False,

        "exploitation": False,

        "note": "The engine only correlates evidence already supplied by other backend modules."

    }

    return result



def graph_for_case(case: Dict[str, Any]) -> Dict[str, Any]:

    """Convenience adapter for a Case Engine export."""

    case = _obj(case)

    analysis = _obj(case.get("analysis"))

    return build_graph(

        case.get("target") if isinstance(case.get("target"), str) else _obj(case.get("target")).get("url"),

        url_features=analysis.get("url_features"),

        osint=analysis.get("osint"),

        domain_info=analysis.get("domain_info"),

        ssl_info=analysis.get("ssl_info"),

        threat_intel=analysis.get("threat_intel"),

        ml=analysis.get("ml") or case.get("ml"),

        xai=analysis.get("xai") or case.get("xai"),

        correlation=analysis.get("correlation") or case.get("correlation"),

        case=case,

    )



def verify_graph(graph: Dict[str, Any]) -> Dict[str, Any]:

    """Validate node/edge references and the graph fingerprint."""

    graph = _obj(graph)

    nodes = _arr(graph.get("nodes"))

    edges = _arr(graph.get("edges"))

    node_ids = {n.get("id") for n in nodes if isinstance(n, dict)}

    broken = []

    for edge in edges:

        if not isinstance(edge, dict):

            continue

        if edge.get("source") not in node_ids or edge.get("target") not in node_ids:

            broken.append(edge.get("id"))

    expected = _fingerprint({"nodes": nodes, "edges": edges})

    actual = graph.get("graph_fingerprint")

    return {

        "valid": not broken and actual == expected,

        "fingerprint_valid": actual == expected,

        "broken_edges": broken,

        "nodes_checked": len(nodes),

        "edges_checked": len(edges),

    }



def capabilities() -> Dict[str, Any]:

    return {

        "engine": "CyberLab Relationship Engine",

        "version": ENGINE_VERSION,

        "schema_version": GRAPH_SCHEMA_VERSION,

        "inputs": [

            "URL", "URL features", "DNS/IP OSINT", "Domain RDAP", "SSL/TLS",

            "Threat intelligence", "ML", "XAI", "Evidence correlation", "Case Engine"

        ],

        "node_types": sorted(NODE_TYPES),

        "edge_types": sorted(EDGE_TYPES),

        "features": [

            "Normalized deduplicated graph",

            "Evidence source provenance",

            "Passive URL/domain/IP relationship mapping",

            "DNS nameserver and mail-server relationships",

            "IP RDAP network and organization relationships",

            "Domain registration relationships",

            "TLS certificate relationships",

            "Threat-intelligence relationships",

            "ML and XAI analytical relationships",

            "Supporting/conflicting evidence relationships",

            "Case linkage",

            "Graph SHA-256 fingerprint",

            "Broken-edge and fingerprint verification",

            "Frontend-ready nodes and edges"

        ],

        "safety": "Passive correlation only; no scanning or exploitation."

    }
