# ============================================================
# File Name: report_engine.py
# Project: AI-Powered Cybersecurity Simulator with OSINT-Based Phishing Detection
# Description: Advanced SOC investigation reporting, IOC export,
# evidence reporting, executive summaries, analyst findings,
# machine-readable exports and report-integrity engine.
# ============================================================

from __future__ import annotations
from datetime import datetime,timezone
from hashlib import sha256
from typing import Any,Dict,List,Optional
from urllib.parse import urlparse
import csv
import io
import json
import re
import uuid

ENGINE_VERSION="5.0.0"
REPORT_SCHEMA_VERSION="5.0"

# ============================================================
# GENERAL HELPERS
# ============================================================

def _now()->str:
    return datetime.now(timezone.utc).isoformat()

def _safe(value,default="Unavailable"):
    if value is None or value=="":
        return default
    return value

def _number(value,default=None):
    try:
        if value is None:
            return default
        return float(value)
    except (TypeError,ValueError):
        return default

def _json(value)->str:
    return json.dumps(
        value,
        ensure_ascii=False,
        default=str,
        sort_keys=True,
        separators=(",",":")
    )

def _fingerprint(value)->str:
    return sha256(
        _json(value).encode("utf-8")
    ).hexdigest()

def _csv_value(value)->str:
    if value is None:
        return ""
    if isinstance(value,(dict,list,tuple,set)):
        return json.dumps(
            value,
            ensure_ascii=False,
            default=str
        )
    return str(value)

def _markdown_escape(value)->str:
    value=str(value if value is not None else "Unavailable")
    value=value.replace("|","\\|")
    value=value.replace("\n"," ")
    return value

def _list(value)->List[Any]:
    if value is None:
        return []
    if isinstance(value,list):
        return value
    if isinstance(value,(tuple,set)):
        return list(value)
    return [value]

def _case_id(case)->str:
    existing=case.get("case_id")
    if existing:
        return str(existing)
    fingerprint=case.get("evidence_fingerprint")
    if fingerprint:
        return f"CASE-{str(fingerprint)[:12].upper()}"
    return f"CASE-{uuid.uuid4().hex[:12].upper()}"

def _risk_label(score)->str:
    score=_number(score,None)
    if score is None:
        return "Insufficient Evidence"
    if score>=80:
        return "Critical"
    if score>=70:
        return "High"
    if score>=40:
        return "Elevated"
    if score>=20:
        return "Low"
    return "Minimal Observed Risk"

def _sanitize_filename(value)->str:
    value=re.sub(r"[^A-Za-z0-9._-]+","_",str(value))
    return value.strip("._") or "report"

# ============================================================
# CASE NORMALIZATION
# ============================================================

def normalize_case(case:Dict[str,Any])->Dict[str,Any]:
    """
    Normalize an investigation case without inventing missing data.
    """
    case=dict(case or {})
    executive=case.get("executive_summary") or {}
    confidence=case.get("analyst_confidence") or {}
    verdict=case.get("verdict_context") or {}
    normalized={
        "case_id":_case_id(case),
        "target":case.get("target"),
        "generated_at":case.get("generated_at"),
        "evidence_fingerprint":case.get("evidence_fingerprint"),
        "executive_summary":executive,
        "analyst_confidence":confidence,
        "verdict_context":verdict,
        "iocs":case.get("iocs") or {},
        "techniques":case.get("techniques") or [],
        "source_matrix":case.get("source_matrix") or [],
        "unavailable_sources":case.get("unavailable_sources") or case.get("evidence_gaps") or [],
        "evidence_conflicts":case.get("evidence_conflicts") or [],
        "soc_actions":case.get("soc_actions") or [],
        "ai_context":case.get("ai_context"),
        "limitations":case.get("limitations") or [],
        "status":case.get("status"),
        "severity":case.get("severity"),
        "timeline":case.get("timeline") or [],
        "evidence":case.get("evidence") or [],
        "notes":case.get("notes") or [],
        "analysis":case.get("analysis") or {},
        "correlation":case.get("correlation") or (case.get("analysis") or {}).get("correlation") or {},
        "risk":case.get("risk") or (case.get("analysis") or {}).get("risk") or {},
        "ml":case.get("ml") or (case.get("analysis") or {}).get("ml") or {},
        "xai":case.get("xai") or (case.get("analysis") or {}).get("xai") or {}
    }
    return normalized

# ============================================================
# JSON REPORT
# ============================================================

def json_report(case):
    """
    Backward-compatible JSON report.
    """
    return json.dumps(
        case,
        indent=2,
        ensure_ascii=False,
        default=str
    )

def structured_json_report(case)->str:
    """
    Generate a professional versioned report envelope.
    """
    normalized=normalize_case(case)
    payload={
        "report":{
            "title":"AI/OSINT Phishing Investigation Report",
            "report_type":"SOC Defensive Investigation",
            "schema_version":REPORT_SCHEMA_VERSION,
            "engine_version":ENGINE_VERSION,
            "generated_at":_now(),
            "case_id":normalized["case_id"]
        },
        "investigation":normalized
    }
    payload["report"]["report_fingerprint"]=_fingerprint(
        payload["investigation"]
    )
    return json.dumps(
        payload,
        indent=2,
        ensure_ascii=False,
        default=str
    )

# ============================================================
# IOC CSV
# ============================================================

def ioc_csv(case):
    """
    Backward-compatible IOC CSV export.
    """
    out=io.StringIO()
    writer=csv.writer(out)
    writer.writerow([
        "type",
        "value"
    ])
    for kind,values in (case.get("iocs") or {}).items():
        for value in _list(values):
            writer.writerow([
                kind,
                _csv_value(value)
            ])
    return out.getvalue()

def advanced_ioc_csv(case)->str:
    """
    Rich IOC export suitable for SOC review/import.
    """
    normalized=normalize_case(case)
    out=io.StringIO()
    writer=csv.writer(out)
    writer.writerow([
        "case_id",
        "ioc_type",
        "value",
        "target",
        "risk_score",
        "verdict",
        "evidence_fingerprint"
    ])
    executive=normalized["executive_summary"]
    verdict=normalized["verdict_context"]
    risk_score=executive.get("risk_score")
    verdict_label=(
        verdict.get("label")
        or executive.get("verdict")
        or _risk_label(risk_score)
    )
    for kind,values in normalized["iocs"].items():
        for value in _list(values):
            writer.writerow([
                normalized["case_id"],
                kind,
                _csv_value(value),
                normalized["target"],
                risk_score,
                verdict_label,
                normalized["evidence_fingerprint"]
            ])
    return out.getvalue()

# ============================================================
# EVIDENCE CSV
# ============================================================

def evidence_csv(case)->str:
    """
    Export evidence-source availability and reliability.
    """
    normalized=normalize_case(case)
    out=io.StringIO()
    writer=csv.writer(out)
    writer.writerow([
        "case_id",
        "source",
        "status",
        "available",
        "reliability",
        "kind",
        "weight"
    ])
    for item in normalized["source_matrix"]:
        writer.writerow([
            normalized["case_id"],
            item.get("source"),
            item.get(
                "status",
                "Available" if item.get("available") else "Unavailable"
            ),
            item.get("available"),
            item.get(
                "reliability",
                item.get("trust")
            ),
            item.get("kind"),
            item.get("weight")
        ])
    return out.getvalue()

# ============================================================
# TECHNIQUE CSV
# ============================================================

def technique_csv(case)->str:
    normalized=normalize_case(case)
    out=io.StringIO()
    writer=csv.writer(out)
    writer.writerow([
        "case_id",
        "technique_id",
        "technique",
        "severity",
        "source",
        "evidence"
    ])
    for item in normalized["techniques"]:
        writer.writerow([
            normalized["case_id"],
            item.get("id"),
            item.get("technique"),
            item.get("severity"),
            item.get("source"),
            item.get("evidence")
        ])
    return out.getvalue()

# ============================================================
# CONFLICT CSV
# ============================================================

def conflict_csv(case)->str:
    normalized=normalize_case(case)
    out=io.StringIO()
    writer=csv.writer(out)
    writer.writerow([
        "case_id",
        "conflict_type",
        "severity",
        "detail"
    ])
    for item in normalized["evidence_conflicts"]:
        writer.writerow([
            normalized["case_id"],
            item.get("type"),
            item.get("severity"),
            item.get("detail")
        ])
    return out.getvalue()

# ============================================================
# MARKDOWN TABLE HELPER
# ============================================================

def _table(headers,rows)->List[str]:
    lines=[
        "| "+" | ".join(headers)+" |",
        "| "+" | ".join(["---"]*len(headers))+" |"
    ]
    for row in rows:
        lines.append(
            "| "
            +" | ".join(
                _markdown_escape(value)
                for value in row
            )
            +" |"
        )
    return lines

# ============================================================
# PROFESSIONAL MARKDOWN REPORT
# ============================================================

def markdown_report(case):
    """
    Professional human-readable SOC investigation report.

    Remains compatible with:
        markdown_report(case)
    """
    normalized=normalize_case(case)
    executive=normalized["executive_summary"]
    confidence=normalized["analyst_confidence"]
    verdict=normalized["verdict_context"]
    target=normalized["target"]
    risk_score=executive.get("risk_score")
    probability=executive.get("ml_phishing_probability")
    verdict_label=(
        verdict.get("label")
        or executive.get("verdict")
        or _risk_label(risk_score)
    )
    lines=[
        "# AI/OSINT Phishing Investigation Report",
        "",
        "## Case Information",
        "",
        f"- **Case ID:** `{normalized['case_id']}`",
        f"- **Target:** `{_safe(target)}`",
        f"- **Investigation Time:** {_safe(normalized['generated_at'])}",
        f"- **Report Generated:** {_now()}",
        f"- **Evidence Fingerprint:** `{_safe(normalized['evidence_fingerprint'])}`",
        "",
        "## Executive Summary",
        "",
        f"- **Verdict:** {verdict_label}",
        f"- **Risk Score:** {_safe(risk_score)}/100",
        f"- **ML Phishing Probability:** {_safe(probability)}%",
        f"- **Analyst Confidence:** {_safe(confidence.get('score'))}% ({_safe(confidence.get('level'))})",
        f"- **Evidence Coverage:** {_safe(confidence.get('coverage_percent'))}%",
        f"- **Correlated Techniques:** {len(normalized['techniques'])}",
        f"- **Evidence Conflicts:** {len(normalized['evidence_conflicts'])}",
        f"- **Unavailable Sources:** {len(normalized['unavailable_sources'])}",
        ""
    ]

    # --------------------------------------------------------
    # VERDICT CONTEXT
    # --------------------------------------------------------

    lines.extend([
        "## Verdict Context",
        "",
        str(
            verdict.get(
                "caution",
                "The result is defensive decision-support and should be interpreted together with the available evidence."
            )
        ),
        ""
    ])

    # --------------------------------------------------------
    # SOURCE MATRIX
    # --------------------------------------------------------

    lines.extend([
        "## Evidence Source Matrix",
        ""
    ])

    if normalized["source_matrix"]:
        rows=[]
        for item in normalized["source_matrix"]:
            rows.append([
                item.get("source"),
                item.get(
                    "status",
                    "Available" if item.get("available") else "Unavailable"
                ),
                item.get(
                    "reliability",
                    item.get("trust")
                ),
                item.get("kind")
            ])
        lines.extend(
            _table(
                [
                    "Source",
                    "Status",
                    "Reliability",
                    "Evidence Type"
                ],
                rows
            )
        )
    else:
        lines.append(
            "No evidence-source matrix was provided."
        )

    lines.append("")

    # --------------------------------------------------------
    # IOC SECTION
    # --------------------------------------------------------

    lines.extend([
        "## Indicators of Interest",
        ""
    ])

    ioc_rows=[]

    for kind,values in normalized["iocs"].items():
        for value in _list(values):
            ioc_rows.append([
                kind,
                _csv_value(value)
            ])

    if ioc_rows:
        lines.extend(
            _table(
                [
                    "Type",
                    "Value"
                ],
                ioc_rows
            )
        )
    else:
        lines.append(
            "No indicators were extracted from available evidence."
        )

    lines.append("")

    # --------------------------------------------------------
    # TECHNIQUES
    # --------------------------------------------------------

    lines.extend([
        "## Correlated Phishing Techniques",
        ""
    ])

    if normalized["techniques"]:
        technique_rows=[]
        for item in normalized["techniques"]:
            technique_rows.append([
                item.get("id"),
                item.get("technique"),
                item.get("severity"),
                item.get("source"),
                item.get("evidence")
            ])
        lines.extend(
            _table(
                [
                    "ID",
                    "Technique",
                    "Severity",
                    "Source",
                    "Evidence"
                ],
                technique_rows
            )
        )
    else:
        lines.append(
            "No phishing technique was mapped from the available evidence."
        )

    lines.append("")

    # --------------------------------------------------------
    # CONFLICTS
    # --------------------------------------------------------

    lines.extend([
        "## Evidence Conflicts",
        ""
    ])

    if normalized["evidence_conflicts"]:
        conflict_rows=[]
        for item in normalized["evidence_conflicts"]:
            conflict_rows.append([
                item.get("type"),
                item.get("severity"),
                item.get("detail")
            ])
        lines.extend(
            _table(
                [
                    "Conflict",
                    "Severity",
                    "Details"
                ],
                conflict_rows
            )
        )
    else:
        lines.append(
            "No material cross-source conflicts were reported."
        )

    lines.append("")

    # --------------------------------------------------------
    # EVIDENCE GAPS
    # --------------------------------------------------------

    lines.extend([
        "## Evidence Gaps",
        ""
    ])

    if normalized["unavailable_sources"]:
        for source in normalized["unavailable_sources"]:
            lines.append(
                f"- {source}: Unavailable"
            )
    else:
        lines.append(
            "No evidence source was explicitly marked unavailable."
        )

    lines.append("")

    # --------------------------------------------------------
    # AI/XAI
    # --------------------------------------------------------

    lines.extend([
        "## AI / XAI Analysis",
        ""
    ])

    ai=normalized["ai_context"]

    if isinstance(ai,dict) and ai:
        if ai.get("risk_level") is not None:
            lines.append(
                f"- **AI Risk Level:** {ai.get('risk_level')}"
            )
        if ai.get("explanation"):
            lines.extend([
                "",
                str(ai.get("explanation"))
            ])
        contributors=ai.get(
            "top_risk_contributors"
        ) or []
        if contributors:
            lines.extend([
                "",
                "### Important Contributors",
                ""
            ])
            for contributor in contributors:
                if isinstance(contributor,dict):
                    name=(
                        contributor.get("feature")
                        or contributor.get("name")
                        or contributor.get("signal")
                        or "Evidence"
                    )
                    value=(
                        contributor.get("explanation")
                        or contributor.get("reason")
                        or contributor.get("value")
                    )
                    lines.append(
                        f"- **{name}:** {_safe(value)}"
                    )
                else:
                    lines.append(
                        f"- {contributor}"
                    )
    else:
        lines.append(
            "AI/XAI context was not available for this report."
        )

    lines.append("")

    # --------------------------------------------------------
    # SOC ACTIONS
    # --------------------------------------------------------

    lines.extend([
        "## Recommended SOC Actions",
        ""
    ])

    if normalized["soc_actions"]:
        for action in normalized["soc_actions"]:
            if isinstance(action,dict):
                priority=action.get("priority")
                category=action.get("category")
                text=(
                    action.get("action")
                    or action.get("recommendation")
                )
                prefix=""
                if priority is not None:
                    prefix+=f"P{priority} "
                if category:
                    prefix+=f"[{category}] "
                lines.append(
                    f"- **{prefix.strip()}** {_safe(text)}"
                )
            else:
                lines.append(
                    f"- {action}"
                )
    else:
        lines.append(
            "No SOC actions were generated."
        )

    lines.append("")

    # --------------------------------------------------------
    # LIMITATIONS
    # --------------------------------------------------------

    lines.extend([
        "## Investigation Limitations",
        ""
    ])

    limitations=normalized["limitations"] or [
        "Passive evidence can be incomplete or change over time.",
        "Machine-learning output is supporting evidence and not proof.",
        "Unavailable threat intelligence must not be interpreted as a clean reputation result."
    ]

    for limitation in limitations:
        lines.append(
            f"- {limitation}"
        )

    lines.extend([
        "",
        "---",
        "",
        f"Report Engine: {ENGINE_VERSION}",
        "",
        "This report was generated for defensive cybersecurity investigation and training."
    ])

    return "\n".join(lines)+"\n"

# ============================================================
# EXECUTIVE SUMMARY
# ============================================================

def executive_report(case)->Dict[str,Any]:
    normalized=normalize_case(case)
    executive=normalized["executive_summary"]
    confidence=normalized["analyst_confidence"]
    verdict=normalized["verdict_context"]
    risk=executive.get("risk_score")
    return {
        "case_id":normalized["case_id"],
        "target":normalized["target"],
        "verdict":(
            verdict.get("label")
            or executive.get("verdict")
            or _risk_label(risk)
        ),
        "risk_score":risk,
        "ml_phishing_probability":executive.get(
            "ml_phishing_probability"
        ),
        "analyst_confidence":confidence.get("score"),
        "confidence_level":confidence.get("level"),
        "evidence_coverage":confidence.get(
            "coverage_percent"
        ),
        "ioc_count":sum(
            len(_list(values))
            for values in normalized["iocs"].values()
        ),
        "technique_count":len(
            normalized["techniques"]
        ),
        "conflict_count":len(
            normalized["evidence_conflicts"]
        ),
        "evidence_gap_count":len(
            normalized["unavailable_sources"]
        ),
        "evidence_fingerprint":normalized[
            "evidence_fingerprint"
        ]
    }

# ============================================================
# DEFENSIVE STIX-LIKE IOC EXPORT
# ============================================================

def stix_like_export(case)->str:
    """
    Lightweight STIX-inspired defensive IOC bundle.

    This intentionally does not claim full STIX 2.1 compliance.
    It provides a structured format suitable for the project UI,
    research demonstration and defensive data exchange.
    """
    normalized=normalize_case(case)
    objects=[]
    timestamp=_now()

    mapping={
        "domain":"domain-name",
        "ip":"ipv4-addr",
        "public_ip":"ipv4-addr",
        "url":"url"
    }

    for kind,values in normalized["iocs"].items():
        object_type=mapping.get(kind)
        if not object_type:
            continue
        for value in _list(values):
            objects.append({
                "type":object_type,
                "id":f"{object_type}--{uuid.uuid4()}",
                "value":str(value),
                "created":timestamp,
                "case_id":normalized["case_id"]
            })

    bundle={
        "type":"defensive-ioc-bundle",
        "spec_version":"project-1.0",
        "id":f"bundle--{uuid.uuid4()}",
        "created":timestamp,
        "case_id":normalized["case_id"],
        "objects":objects
    }

    bundle["bundle_fingerprint"]=_fingerprint(
        objects
    )

    return json.dumps(
        bundle,
        indent=2,
        ensure_ascii=False
    )

# ============================================================
# REPORT MANIFEST
# ============================================================

def report_manifest(case)->Dict[str,Any]:
    """
    Produce integrity metadata for all generated report formats.
    """
    json_data=structured_json_report(case)
    markdown_data=markdown_report(case)
    ioc_data=advanced_ioc_csv(case)
    evidence_data=evidence_csv(case)
    technique_data=technique_csv(case)
    conflict_data=conflict_csv(case)

    normalized=normalize_case(case)

    return {
        "case_id":normalized["case_id"],
        "generated_at":_now(),
        "engine_version":ENGINE_VERSION,
        "files":{
            "report.json":{
                "sha256":sha256(
                    json_data.encode("utf-8")
                ).hexdigest(),
                "bytes":len(
                    json_data.encode("utf-8")
                )
            },
            "report.md":{
                "sha256":sha256(
                    markdown_data.encode("utf-8")
                ).hexdigest(),
                "bytes":len(
                    markdown_data.encode("utf-8")
                )
            },
            "iocs.csv":{
                "sha256":sha256(
                    ioc_data.encode("utf-8")
                ).hexdigest(),
                "bytes":len(
                    ioc_data.encode("utf-8")
                )
            },
            "evidence.csv":{
                "sha256":sha256(
                    evidence_data.encode("utf-8")
                ).hexdigest(),
                "bytes":len(
                    evidence_data.encode("utf-8")
                )
            },
            "techniques.csv":{
                "sha256":sha256(
                    technique_data.encode("utf-8")
                ).hexdigest(),
                "bytes":len(
                    technique_data.encode("utf-8")
                )
            },
            "conflicts.csv":{
                "sha256":sha256(
                    conflict_data.encode("utf-8")
                ).hexdigest(),
                "bytes":len(
                    conflict_data.encode("utf-8")
                )
            }
        }
    }

# ============================================================
# COMPLETE REPORT BUNDLE
# ============================================================

def build_report_bundle(case)->Dict[str,Any]:
    """
    Generate every report representation at once.

    Useful for a FastAPI endpoint such as:
        GET /api/report/{case_id}
    """
    normalized=normalize_case(case)

    bundle={
        "case_id":normalized["case_id"],
        "generated_at":_now(),
        "executive_summary":executive_report(case),
        "json":structured_json_report(case),
        "markdown":markdown_report(case),
        "ioc_csv":advanced_ioc_csv(case),
        "evidence_csv":evidence_csv(case),
        "technique_csv":technique_csv(case),
        "conflict_csv":conflict_csv(case),
        "stix_like":stix_like_export(case)
    }

    bundle["manifest"]=report_manifest(case)

    bundle["bundle_fingerprint"]=_fingerprint({
        "case_id":bundle["case_id"],
        "executive_summary":bundle["executive_summary"],
        "manifest":bundle["manifest"]
    })

    return bundle

# ============================================================
# DOWNLOAD FILE NAMES
# ============================================================

def report_filenames(case)->Dict[str,str]:
    normalized=normalize_case(case)
    case_id=_sanitize_filename(
        normalized["case_id"]
    )
    host="target"

    try:
        parsed=urlparse(
            str(
                normalized["target"]
                or ""
            )
        )
        if parsed.hostname:
            host=_sanitize_filename(
                parsed.hostname
            )
    except Exception:
        pass

    base=f"{case_id}_{host}"

    return {
        "json":f"{base}_investigation.json",
        "markdown":f"{base}_report.md",
        "ioc_csv":f"{base}_iocs.csv",
        "evidence_csv":f"{base}_evidence.csv",
        "technique_csv":f"{base}_techniques.csv",
        "conflict_csv":f"{base}_conflicts.csv",
        "stix_like":f"{base}_ioc_bundle.json",
        "manifest":f"{base}_manifest.json"
    }

# ============================================================
# ENGINE CAPABILITIES
# ============================================================

def capabilities()->Dict[str,Any]:
    return {
        "engine":"Advanced SOC Report Engine",
        "version":ENGINE_VERSION,
        "schema_version":REPORT_SCHEMA_VERSION,
        "formats":[
            "JSON",
            "Structured JSON",
            "Markdown",
            "IOC CSV",
            "Evidence CSV",
            "Technique CSV",
            "Conflict CSV",
            "STIX-like defensive IOC JSON"
        ],
        "features":[
            "Executive investigation summary",
            "IOC export",
            "Evidence-source matrix",
            "Correlated phishing techniques",
            "Evidence conflict reporting",
            "Evidence-gap reporting",
            "AI/XAI context",
            "Prioritized SOC actions",
            "Report fingerprints",
            "SHA-256 report manifest",
            "Case-specific filenames",
            "Machine-readable report bundle"
        ],
        "backward_compatible_functions":[
            "json_report(case)",
            "ioc_csv(case)",
            "markdown_report(case)"
        ],
        "safety":"Defensive reporting only; unavailable evidence is not represented as clean evidence."
    }

# ============================================================
# CASE / CORRELATION INTEGRATION (v5)
# ============================================================

def case_timeline_csv(case)->str:
    """Export Case Engine timeline events without inventing missing events."""
    normalized=normalize_case(case)
    out=io.StringIO()
    writer=csv.writer(out)
    writer.writerow(["case_id","timestamp","event","actor","details"])
    for item in normalized.get("timeline") or []:
        if not isinstance(item,dict):
            continue
        writer.writerow([
            normalized["case_id"],
            item.get("timestamp"),
            item.get("event") or item.get("type"),
            item.get("actor"),
            _csv_value(item.get("details"))
        ])
    return out.getvalue()

def case_evidence_csv(case)->str:
    """Export evidence recorded by Case Engine with integrity metadata."""
    normalized=normalize_case(case)
    out=io.StringIO()
    writer=csv.writer(out)
    writer.writerow([
        "case_id","evidence_id","source","finding","value",
        "severity","fingerprint","recorded_at"
    ])
    for item in normalized.get("evidence") or []:
        if not isinstance(item,dict):
            continue
        writer.writerow([
            normalized["case_id"],
            item.get("evidence_id"),
            item.get("source"),
            item.get("finding"),
            _csv_value(item.get("value")),
            item.get("severity"),
            item.get("fingerprint"),
            item.get("recorded_at") or item.get("timestamp")
        ])
    return out.getvalue()

def correlation_report(case)->Dict[str,Any]:
    """Return correlation information in a report-friendly, lossless form."""
    normalized=normalize_case(case)
    correlation=normalized.get("correlation") or {}
    if not isinstance(correlation,dict):
        correlation={}
    return {
        "case_id":normalized["case_id"],
        "supporting_evidence":correlation.get("supporting_evidence") or [],
        "conflicting_evidence":correlation.get("conflicting_evidence") or [],
        "neutral_evidence":correlation.get("neutral_evidence") or [],
        "evidence_gaps":correlation.get("evidence_gaps") or correlation.get("gaps") or [],
        "source_status":correlation.get("source_status") or {},
        "coverage":correlation.get("coverage"),
        "confidence":correlation.get("confidence"),
        "correlation_state":correlation.get("correlation_state"),
        "final_assessment":correlation.get("final_assessment"),
        "evidence_fingerprint":correlation.get("evidence_fingerprint")
    }

def verify_report_fingerprint(case,expected_fingerprint)->bool:
    """Verify a normalized investigation fingerprint supplied by a caller."""
    if not expected_fingerprint:
        return False
    return _fingerprint(normalize_case(case))==str(expected_fingerprint)

def report_integrity(case)->Dict[str,Any]:
    """Create integrity metadata for the normalized case and its evidence."""
    normalized=normalize_case(case)
    evidence=normalized.get("evidence") or []
    return {
        "case_id":normalized["case_id"],
        "generated_at":_now(),
        "normalized_case_sha256":_fingerprint(normalized),
        "evidence_sha256":_fingerprint(evidence),
        "case_evidence_fingerprint":normalized.get("evidence_fingerprint"),
        "algorithm":"SHA-256"
    }

# Preserve the v4 bundle while enriching it with the Case Engine and
# Evidence Correlation outputs.
_build_report_bundle_v4=build_report_bundle
def build_report_bundle(case)->Dict[str,Any]:
    bundle=_build_report_bundle_v4(case)
    bundle["case_timeline_csv"]=case_timeline_csv(case)
    bundle["case_evidence_csv"]=case_evidence_csv(case)
    bundle["correlation"]=correlation_report(case)
    bundle["integrity"]=report_integrity(case)
    bundle["bundle_fingerprint"]=_fingerprint({
        "case_id":bundle.get("case_id"),
        "executive_summary":bundle.get("executive_summary"),
        "manifest":bundle.get("manifest"),
        "correlation":bundle.get("correlation"),
        "integrity":bundle.get("integrity")
    })
    return bundle

_report_filenames_v4=report_filenames
def report_filenames(case)->Dict[str,str]:
    names=_report_filenames_v4(case)
    normalized=normalize_case(case)
    case_id=_sanitize_filename(normalized["case_id"])
    names["case_timeline_csv"]=f"{case_id}_timeline.csv"
    names["case_evidence_csv"]=f"{case_id}_case_evidence.csv"
    names["correlation"]=f"{case_id}_correlation.json"
    names["integrity"]=f"{case_id}_integrity.json"
    return names

_capabilities_v4=capabilities
def capabilities()->Dict[str,Any]:
    data=_capabilities_v4()
    data["version"]=ENGINE_VERSION
    data["schema_version"]=REPORT_SCHEMA_VERSION
    formats=list(data.get("formats") or [])
    for item in ["Case Timeline CSV","Case Evidence CSV","Correlation JSON","Integrity JSON"]:
        if item not in formats:
            formats.append(item)
    data["formats"]=formats
    features=list(data.get("features") or [])
    for item in [
        "Case Engine timeline export",
        "Case Engine evidence export",
        "Evidence-correlation reporting",
        "Case and evidence SHA-256 integrity metadata",
        "XAI/risk/ML analysis preservation"
    ]:
        if item not in features:
            features.append(item)
    data["features"]=features
    return data
