from __future__ import annotations

import logging

from copy import deepcopy
from datetime import datetime, timezone
from uuid import uuid4

from sqlalchemy import select, text

from ..database import db_session, init_db
from ..models.incident import (
    CaseResponseHistory,
    CaseTimelineEntry,
    InvestigationCase,
    SecurityAlert,
)
from ..models.event import SecurityEvent
from ..services import copilot_engine
from ..services.correlation import build_chain
from ..case_engine import update_status


ACTION_CATALOG = {
    "isolate_endpoint": {
        "label": "Isolate endpoint (simulation)",
        "risk": "medium",
        "reason": "Contain suspected endpoint activity while preserving evidence.",
        "expected_outcome": "The simulated endpoint is marked isolated and monitoring remains active.",
    },
    "block_suspicious_ip": {
        "label": "Block suspicious IP (simulation)",
        "risk": "medium",
        "reason": "Prevent a reported indicator from participating in further simulated traffic.",
        "expected_outcome": "The suspicious IP is marked blocked in the simulation state only.",
    },
    "disable_compromised_account": {
        "label": "Disable compromised account (simulation)",
        "risk": "high",
        "reason": "Reduce simulated account misuse until analyst identity review is complete.",
        "expected_outcome": "The simulated account is marked disabled without changing a real account.",
    },
    "quarantine_suspicious_file": {
        "label": "Quarantine suspicious file (simulation)",
        "risk": "medium",
        "reason": "Prevent further simulated file use while evidence is reviewed.",
        "expected_outcome": "The suspicious file is marked quarantined in simulation state.",
    },
    "monitor_suspicious_activity": {
        "label": "Monitor suspicious activity (simulation)",
        "risk": "low",
        "reason": "Collect additional defensive context when immediate containment is uncertain.",
        "expected_outcome": "The simulated activity is marked under monitoring.",
    },
}

logger = logging.getLogger(__name__)

PLAN_STATUSES = {
    "proposed",
    "approved",
    "rejected",
    "executing",
    "executed",
    "verified",
    "failed",
    "closed",
}


def _utc_now():
    return datetime.now(timezone.utc)


def _clean(value, limit=4000):
    if value is None:
        return None
    value = str(value).strip()
    return value[:limit] if value else None


def _case_alert_validation(db, case_id, alert_id=None):
    case = db.get(InvestigationCase, str(case_id).strip())
    if case is None:
        raise LookupError("Case not found.")
    if str(case.status).lower() in {"closed"}:
        raise ValueError("A closed case cannot receive a new response plan.")
    if alert_id:
        alert = db.get(SecurityAlert, str(alert_id).strip())
        if alert is None:
            raise LookupError("Alert not found.")
        if alert.case_id != str(case_id).strip():
            raise ValueError("Alert is not associated with the requested case.")
    return case


def _actual_evidence_references(case_id):
    try:
        context = build_chain(str(case_id))
    except Exception:
        logger.warning(
            "Could not load case evidence references for response plan %s.",
            case_id,
            exc_info=True,
        )
        return [], True
    references = []
    if isinstance(context, dict):
        for key in ("case_evidence", "evidence", "alerts", "nodes"):
            value = context.get(key)
            if isinstance(value, list):
                for item in value:
                    if not isinstance(item, dict):
                        continue
                    for field in ("id", "evidence_id", "event_id", "alert_id"):
                        candidate = item.get(field)
                        if candidate and str(candidate) not in references:
                            references.append(str(candidate))
    return references[:50], False


def _ai_recommendation(case_id, action_type, use_llm):
    catalog = ACTION_CATALOG[action_type]
    evidence_refs, evidence_context_unavailable = (
        _actual_evidence_references(case_id)
    )
    try:
        copilot = copilot_engine.answer(
            case_id,
            (
                "Explain a controlled simulation response recommendation "
                f"for action {catalog['label']}. "
                "Summarize supporting evidence, expected outcome, limitations "
                "and why this simulation must require analyst approval."
            ),
            use_llm=bool(use_llm),
        )
    except Exception:
        logger.warning(
            "SOC Copilot recommendation failed for case %s; "
            "using deterministic fallback.",
            case_id,
            exc_info=True,
        )
        copilot = None

    if isinstance(copilot, dict):
        summary = copilot.get("summary") or copilot.get("investigation_summary")
        findings = copilot.get("findings") or copilot.get("important_findings") or []
        limitations = copilot.get("limitations") or []
        recommendations = copilot.get("recommendations") or []
        if isinstance(summary, dict):
            summary_text = str(summary)
        else:
            summary_text = str(summary or "Deterministic case evidence reviewed.")
        explanation = (
            f"{catalog['reason']} "
            f"{summary_text} "
            f"{' '.join(str(x) for x in findings[:5])}".strip()
        )
        ai_limitations = list(limitations)[:10]
        if evidence_context_unavailable:
            ai_limitations.append(
                "Case evidence references could not be loaded; "
                "analyst review of source records is required."
            )
        ai_recommendation = {
            "model_type": copilot.get("model_type", "deterministic_evidence_analysis"),
            "external_llm_called": bool(copilot.get("external_llm_called")),
            "summary": summary_text,
            "findings": list(findings)[:10],
            "limitations": ai_limitations,
            "recommendations": list(recommendations)[:10],
            "explanation": explanation,
        }
    else:
        fallback_limitations = [
            "No external LLM or usable Copilot response was available.",
        ]
        if evidence_context_unavailable:
            fallback_limitations.append(
                "Case evidence references could not be loaded; "
                "analyst review of source records is required."
            )
        ai_recommendation = {
            "model_type": "deterministic_fallback",
            "external_llm_called": False,
            "summary": "Case evidence was reviewed deterministically.",
            "findings": [],
            "limitations": fallback_limitations,
            "recommendations": [
                "Require analyst review before any simulated response.",
            ],
            "explanation": catalog["reason"],
        }

    return {
        "action_type": action_type,
        "action_label": catalog["label"],
        "reason": catalog["reason"],
        "expected_outcome": catalog["expected_outcome"],
        "risk_level": catalog["risk"],
        "execution_mode": "SIMULATION_ONLY",
        "supporting_evidence_references": evidence_refs,
        "ai": ai_recommendation,
    }


def _find_plan(db, plan_id):
    record = db.get(CaseResponseHistory, str(plan_id).strip())
    if record is None:
        raise LookupError("Response plan not found.")
    if record.action_type != "response_plan":
        raise LookupError("Response plan not found.")
    return record


def _lock_plan(db, plan_id):
    if db.get_bind().dialect.name == "sqlite":
        db.execute(text("BEGIN IMMEDIATE"))
    else:
        db.execute(
            select(CaseResponseHistory)
            .where(CaseResponseHistory.id == str(plan_id).strip())
            .with_for_update()
        )
    return _find_plan(db, plan_id)


def _timeline(db, plan, activity_type, description, actor=None, details=None):
    now = _utc_now()
    db.add(
        CaseTimelineEntry(
            id=f"TL-RSP-{uuid4().hex}",
            case_id=plan.case_id,
            alert_id=plan.details.get("alert_id"),
            evidence_id=None,
            source_record_id=plan.id,
            original_timestamp=None,
            recorded_at=now,
            activity_type=activity_type,
            description=description,
            provenance={
                "origin": "controlled_incident_response",
                "actor": actor or "system-unverified",
                "authenticated": False,
                "plan_id": plan.id,
                "details": deepcopy(details or {}),
            },
        )
    )


def _append_history(db, plan, action_type, status, actor, details=None):
    now = _utc_now()
    record = CaseResponseHistory(
        id=f"RESP-{uuid4().hex[:24].upper()}",
        case_id=plan.case_id,
        action_type=action_type,
        status=status,
        actor=_clean(actor, 150) or "system-unverified",
        requested_at=now,
        completed_at=now,
        details={
            "plan_id": plan.id,
            **deepcopy(details or {}),
        },
        provenance={
            "source": "controlled_incident_response",
            "authenticated": False,
            "simulation_only": True,
        },
    )
    db.add(record)
    return record


def create_plan(
    *,
    case_id,
    alert_id=None,
    action_type,
    incident_type,
    use_llm=False,
    actor="system-unverified",
):
    if action_type not in ACTION_CATALOG:
        raise ValueError("Unsupported response action.")
    incident_type = _clean(incident_type, 200)
    if not incident_type:
        raise ValueError("Incident type is required.")

    init_db()
    with db_session() as db:
        _case_alert_validation(db, case_id, alert_id)
        recommendation = _ai_recommendation(
            str(case_id).strip(),
            action_type,
            use_llm,
        )
        now = _utc_now()
        plan = CaseResponseHistory(
            id=f"RESP-{uuid4().hex[:24].upper()}",
            case_id=str(case_id).strip(),
            action_type="response_plan",
            status="proposed",
            actor=_clean(actor, 150) or "system-unverified",
            requested_at=now,
            completed_at=None,
            details={
                "incident_type": incident_type,
                "alert_id": str(alert_id).strip() if alert_id else None,
                "status": "proposed",
                "recommended_action": recommendation,
                "approval": None,
                "execution": None,
                "verification": None,
            },
            provenance={
                "source": "controlled_incident_response",
                "authenticated": False,
                "simulation_only": True,
                "plan_id": None,
            },
        )
        plan.provenance["plan_id"] = plan.id
        db.add(plan)
        db.flush()
        _timeline(
            db,
            plan,
            "response_plan_created",
            f"Response plan created for simulated action {recommendation['action_label']}.",
            actor,
            {"plan_status": "proposed"},
        )
        _append_history(
            db,
            plan,
            "response_ai_recommendation",
            "recommended",
            actor,
            {"recommendation": recommendation},
        )
        db.flush()
        return plan_detail(db, plan)


def list_plans(case_id):
    init_db()
    with db_session() as db:
        if db.get(InvestigationCase, str(case_id).strip()) is None:
            raise LookupError("Case not found.")
        records = db.scalars(
            select(CaseResponseHistory)
            .where(
                CaseResponseHistory.case_id == str(case_id).strip(),
                CaseResponseHistory.action_type == "response_plan",
            )
            .order_by(CaseResponseHistory.requested_at.desc())
        ).all()
        return [plan_detail(db, record) for record in records]


def plan_detail(db, plan):
    details = plan.details if isinstance(plan.details, dict) else {}
    recommendation = (
        details.get("recommended_action")
        if isinstance(details.get("recommended_action"), dict)
        else {}
    )
    return {
        "id": plan.id,
        "case_id": plan.case_id,
        "alert_id": details.get("alert_id"),
        "incident_type": details.get("incident_type"),
        "action_type": recommendation.get("action_type"),
        "action_label": recommendation.get("action_label"),
        "reason": recommendation.get("reason"),
        "expected_outcome": recommendation.get("expected_outcome"),
        "risk_level": recommendation.get("risk_level"),
        "execution_mode": "SIMULATION_ONLY",
        "supporting_evidence_references": (
            recommendation.get("supporting_evidence_references") or []
        ),
        "ai_recommendation": recommendation.get("ai"),
        "status": details.get("status", plan.status),
        "approval": details.get("approval"),
        "execution": details.get("execution"),
        "verification": details.get("verification"),
        "created_at": plan.requested_at.isoformat(),
        "created_by_unverified": plan.actor,
        "provenance": plan.provenance,
    }


def approve_plan(plan_id, analyst="system-unverified", approved=True):
    init_db()
    with db_session() as db:
        plan = _lock_plan(db, plan_id)
        details = deepcopy(
            plan.details if isinstance(plan.details, dict) else {}
        )
        status = details.get("status", plan.status)
        if status in {"rejected", "executed", "verified", "failed", "closed"}:
            raise ValueError(
                "The response plan cannot be approved in its current state."
            )
        if status == "approved" and approved:
            return plan_detail(db, plan)
        now = _utc_now()
        details["status"] = "approved" if approved else "rejected"
        details["approval"] = {
            "decision": "approved" if approved else "rejected",
            "actor_label": _clean(analyst, 150) or "system-unverified",
            "actor_verified": False,
            "timestamp": now.isoformat(),
        }
        plan.details = details
        plan.status = details["status"]
        plan.completed_at = now if not approved else None
        _append_history(
            db,
            plan,
            "response_plan_approved"
            if approved
            else "response_plan_rejected",
            details["status"],
            analyst,
            details["approval"],
        )
        _timeline(
            db,
            plan,
            "response_plan_approved"
            if approved
            else "response_plan_rejected",
            f"Response plan {details['status']} by an unverified analyst label.",
            analyst,
            details["approval"],
        )
        db.flush()
        return plan_detail(db, plan)


def execute_plan(plan_id, actor="system-unverified"):
    init_db()
    with db_session() as db:
        plan = _lock_plan(db, plan_id)
        details = deepcopy(
            plan.details if isinstance(plan.details, dict) else {}
        )
        status = details.get("status", plan.status)
        if details.get("execution"):
            raise ValueError(
                "This response plan has already been executed."
            )
        if status != "approved":
            raise ValueError(
                "Only an approved response plan can be executed."
            )

        case = db.get(InvestigationCase, plan.case_id)
        if case is None:
            raise LookupError("Case not found.")
        if str(case.status).lower() in {"closed"}:
            raise ValueError("Closed cases cannot execute response plans.")

        recommendation = details.get("recommended_action") or {}
        action_type = recommendation.get("action_type")
        if action_type not in ACTION_CATALOG:
            raise ValueError("Response plan contains an unsupported action.")

        started_at = _utc_now()
        details["status"] = "executing"
        plan.status = "executing"
        details["execution"] = {
            "mode": "SIMULATION_ONLY",
            "status": "executing",
            "started_at": started_at.isoformat(),
            "completed_at": None,
            "result": None,
            "errors": [],
            "duplicate": False,
        }
        plan.details = details
        _append_history(
            db,
            plan,
            "response_simulation_started",
            "executing",
            actor,
            {"action_type": action_type, "mode": "SIMULATION_ONLY"},
        )
        _timeline(
            db,
            plan,
            "response_simulation_started",
            f"Controlled simulation started for {recommendation.get('action_label')}.",
            actor,
            {"action_type": action_type, "mode": "SIMULATION_ONLY"},
        )

        completed_at = _utc_now()
        result = {
            "simulated": True,
            "mode": "SIMULATION_ONLY",
            "action_type": action_type,
            "action_label": recommendation.get("action_label"),
            "state": (
                "The simulated defensive action was completed successfully "
                "without changes to real systems."
            ),
        }
        details["status"] = "executed"
        details["execution"] = {
            "mode": "SIMULATION_ONLY",
            "status": "completed",
            "started_at": started_at.isoformat(),
            "completed_at": completed_at.isoformat(),
            "result": result,
            "errors": [],
            "duplicate": False,
        }
        plan.details = details
        plan.status = "executed"
        plan.completed_at = completed_at
        _append_history(
            db,
            plan,
            "response_simulation_completed",
            "executed",
            actor,
            details["execution"],
        )
        _timeline(
            db,
            plan,
            "response_simulation_completed",
            f"Controlled simulation completed for {recommendation.get('action_label')}; result is simulated only.",
            actor,
            details["execution"],
        )
        db.flush()
        return plan_detail(db, plan)


def verify_plan(plan_id, force_status=None, actor="system-unverified"):
    init_db()
    with db_session() as db:
        plan = _lock_plan(db, plan_id)
        details = deepcopy(
            plan.details if isinstance(plan.details, dict) else {}
        )
        execution = details.get("execution")
        if not isinstance(execution, dict):
            raise ValueError(
                "A response plan must be executed before verification."
            )
        if execution.get("status") != "completed":
            raise ValueError(
                "A completed simulation result is required for verification."
            )

        status = details.get("status", plan.status)
        if status in {"verified", "failed"}:
            return plan_detail(db, plan)

        result = execution.get("result") or {}
        if force_status not in (None, "Passed", "Failed", "Not Verified"):
            raise ValueError(
                "Verification status must be Passed, Failed or Not Verified."
            )
        if force_status:
            verification_status = force_status
        else:
            verification_status = (
                "Passed"
                if result.get("simulated") is True
                and result.get("mode") == "SIMULATION_ONLY"
                else "Failed"
            )

        now = _utc_now()
        explanation = (
            "The simulated result matches the approved controlled response."
            if verification_status == "Passed"
            else "The simulated result could not be verified."
        )
        details["status"] = (
            "verified"
            if verification_status == "Passed"
            else "failed"
        )
        details["verification"] = {
            "expected_outcome": (
                (details.get("recommended_action") or {})
                .get("expected_outcome")
            ),
            "actual_simulated_result": result,
            "status": verification_status,
            "timestamp": now.isoformat(),
            "explanation": explanation,
        }
        plan.details = details
        plan.status = details["status"]
        plan.completed_at = now
        _append_history(
            db,
            plan,
            "response_verification",
            details["status"],
            actor,
            details["verification"],
        )
        _timeline(
            db,
            plan,
            "response_verification",
            f"Controlled response verification: {verification_status}.",
            actor,
            details["verification"],
        )
        db.flush()
        return plan_detail(db, plan)


def reject_plan(plan_id, analyst="system-unverified"):
    return approve_plan(
        plan_id,
        analyst=analyst,
        approved=False,
    )


def close_plan(plan_id, resolution_summary, actor="system-unverified"):
    init_db()
    summary = _clean(resolution_summary, 8000)
    if not summary:
        raise ValueError(
            "A resolution summary is required to close a response plan."
        )
    with db_session() as db:
        plan = _lock_plan(db, plan_id)
        details = deepcopy(
            plan.details if isinstance(plan.details, dict) else {}
        )
        if details.get("verification", {}).get("status") != "Passed":
            raise ValueError(
                "A verified Passed simulation is required before closure."
            )
        now = _utc_now()
        details["status"] = "closed"
        details["closure"] = {
            "resolution_summary": summary,
            "timestamp": now.isoformat(),
            "actor_label": _clean(actor, 150) or "system-unverified",
            "actor_verified": False,
        }
        plan.details = details
        plan.status = "closed"
        plan.completed_at = now
        _append_history(
            db,
            plan,
            "response_plan_closed",
            "closed",
            actor,
            details["closure"],
        )
        _timeline(
            db,
            plan,
            "response_plan_closed",
            f"Response plan closed: {summary}",
            actor,
            details["closure"],
        )
        update_status(
            plan.case_id,
            "Closed",
            actor=actor,
            resolution_summary=summary,
            db=db,
        )
        db.flush()
        return plan_detail(db, plan)
