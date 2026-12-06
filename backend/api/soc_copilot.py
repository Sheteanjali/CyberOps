
"""
CyberLab AI - Advanced SOC Copilot API
======================================
File: backend/api/soc_copilot.py
Version: 2.2.0

Evidence-grounded SOC investigation API.

Features:
- Numeric and string investigation case IDs
- Validated investigation questions
- Case summaries
- Predefined analysis categories
- Batch investigation questions
- Suggested investigation questions
- Safe service error handling
- Engine capability reporting
- API health checks

Compatible with:
    backend/services/copilot_engine.py v2.2.0
    backend/services/correlation.py v2.2.0

Important:
- No external LLM is required.
- No security actions are executed.
- No investigation evidence is generated.
- Results depend on stored SIEM evidence.
"""

from __future__ import annotations

import logging
import re

from typing import Any, Literal

from fastapi import (
    APIRouter,
    HTTPException,
    Path,
    Query,
)

from pydantic import (
    BaseModel,
    Field,
    field_validator,
)

from ..services import copilot_engine as svc


# ============================================================
# CONFIGURATION
# ============================================================

API_VERSION = "2.2.0"
MODULE_NAME = "CyberLab AI SOC Copilot"

MAX_CASE_ID_LENGTH = 128
MAX_QUESTION_LENGTH = 1000
MAX_BATCH_QUESTIONS = 10

CASE_ID_PATTERN = re.compile(
    r"^[A-Za-z0-9_-]+$"
)

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/copilot",
    tags=["SOC Copilot"],
)


# ============================================================
# VALIDATION HELPERS
# ============================================================

def normalize_case_id(value: Any) -> str:
    """
    Validate numeric and string case IDs.

    Examples:
        1
        "15"
        "CASE-20261021-ABC12345"
        "SIEM_CASE_001"
    """

    if (
        isinstance(value, bool)
        or not isinstance(value, (str, int))
    ):
        raise ValueError(
            "Case ID must be a string or integer."
        )

    case_id = str(value).strip()

    if not case_id:
        raise ValueError(
            "Investigation case ID is required."
        )

    if len(case_id) > MAX_CASE_ID_LENGTH:
        raise ValueError(
            "Investigation case ID is too long."
        )

    if not CASE_ID_PATTERN.fullmatch(case_id):
        raise ValueError(
            "Case ID may contain only letters, "
            "numbers, hyphens, and underscores."
        )

    return case_id


def validate_case_id(value: Any) -> str:
    """
    Translate invalid case IDs to HTTP 422.
    """

    try:
        return normalize_case_id(value)

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc


def normalize_question(value: Any) -> str:
    """
    Validate and normalize question text.
    """

    if not isinstance(value, str):
        raise ValueError(
            "Investigation question must be text."
        )

    question = value.strip()

    if not 3 <= len(question) <= MAX_QUESTION_LENGTH:
        raise ValueError(
            "Question must contain 3 to "
            "1000 characters."
        )

    if any(
        ord(character) < 32
        and character not in "\n\t"
        for character in question
    ):
        raise ValueError(
            "Question contains invalid "
            "control characters."
        )

    return question


# ============================================================
# REQUEST MODELS
# ============================================================

CaseId = str | int

AnalysisType = Literal[
    "summary",
    "timeline",
    "attack_chain",
    "mitre",
    "indicators",
    "risk",
    "recommendations",
    "evidence",
]


class AskRequest(BaseModel):
    """
    Ask one question about an existing SIEM case.
    """

    case_id: CaseId = Field(
        ...,
        description=(
            "Existing SIEM investigation case ID"
        ),
    )

    question: str = Field(
        ...,
        min_length=3,
        max_length=MAX_QUESTION_LENGTH,
    )
    use_llm: bool = Field(
        default=False,
        description=(
            "Optional. Call a configured OpenAI-compatible "
            "or local Ollama provider after deterministic "
            "evidence analysis."
        ),
    )

    @field_validator("case_id")
    @classmethod
    def check_case_id(
        cls,
        value: CaseId,
    ) -> str:
        return normalize_case_id(value)

    @field_validator("question")
    @classmethod
    def check_question(
        cls,
        value: str,
    ) -> str:
        return normalize_question(value)


class BatchAskRequest(BaseModel):
    """
    Ask up to ten questions about one case.
    """

    case_id: CaseId

    questions: list[str] = Field(
        ...,
        min_length=1,
        max_length=MAX_BATCH_QUESTIONS,
    )
    use_llm: bool = False

    @field_validator("case_id")
    @classmethod
    def check_case_id(
        cls,
        value: CaseId,
    ) -> str:
        return normalize_case_id(value)

    @field_validator("questions")
    @classmethod
    def check_questions(
        cls,
        values: list[str],
    ) -> list[str]:
        return [
            normalize_question(question)
            for question in values
        ]


class InvestigationRequest(BaseModel):
    """
    Run a predefined evidence-based analysis.
    """

    case_id: CaseId

    analysis_type: AnalysisType = "summary"
    use_llm: bool = False

    @field_validator("case_id")
    @classmethod
    def check_case_id(
        cls,
        value: CaseId,
    ) -> str:
        return normalize_case_id(value)


# ============================================================
# PREDEFINED INVESTIGATION QUESTIONS
# ============================================================

INVESTIGATION_QUESTIONS = {
    "summary": (
        "Summarize this security investigation "
        "using the available evidence."
    ),

    "timeline": (
        "What is the chronological timeline "
        "of the security events in this case?"
    ),

    "attack_chain": (
        "What possible attack chain is supported "
        "by the investigation evidence?"
    ),

    "mitre": (
        "Which MITRE ATT&CK techniques are supported "
        "by the observed security events?"
    ),

    "indicators": (
        "What IP addresses, hostnames, usernames, "
        "and other indicators appear in this case?"
    ),

    "risk": (
        "What is the security risk associated "
        "with the available evidence?"
    ),

    "recommendations": (
        "What defensive investigation and "
        "containment steps should an analyst consider?"
    ),

    "evidence": (
        "Which security events and alerts support "
        "the findings in this investigation?"
    ),
}


# ============================================================
# SERVICE ERROR HANDLING
# ============================================================

def handle_service_value_error(
    exc: ValueError,
) -> None:
    """
    Translate service validation failures.

    Case absence is normally represented by
    svc.answer() returning None.
    """

    message = str(exc).strip()

    logger.warning(
        "SOC Copilot validation error: %s",
        message,
    )

    raise HTTPException(
        status_code=400,
        detail=(
            message
            or "Invalid investigation request."
        ),
    ) from exc


def handle_service_failure(
    case_id: str,
    exc: Exception,
) -> None:
    """
    Log internal failures without exposing
    sensitive implementation details.
    """

    logger.exception(
        "SOC Copilot failed for case %s",
        case_id,
    )

    raise HTTPException(
        status_code=500,
        detail=(
            "SOC Copilot analysis failed. "
            "Check backend logs for details."
        ),
    ) from exc


# ============================================================
# CORE COPILOT EXECUTION
# ============================================================

def run_copilot(
    case_id: Any,
    question: str,
    use_llm: bool = False,
) -> dict:
    """
    Execute the evidence-grounded Copilot engine.

    Does not independently create evidence,
    attack stages, technique mappings, or
    incident conclusions.
    """

    normalized_id = validate_case_id(
        case_id
    )

    try:
        normalized_question = normalize_question(
            question
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=422,
            detail=str(exc),
        ) from exc

    try:
        if use_llm:
            result = svc.answer(
                normalized_id,
                normalized_question,
                use_llm=True,
            )
        else:
            result = svc.answer(
                normalized_id,
                normalized_question,
            )

    except HTTPException:
        raise

    except ValueError as exc:
        handle_service_value_error(exc)

    except Exception as exc:
        handle_service_failure(
            normalized_id,
            exc,
        )

    if result is None:
        raise HTTPException(
            status_code=404,
            detail=(
                "SIEM investigation case not found."
            ),
        )

    if not isinstance(result, dict):
        logger.error(
            "Invalid SOC Copilot response type: %s",
            type(result).__name__,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "SOC Copilot returned an "
                "invalid response."
            ),
        )

    required_fields = (
        "case_id",
        "question",
        "answer",
        "evidence_event_ids",
    )

    missing = [
        field
        for field in required_fields
        if field not in result
    ]

    if missing:
        logger.error(
            "SOC Copilot response missing fields: %s",
            missing,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "SOC Copilot returned an "
                "incomplete response."
            ),
        )

    return result


# ============================================================
# 1. ASK SOC COPILOT
# ============================================================

@router.post(
    "/ask",
    summary="Ask the SOC Copilot",
    description=(
        "Ask an evidence-grounded question about "
        "an existing SIEM investigation case."
    ),
)
def ask(req: AskRequest):
    """
    Example:

    {
        "case_id": "1",
        "question": "What happened in this case?"
    }
    """

    return run_copilot(
        req.case_id,
        req.question,
        req.use_llm,
    )


# ============================================================
# 2. CASE SUMMARY
# ============================================================

@router.get(
    "/cases/{case_id}/summary",
    summary="Generate investigation summary",
)
def case_summary(
    case_id: str = Path(
        ...,
        min_length=1,
        max_length=MAX_CASE_ID_LENGTH,
    ),
):
    return run_copilot(
        case_id,
        INVESTIGATION_QUESTIONS["summary"],
    )


# ============================================================
# 3. PREDEFINED INVESTIGATION
# ============================================================

@router.post(
    "/investigate",
    summary="Run predefined investigation analysis",
)
def investigate(req: InvestigationRequest):
    """
    Supported types:
        summary
        timeline
        attack_chain
        mitre
        indicators
        risk
        recommendations
        evidence
    """

    question = INVESTIGATION_QUESTIONS[
        req.analysis_type
    ]

    result = run_copilot(
        req.case_id,
        question,
        req.use_llm,
    )

    return {
        "case_id": normalize_case_id(
            req.case_id
        ),
        "analysis_type": req.analysis_type,
        "question": question,
        "result": result,
        "analysis_mode": (
            "deterministic_with_optional_llm"
            if req.use_llm
            else "deterministic"
        ),
    }


# ============================================================
# 4. BATCH INVESTIGATION
# ============================================================

@router.post(
    "/batch",
    summary="Ask multiple investigation questions",
)
def batch_ask(req: BatchAskRequest):
    """
    Process up to ten questions.

    Each question is answered using the
    stored investigation evidence.

    This endpoint preserves the existing
    batch response structure.
    """

    case_id = validate_case_id(
        req.case_id
    )

    results = []

    for question in req.questions:
        result = run_copilot(
            case_id,
            question,
            req.use_llm,
        )

        results.append({
            "question": question,
            "result": result,
        })

    return {
        "case_id": case_id,
        "total_questions": len(results),
        "results": results,
        "analysis_mode": (
            "deterministic_with_optional_llm"
            if req.use_llm
            else "deterministic"
        ),
    }


# ============================================================
# 5. SUGGESTED INVESTIGATION QUESTIONS
# ============================================================

@router.get(
    "/questions",
    summary="Get suggested SOC investigation questions",
)
def suggested_questions(
    category: str | None = Query(
        default=None,
        max_length=50,
    ),
):
    """
    Retrieve the predefined question library.
    """

    if category:
        normalized_category = (
            category.strip().lower()
        )

        if (
            normalized_category
            not in INVESTIGATION_QUESTIONS
        ):
            raise HTTPException(
                status_code=404,
                detail=(
                    "Investigation question "
                    "category not found."
                ),
            )

        return {
            "category": normalized_category,
            "question": INVESTIGATION_QUESTIONS[
                normalized_category
            ],
        }

    return {
        "total": len(INVESTIGATION_QUESTIONS),
        "questions": [
            {
                "category": key,
                "question": value,
            }
            for key, value
            in INVESTIGATION_QUESTIONS.items()
        ],
    }


# ============================================================
# 6. CAPABILITIES
# ============================================================

@router.get(
    "/capabilities",
    summary="Get SOC Copilot capabilities",
)
def capabilities():
    """
    Describe actual API and engine capabilities.
    """

    engine_info = {}

    try:
        engine_info = svc.capabilities()

    except Exception:
        logger.exception(
            "Could not retrieve SOC Copilot "
            "engine capabilities."
        )

    if not isinstance(engine_info, dict):
        engine_info = {}

    llm_status = {}
    try:
        llm_status = svc.llm_status()
    except Exception:
        logger.exception(
            "Could not retrieve SOC Copilot "
            "LLM configuration status."
        )

    return {
        "module": MODULE_NAME,
        "version": API_VERSION,
        "engine": "deterministic_with_optional_llm",
        "engine_version": engine_info.get(
            "version"
        ),
        "external_llm_required": False,
        "llm": llm_status,
        "actions_executed": False,

        "features": [
            "Evidence-grounded question answering",
            "Optional case-aware OpenAI-compatible or Ollama LLM",
            "Numeric and string SIEM case IDs",
            "Investigation case summaries",
            "Predefined investigation analyses",
            "Batch question processing",
            "Suggested investigation questions",
            "MITRE ATT&CK investigation prompts",
            "Defensive recommendation prompts",
            "Synthetic evidence labeling",
            "Evidence coverage reporting",
            "Uncertainty reporting",
        ],

        "engine_capabilities": engine_info,

        "limitations": [
            "Findings depend on stored investigation evidence.",
            "The API does not independently verify conclusions.",
            "Shared indicators do not prove malicious activity.",
            "Correlation does not prove attack causality.",
            "The API does not generate synthetic evidence.",
            "No real security response actions are executed.",
        ],

        "endpoints": {
            "ask": "POST /api/copilot/ask",
            "summary": (
                "GET /api/copilot/cases/{case_id}/summary"
            ),
            "investigate": (
                "POST /api/copilot/investigate"
            ),
            "batch": "POST /api/copilot/batch",
            "questions": "GET /api/copilot/questions",
            "capabilities": (
                "GET /api/copilot/capabilities"
            ),
            "health": "GET /api/copilot/health",
        },
    }


# ============================================================
# 7. HEALTH CHECK
# ============================================================

@router.get(
    "/health",
    summary="SOC Copilot API health check",
)
def copilot_health():
    """
    Confirm API registration.

    This does not check database connectivity
    or the availability of investigation cases.
    """

    return {
        "status": "ok",
        "module": MODULE_NAME,
        "version": API_VERSION,
        "service": (
            "backend.services.copilot_engine"
        ),
        "analysis_mode": "deterministic",
        "llm": svc.llm_status(),
        "database_checked": False,
        "investigation_evidence_checked": False,

        "endpoints": {
            "ask": "POST /api/copilot/ask",
            "summary": (
                "GET /api/copilot/cases/{case_id}/summary"
            ),
            "investigate": (
                "POST /api/copilot/investigate"
            ),
            "batch": "POST /api/copilot/batch",
            "questions": "GET /api/copilot/questions",
            "capabilities": (
                "GET /api/copilot/capabilities"
            ),
        },
    }


# ============================================================
# END OF FILE
# ============================================================
