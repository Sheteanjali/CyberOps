
"""
CyberLab AI - Advanced SOC Copilot API

Evidence-grounded Security Operations Copilot.

Features:
- Investigation question answering
- Case summaries
- Security event analysis
- MITRE ATT&CK investigation support
- Suggested investigation questions
- Batch question processing
- Input validation
- Safe error handling
- API health checks

The existing copilot_engine.answer() function performs
the actual investigation analysis.

This API does not require an external LLM API key.
"""

import logging
import re

from typing import Literal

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

from ..services.copilot_engine import answer


# ============================================================
# CONFIGURATION
# ============================================================

logger = logging.getLogger(__name__)

router = APIRouter(
    prefix="/api/copilot",
    tags=["SOC Copilot"],
)

MAX_BATCH_QUESTIONS = 10


# ============================================================
# REQUEST MODELS
# ============================================================

class AskRequest(BaseModel):
    """
    Ask an investigation question about a SIEM case.
    """

    case_id: str = Field(
        ...,
        min_length=8,
        max_length=80,
        description="Existing SIEM investigation case ID",
    )

    question: str = Field(
        ...,
        min_length=3,
        max_length=1000,
        description="Security investigation question",
    )

    @field_validator("case_id", "question")
    @classmethod
    def strip_whitespace(cls, value: str) -> str:
        return value.strip()


class BatchAskRequest(BaseModel):
    """
    Ask multiple questions about one investigation case.
    """

    case_id: str = Field(
        ...,
        min_length=8,
        max_length=80,
    )

    questions: list[str] = Field(
        ...,
        min_length=1,
        max_length=MAX_BATCH_QUESTIONS,
    )

    @field_validator("case_id")
    @classmethod
    def validate_case_id(cls, value: str) -> str:
        value = value.strip()

        if len(value) < 8:
            raise ValueError(
                "A valid investigation case ID is required."
            )

        return value

    @field_validator("questions")
    @classmethod
    def validate_questions(
        cls,
        values: list[str],
    ) -> list[str]:

        cleaned = []

        for question in values:
            question = question.strip()

            if not 3 <= len(question) <= 1000:
                raise ValueError(
                    "Each question must contain "
                    "3 to 1000 characters."
                )

            cleaned.append(question)

        return cleaned


class InvestigationRequest(BaseModel):
    """
    Request a predefined investigation analysis.
    """

    case_id: str = Field(
        ...,
        min_length=8,
        max_length=80,
    )

    analysis_type: Literal[
        "summary",
        "timeline",
        "attack_chain",
        "mitre",
        "indicators",
        "risk",
        "recommendations",
        "evidence",
    ] = "summary"

    @field_validator("case_id")
    @classmethod
    def normalize_case_id(cls, value: str) -> str:
        return value.strip()


# ============================================================
# INVESTIGATION QUESTION LIBRARY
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
        "What possible attack sequence is supported "
        "by the investigation evidence?"
    ),

    "mitre": (
        "Which MITRE ATT&CK techniques are supported "
        "by the observed security events?"
    ),

    "indicators": (
        "What IP addresses, hostnames, usernames "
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
# HELPER FUNCTIONS
# ============================================================

def validate_case_id(case_id: str) -> str:
    """
    Validate an investigation case identifier.
    """

    case_id = case_id.strip()

    if not 8 <= len(case_id) <= 80:
        raise HTTPException(
            status_code=422,
            detail="Invalid investigation case ID.",
        )

    if not re.fullmatch(
        r"[A-Za-z0-9_-]+",
        case_id,
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "Case ID contains unsupported characters."
            ),
        )

    return case_id


def run_copilot(
    case_id: str,
    question: str,
):
    """
    Execute the existing evidence-based Copilot engine.

    Missing investigation cases produce HTTP 404.
    Unexpected internal errors are logged safely.
    """

    case_id = validate_case_id(case_id)

    question = question.strip()

    if not 3 <= len(question) <= 1000:
        raise HTTPException(
            status_code=422,
            detail=(
                "Question must contain "
                "3 to 1000 characters."
            ),
        )

    try:
        result = answer(
            case_id,
            question,
        )

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc),
        ) from exc

    except Exception as exc:
        logger.exception(
            "SOC Copilot analysis failed for case %s",
            case_id,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "SOC Copilot analysis failed. "
                "Check backend logs for details."
            ),
        ) from exc

    if result is None:
        raise HTTPException(
            status_code=404,
            detail=(
                "SIEM investigation case not found."
            ),
        )

    if not isinstance(result, dict):
        logger.error(
            "Unexpected Copilot response type: %s",
            type(result).__name__,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "SOC Copilot engine returned "
                "an invalid response."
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
        "Ask an evidence-grounded security "
        "investigation question."
    ),
)
def ask(req: AskRequest):
    """
    Main Copilot endpoint.

    Request:
    {
        "case_id": "existing-case-id",
        "question": "What happened?"
    }

    Preserves the original service response structure.
    """

    return run_copilot(
        req.case_id,
        req.question,
    )


# ============================================================
# 2. GENERATE CASE SUMMARY
# ============================================================

@router.get(
    "/cases/{case_id}/summary",
    summary="Generate investigation summary",
)
def case_summary(
    case_id: str = Path(
        ...,
        min_length=8,
        max_length=80,
    ),
):
    """
    Generate an evidence-based investigation summary.
    """

    question = INVESTIGATION_QUESTIONS[
        "summary"
    ]

    return run_copilot(
        case_id,
        question,
    )


# ============================================================
# 3. PREDEFINED INVESTIGATION ANALYSIS
# ============================================================

@router.post(
    "/investigate",
    summary="Run a predefined investigation analysis",
)
def investigate(req: InvestigationRequest):
    """
    Analyze one aspect of an investigation.

    Supported analysis types:
    - summary
    - timeline
    - attack_chain
    - mitre
    - indicators
    - risk
    - recommendations
    - evidence
    """

    question = INVESTIGATION_QUESTIONS[
        req.analysis_type
    ]

    result = run_copilot(
        req.case_id,
        question,
    )

    return {
        "case_id": req.case_id,
        "analysis_type": req.analysis_type,
        "question": question,
        "result": result,
        "analysis_mode": "deterministic",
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
    Process multiple questions about one case.

    Maximum 10 questions per request.
    """

    case_id = validate_case_id(
        req.case_id
    )

    results = []

    for question in req.questions:

        result = run_copilot(
            case_id,
            question,
        )

        results.append({
            "question": question,
            "result": result,
        })

    return {
        "case_id": case_id,
        "total_questions": len(results),
        "results": results,
        "analysis_mode": "deterministic",
    }


# ============================================================
# 5. AVAILABLE INVESTIGATION QUESTIONS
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
    Retrieve predefined investigation questions.
    """

    if category:

        category = category.strip().lower()

        if category not in INVESTIGATION_QUESTIONS:
            raise HTTPException(
                status_code=404,
                detail=(
                    "Investigation question category "
                    "not found."
                ),
            )

        return {
            "category": category,
            "question": (
                INVESTIGATION_QUESTIONS[category]
            ),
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
# 6. SOC COPILOT CAPABILITIES
# ============================================================

@router.get(
    "/capabilities",
    summary="Get SOC Copilot capabilities",
)
def capabilities():
    """
    Describe implemented API capabilities
    and the limitations of the Copilot engine.
    """

    return {
        "module": "CyberLab AI SOC Copilot",
        "engine": "deterministic",
        "external_llm_required": False,
        "features": [
            "Investigation question answering",
            "Case summary requests",
            "Batch question processing",
            "Predefined investigation questions",
            "Evidence-based analysis requests",
            "MITRE ATT&CK investigation prompts",
            "Defensive recommendation prompts",
        ],
        "limitations": [
            (
                "Answer quality depends on the "
                "underlying copilot_engine implementation."
            ),
            (
                "The API does not independently "
                "verify the accuracy of generated findings."
            ),
            (
                "An investigation hypothesis is "
                "not proof of malicious activity."
            ),
        ],
    }


# ============================================================
# 7. SOC COPILOT HEALTH CHECK
# ============================================================

@router.get(
    "/health",
    summary="SOC Copilot API health check",
)
def copilot_health():
    """
    Confirm API availability.

    Does not independently test database access
    or the investigation engine.
    """

    return {
        "status": "ok",
        "module": "SOC Copilot",
        "service": "backend.services.copilot_engine",
        "analysis_mode": "deterministic",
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
