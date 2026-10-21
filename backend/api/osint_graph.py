
"""
CyberLab AI - OSINT Intelligence Graph API

Features:
- Evidence-based intelligence graph generation
- SIEM investigation case integration
- Entity relationship visualization support
- Investigation case validation
- Structured error handling
- Service response validation
- API health check

IMPORTANT:
This API uses the existing intelligence service.

A shared IP address, domain, username or hostname
is an investigative lead, not proof of malicious
activity or a causal relationship.

The API does not invent intelligence evidence.
"""

import logging

from fastapi import (
    APIRouter,
    HTTPException,
    Path,
)

from ..services.intelligence import graph


# ============================================================
# LOGGING CONFIGURATION
# ============================================================

logger = logging.getLogger(__name__)


# ============================================================
# ROUTER CONFIGURATION
# ============================================================

router = APIRouter(
    prefix="/api/intelligence",
    tags=["OSINT Intelligence Graph"]
)


# ============================================================
# 1. GENERATE OSINT INTELLIGENCE GRAPH
# ============================================================

@router.get(
    "/{case_id}/graph",
    summary="Generate an intelligence graph",
    description=(
        "Generate an evidence-based intelligence "
        "graph for an existing SIEM investigation "
        "case. Graph relationships are derived "
        "from the intelligence service."
    ),
    responses={
        200: {
            "description": (
                "Intelligence graph generated successfully"
            )
        },
        400: {
            "description": "Invalid investigation case ID"
        },
        404: {
            "description": "Investigation case not found"
        },
        500: {
            "description": "Intelligence graph generation failed"
        },
    }
)
def intelligence_graph(
    case_id: str = Path(
        ...,
        min_length=1,
        max_length=128,
        description="Existing SIEM investigation case ID"
    )
):
    """
    Generate an intelligence graph.

    Endpoint:
        GET /api/intelligence/{case_id}/graph

    The existing intelligence service is responsible
    for retrieving evidence and generating graph data.

    Possible graph entities depend on the actual
    service implementation and stored evidence.

    No external OSINT lookup is performed here.
    """

    # --------------------------------------------------------
    # STEP 1 - VALIDATE CASE ID
    # --------------------------------------------------------

    case_id = case_id.strip()

    if not case_id:
        raise HTTPException(
            status_code=422,
            detail="A valid investigation case ID is required."
        )

    # --------------------------------------------------------
    # STEP 2 - GENERATE INTELLIGENCE GRAPH
    # --------------------------------------------------------

    try:
        result = graph(case_id)

    except ValueError as exc:
        raise HTTPException(
            status_code=400,
            detail=str(exc)
        ) from exc

    except Exception as exc:
        logger.exception(
            "Intelligence graph generation failed "
            "for case %s",
            case_id
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Intelligence graph generation failed. "
                "Check backend logs for details."
            )
        ) from exc

    # --------------------------------------------------------
    # STEP 3 - HANDLE MISSING CASE
    # --------------------------------------------------------

    if result is None:
        raise HTTPException(
            status_code=404,
            detail="SIEM investigation case not found."
        )

    # --------------------------------------------------------
    # STEP 4 - VALIDATE SERVICE RESPONSE
    # --------------------------------------------------------

    if not isinstance(result, dict):
        logger.error(
            "Invalid intelligence graph response "
            "for case %s: expected dict, received %s",
            case_id,
            type(result).__name__
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Intelligence service returned "
                "an invalid response."
            )
        )

    # --------------------------------------------------------
    # STEP 5 - RETURN ORIGINAL GRAPH DATA
    # --------------------------------------------------------

    # Preserve the service response structure so
    # existing frontend graph rendering keeps working.

    return result


# ============================================================
# 2. OSINT INTELLIGENCE GRAPH HEALTH CHECK
# ============================================================

@router.get(
    "/health",
    summary="OSINT Intelligence Graph API health check",
    description=(
        "Confirm that the intelligence graph API "
        "is registered and reachable."
    )
)
def intelligence_health():
    """
    API availability check.

    Does not verify database connectivity,
    external OSINT services or graph accuracy.
    """

    return {
        "status": "ok",
        "module": "OSINT Intelligence Graph",
        "mode": "evidence_based_intelligence",
        "service": "backend.services.intelligence",
        "endpoints": {
            "generate_graph": (
                "GET /api/intelligence/{case_id}/graph"
            ),
            "health": (
                "GET /api/intelligence/health"
            ),
        },
        "capabilities": [
            "SIEM investigation case integration",
            "Evidence-based entity relationships",
            "Intelligence graph generation",
            "Graph visualization data",
        ],
        "limitations": [
            "No automatic external OSINT collection",
            "Relationships do not establish causality",
            "Graph accuracy depends on stored evidence",
        ],
    }
