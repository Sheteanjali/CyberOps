
"""
CyberLab AI - Advanced OSINT Intelligence Graph API
====================================================
File: backend/api/osint_graph.py
Version: 2.1.0

Evidence-based intelligence graph API for CyberLab AI.

Features:
- SIEM investigation case integration
- Numeric and string case ID compatibility
- Strict case ID validation
- Evidence-based entity graph responses
- Node and relationship validation
- Duplicate node detection
- Invalid edge reference detection
- Graph size limits
- Safe service error handling
- Synthetic evidence transparency
- Health and capabilities endpoints
- Frontend-compatible graph responses

Existing service:
    backend/services/intelligence.py

IMPORTANT:
- This API does not generate artificial evidence.
- Relationships are investigative associations.
- Correlation does not prove attack causality.
- No external DNS, WHOIS, RDAP, or scanning is
  performed by this API.
"""

from __future__ import annotations

import logging
import re

from typing import Any

from fastapi import (
    APIRouter,
    HTTPException,
    Path,
)
from pydantic import BaseModel, Field

from ..services import siem_engine
from ..services.intelligence import (
    INDICATOR_TYPES,
    IntelligenceGraphBuilder,
    extract_event_indicators,
    graph,
)


# ============================================================
# CONFIGURATION
# ============================================================

API_VERSION = "2.1.0"

MODULE_NAME = "OSINT Intelligence Graph"

ENGINE_MODE = "evidence_based_intelligence"

MAX_CASE_ID_LENGTH = 128

MAX_GRAPH_NODES = 500

MAX_GRAPH_EDGES = 1000

MAX_NODE_ID_LENGTH = 512

MAX_SEARCH_EVENTS = 500

CASE_ID_PATTERN = re.compile(
    r"^[A-Za-z0-9_-]+$"
)

logger = logging.getLogger(__name__)


# ============================================================
# ROUTER CONFIGURATION
# ============================================================

router = APIRouter(
    prefix="/api/intelligence",
    tags=["OSINT Intelligence Graph"],
)

search_router = APIRouter(
    prefix="/api/osint-graph",
    tags=["OSINT Intelligence Graph"],
)


class IndicatorSearchRequest(BaseModel):
    indicator: str = Field(
        ...,
        min_length=1,
        max_length=2048,
    )
    type: str | None = Field(
        default=None,
        max_length=16,
    )


@search_router.post(
    "/search",
    summary="Search stored SIEM indicators",
    description=(
        "Search a bounded set of stored SIEM events "
        "for observed indicators. No external OSINT "
        "lookups are performed."
    ),
)
def search_indicators(
    request: IndicatorSearchRequest,
):
    indicator = request.indicator.strip()
    if not indicator:
        raise HTTPException(
            status_code=422,
            detail="An indicator is required.",
        )

    requested_type = (request.type or "").strip().lower()
    if requested_type and requested_type not in INDICATOR_TYPES:
        raise HTTPException(
            status_code=422,
            detail="Unsupported indicator type.",
        )

    try:
        events = siem_engine.events(
            limit=MAX_SEARCH_EVENTS,
        )
    except Exception as exc:
        logger.exception("Stored SIEM indicator search failed")
        raise HTTPException(
            status_code=500,
            detail="Stored SIEM indicator search failed.",
        ) from exc

    search_term = indicator.casefold()
    builder = IntelligenceGraphBuilder()

    for event in events:
        if not isinstance(event, dict):
            continue

        raw_event_id = event.get("id")
        if (
            raw_event_id is None
            or isinstance(raw_event_id, bool)
            or not isinstance(raw_event_id, (str, int))
        ):
            continue

        observed = extract_event_indicators(event)
        if not any(
            (not requested_type or kind == requested_type)
            and search_term in value.casefold()
            for kind, value, _attributes in observed
        ):
            continue

        event_id = "event:" + str(raw_event_id)
        builder.add_node(
            event_id,
            event.get("description")
            or event.get("event_type")
            or "Stored SIEM event",
            "event",
            {
                "timestamp": event.get("timestamp"),
                "severity": event.get("severity"),
                "evidence_origin": "stored_siem_event",
            },
        )

        for kind, value, attributes in observed:
            builder.add_indicator(
                event_id,
                kind,
                value,
                attributes,
            )

    return {
        "query": indicator,
        "type": requested_type or None,
        "nodes": builder.nodes,
        "edges": builder.edges,
        "notice": (
            "Results are derived from up to "
            f"{MAX_SEARCH_EVENTS} stored SIEM events. "
            "No external OSINT lookups were performed."
        ),
    }


# ============================================================
# 1. INVESTIGATION CASE VALIDATION
# ============================================================

def validate_case_id(
    case_id: Any,
) -> str:
    """
    Normalize and validate an investigation case ID.

    Accepted examples:
        1
        "15"
        "CASE-20261021-ABC12345"
        "SIEM_CASE_001"
    """

    if (
        isinstance(case_id, bool)
        or not isinstance(case_id, (str, int))
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "Investigation case ID must be "
                "a string or integer."
            ),
        )

    normalized = str(case_id).strip()

    if not normalized:
        raise HTTPException(
            status_code=422,
            detail=(
                "An investigation case ID is required."
            ),
        )

    if len(normalized) > MAX_CASE_ID_LENGTH:
        raise HTTPException(
            status_code=422,
            detail=(
                "Investigation case ID exceeds "
                f"{MAX_CASE_ID_LENGTH} characters."
            ),
        )

    if not CASE_ID_PATTERN.fullmatch(normalized):
        raise HTTPException(
            status_code=422,
            detail=(
                "Invalid investigation case ID. "
                "Only letters, numbers, hyphens, "
                "and underscores are allowed."
            ),
        )

    return normalized


# ============================================================
# 2. GRAPH VALIDATION HELPERS
# ============================================================

def _graph_error(message: str):
    """
    Raise a safe API error for malformed
    intelligence graph service responses.
    """

    logger.error(
        "Invalid intelligence graph: %s",
        message,
    )

    raise HTTPException(
        status_code=500,
        detail=(
            "Intelligence service returned "
            "an invalid graph response."
        ),
    )


def _normalize_graph_node_id(
    value: Any,
) -> str:
    """
    Normalize graph identifiers for comparison.

    Preserve the original values in the graph.
    """

    if (
        isinstance(value, bool)
        or not isinstance(value, (str, int))
    ):
        _graph_error(
            "Node identifier must be a string or integer."
        )

    normalized = str(value)

    if not normalized.strip():
        _graph_error(
            "Empty graph node identifier."
        )

    if len(normalized) > MAX_NODE_ID_LENGTH:
        _graph_error(
            "Graph node identifier is too long."
        )

    return normalized


def _validate_node(
    node: Any,
    index: int,
) -> str:
    """
    Validate one graph node.

    Does not modify the supplied node.
    """

    if not isinstance(node, dict):
        _graph_error(
            f"Node {index} is not an object."
        )

    if "id" not in node:
        _graph_error(
            f"Node {index} has no identifier."
        )

    return _normalize_graph_node_id(
        node["id"]
    )


def _validate_edge(
    edge: Any,
    index: int,
    node_ids: set[str],
) -> None:
    """
    Validate one graph relationship.

    Edges must reference existing graph nodes.
    """

    if not isinstance(edge, dict):
        _graph_error(
            f"Edge {index} is not an object."
        )

    if "source" not in edge:
        _graph_error(
            f"Edge {index} has no source."
        )

    if "target" not in edge:
        _graph_error(
            f"Edge {index} has no target."
        )

    source = _normalize_graph_node_id(
        edge["source"]
    )

    target = _normalize_graph_node_id(
        edge["target"]
    )

    if source not in node_ids:
        _graph_error(
            f"Edge {index} references "
            "an unknown source."
        )

    if target not in node_ids:
        _graph_error(
            f"Edge {index} references "
            "an unknown target."
        )

    if source == target:
        _graph_error(
            f"Edge {index} contains a self-reference."
        )

    if edge.get("causal") is True:
        _graph_error(
            f"Edge {index} claims confirmed causality."
        )


# ============================================================
# 3. GRAPH RESPONSE VALIDATION
# ============================================================

def validate_graph_response(
    result: Any,
) -> dict[str, Any]:
    """
    Validate the intelligence graph response.

    Required structure:
        {
            "nodes": [...],
            "edges": [...]
        }

    Additional service fields are preserved.

    No evidence, nodes, or edges are generated.
    """

    if not isinstance(result, dict):
        _graph_error(
            "Graph response is not a dictionary."
        )

    nodes = result.get("nodes")

    edges = result.get("edges")

    if not isinstance(nodes, list):
        _graph_error(
            "Graph nodes must be a list."
        )

    if not isinstance(edges, list):
        _graph_error(
            "Graph edges must be a list."
        )

    if len(nodes) > MAX_GRAPH_NODES:
        raise HTTPException(
            status_code=413,
            detail=(
                "Intelligence graph exceeds "
                f"the {MAX_GRAPH_NODES}-node limit."
            ),
        )

    if len(edges) > MAX_GRAPH_EDGES:
        raise HTTPException(
            status_code=413,
            detail=(
                "Intelligence graph exceeds "
                f"the {MAX_GRAPH_EDGES}-edge limit."
            ),
        )

    node_ids = set()

    for index, node in enumerate(nodes):
        node_id = _validate_node(
            node,
            index,
        )

        if node_id in node_ids:
            _graph_error(
                "Duplicate node identifier "
                f"at index {index}."
            )

        node_ids.add(node_id)

    for index, edge in enumerate(edges):
        _validate_edge(
            edge,
            index,
            node_ids,
        )

    return result


# ============================================================
# 4. SERVICE ERROR HANDLING
# ============================================================

def handle_service_error(
    case_id: str,
    exc: Exception,
) -> None:
    """
    Log unexpected service failures.

    Do not expose database internals,
    file paths, or stack traces to clients.
    """

    logger.error(
        "Intelligence graph generation failed "
        "for case %s",
        case_id,
        exc_info=(
            type(exc),
            exc,
            exc.__traceback__,
        ),
    )

    raise HTTPException(
        status_code=500,
        detail=(
            "Intelligence graph generation failed. "
            "Check backend logs for details."
        ),
    ) from exc


def handle_validation_error(
    exc: ValueError,
) -> None:
    """
    Translate service-level validation errors.

    Missing cases should normally be returned
    as None by the intelligence service.
    """

    message = str(exc).strip()

    lower_message = message.lower()

    if any(
        phrase in lower_message
        for phrase in (
            "case not found",
            "unknown case",
            "does not exist",
            "investigation not found",
        )
    ):
        raise HTTPException(
            status_code=404,
            detail=(
                "SIEM investigation case not found."
            ),
        ) from exc

    logger.warning(
        "Intelligence service validation failed: %s",
        message,
    )

    raise HTTPException(
        status_code=400,
        detail=(
            message
            or "Invalid investigation request."
        ),
    ) from exc


# ============================================================
# 5. GENERATE OSINT INTELLIGENCE GRAPH
# ============================================================

@router.get(
    "/{case_id}/graph",
    summary="Generate an intelligence graph",
    description=(
        "Generate an evidence-based intelligence "
        "graph for an existing SIEM investigation. "
        "Relationships represent investigative "
        "associations, not confirmed attack causality."
    ),
    responses={
        200: {
            "description": (
                "Intelligence graph generated successfully"
            ),
        },
        400: {
            "description": (
                "Invalid investigation request"
            ),
        },
        404: {
            "description": (
                "Investigation case not found"
            ),
        },
        413: {
            "description": (
                "Graph exceeds configured limits"
            ),
        },
        422: {
            "description": (
                "Invalid investigation case ID"
            ),
        },
        500: {
            "description": (
                "Intelligence service failure"
            ),
        },
    },
)
def intelligence_graph(
    case_id: str = Path(
        ...,
        min_length=1,
        max_length=MAX_CASE_ID_LENGTH,
        description=(
            "Existing SIEM investigation case ID"
        ),
    ),
):
    """
    Endpoint:
        GET /api/intelligence/{case_id}/graph

    Workflow:
        1. Validate case ID.
        2. Execute intelligence graph service.
        3. Handle missing case.
        4. Validate nodes and edges.
        5. Return original graph evidence.
    """

    normalized_case_id = validate_case_id(
        case_id
    )

    logger.info(
        "OSINT graph requested for case %s",
        normalized_case_id,
    )

    try:
        result = graph(
            normalized_case_id
        )

    except HTTPException:
        raise

    except KeyError as exc:
        raise HTTPException(
            status_code=404,
            detail=(
                "SIEM investigation case not found."
            ),
        ) from exc

    except ValueError as exc:
        handle_validation_error(exc)

    except Exception as exc:
        handle_service_error(
            normalized_case_id,
            exc,
        )

    if result is None:
        raise HTTPException(
            status_code=404,
            detail=(
                "SIEM investigation case not found."
            ),
        )

    validated_result = validate_graph_response(
        result
    )

    logger.info(
        "OSINT graph generated for case %s: "
        "%d nodes, %d edges",
        normalized_case_id,
        len(validated_result["nodes"]),
        len(validated_result["edges"]),
    )

    return validated_result


# ============================================================
# 6. CAPABILITIES
# ============================================================

@router.get(
    "/capabilities",
    summary=(
        "Get OSINT Intelligence Graph capabilities"
    ),
)
def intelligence_capabilities():
    """
    Describe API capabilities and limitations.

    This endpoint does not perform external
    OSINT lookups or verify database evidence.
    """

    return {
        "module": MODULE_NAME,
        "version": API_VERSION,
        "mode": ENGINE_MODE,
        "service": (
            "backend.services.intelligence"
        ),

        "features": {
            "siem_case_integration": True,
            "evidence_based_graphs": True,
            "entity_relationships": True,
            "graph_visualization_data": True,
            "response_validation": True,
            "duplicate_node_detection": True,
            "edge_reference_validation": True,
            "external_osint_collection": False,
            "synthetic_evidence_generation": False,
        },

        "supported_entity_types": [
            "event",
            "ip",
            "domain",
            "url",
            "email",
            "hash",
            "host",
            "user",
        ],

        "graph_limits": {
            "max_nodes": MAX_GRAPH_NODES,
            "max_edges": MAX_GRAPH_EDGES,
            "max_node_id_length": MAX_NODE_ID_LENGTH,
        },

        "endpoints": {
            "graph": (
                "GET /api/intelligence/{case_id}/graph"
            ),
            "health": (
                "GET /api/intelligence/health"
            ),
            "capabilities": (
                "GET /api/intelligence/capabilities"
            ),
        },

        "limitations": [
            "No automatic external OSINT collection",
            "Relationships do not establish causality",
            "Evidence quality depends on stored records",
            "Missing cases cannot produce graphs",
            "No real security actions are executed",
        ],
    }


# ============================================================
# 7. HEALTH CHECK
# ============================================================

@router.get(
    "/health",
    summary=(
        "OSINT Intelligence Graph API health check"
    ),
)
def intelligence_health():
    """
    Confirm API registration.

    Does not verify:
        - Database connectivity
        - Investigation case existence
        - Graph accuracy
        - External intelligence providers
    """

    return {
        "status": "ok",
        "module": MODULE_NAME,
        "version": API_VERSION,
        "mode": ENGINE_MODE,
        "service": (
            "backend.services.intelligence"
        ),
        "database_checked": False,
        "evidence_checked": False,

        "graph_limits": {
            "max_nodes": MAX_GRAPH_NODES,
            "max_edges": MAX_GRAPH_EDGES,
        },

        "endpoints": {
            "generate_graph": (
                "GET /api/intelligence/{case_id}/graph"
            ),
            "capabilities": (
                "GET /api/intelligence/capabilities"
            ),
            "health": (
                "GET /api/intelligence/health"
            ),
        },
    }


# ============================================================
# END OF FILE
# ============================================================
