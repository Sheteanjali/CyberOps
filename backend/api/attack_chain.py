
"""
CyberLab AI - Evidence-Based Attack Chain Reconstruction API
=============================================================
File: backend/api/attack_chain.py
Version: 2.2.0

Reconstruct investigative event relationships using
existing SIEM case evidence.

Compatible with:
    backend/services/correlation.py v2.2.0
    frontend/attack_chain.js

Features:
- Existing SIEM investigation case integration
- Safe case ID validation
- Evidence-based attack graph retrieval
- Graph node and edge validation
- Duplicate event ID detection
- Invalid edge reference detection
- Graph size limits
- Synthetic evidence transparency
- MITRE ATT&CK hypothesis reporting
- Safe service error handling
- Health and capabilities endpoints

IMPORTANT:
- No investigation cases are created.
- No security events are generated.
- No real attacks are executed.
- No unrecorded attack stages are invented.
- Correlation does not establish attack causality.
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

from ..services import correlation


# ============================================================
# CONFIGURATION
# ============================================================

API_VERSION = "2.2.0"

MODULE_NAME = "Attack Chain Reconstruction"

ENGINE_MODE = "evidence_based_analysis"

MAX_CASE_ID_LENGTH = 128

MAX_GRAPH_NODES = 100
MAX_GRAPH_EDGES = 150

MAX_NODE_ID_LENGTH = 512

CASE_ID_PATTERN = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$"
)

logger = logging.getLogger(__name__)


# ============================================================
# ROUTER
# ============================================================

router = APIRouter(
    prefix="/api/cases",
    tags=["Attack Chain Reconstruction"],
)


# ============================================================
# 1. CASE ID VALIDATION
# ============================================================

def _validate_case_id(
    case_id: Any,
) -> str:
    """
    Validate an existing SIEM investigation ID.

    Examples:
        1
        "15"
        "CASE-20261021-ABC12345"
        "SIEM_CASE_001"

    Only safe printable identifiers are accepted.
    """

    if (
        isinstance(case_id, bool)
        or not isinstance(
            case_id,
            (str, int),
        )
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "SIEM case ID must be a string "
                "or integer."
            ),
        )

    normalized = str(
        case_id
    ).strip()

    if not normalized:
        raise HTTPException(
            status_code=422,
            detail=(
                "SIEM investigation case ID "
                "is required."
            ),
        )

    if len(normalized) > MAX_CASE_ID_LENGTH:
        raise HTTPException(
            status_code=422,
            detail=(
                "SIEM case ID exceeds "
                f"{MAX_CASE_ID_LENGTH} characters."
            ),
        )

    if not CASE_ID_PATTERN.fullmatch(
        normalized
    ):
        raise HTTPException(
            status_code=422,
            detail=(
                "Invalid SIEM case ID. Use 1-128 "
                "letters, numbers, hyphens, "
                "or underscores."
            ),
        )

    return normalized


# ============================================================
# 2. GRAPH ERROR HELPER
# ============================================================

def _graph_error(
    message: str,
):
    """
    Log graph validation details internally.

    Return a generic error to API clients
    without exposing internal evidence data.
    """

    logger.error(
        "Invalid attack chain graph: %s",
        message,
    )

    raise HTTPException(
        status_code=502,
        detail=(
            "Correlation service returned "
            "an invalid attack graph."
        ),
    )


# ============================================================
# 3. GRAPH NODE IDENTIFIER VALIDATION
# ============================================================

def _normalize_node_id(
    value: Any,
) -> str:
    """
    Normalize graph node identifiers
    for safe comparison.

    Preserve original identifier types
    in the returned graph.
    """

    if (
        isinstance(value, bool)
        or not isinstance(
            value,
            (str, int),
        )
    ):
        _graph_error(
            "Graph node ID must be "
            "a string or integer."
        )

    normalized = str(
        value
    )

    if not normalized.strip():
        _graph_error(
            "Graph node ID is empty."
        )

    if len(normalized) > MAX_NODE_ID_LENGTH:
        _graph_error(
            "Graph node ID exceeds "
            "the configured limit."
        )

    return normalized


# ============================================================
# 4. GRAPH NODE VALIDATION
# ============================================================

def _validate_node(
    node: Any,
    index: int,
) -> str:
    """
    Validate a correlation graph node.

    Required:
        id

    Optional:
        label
        timestamp
        source_ip
        hostname
        username
        severity
        mitre_tactic
        mitre_technique
        is_seed
        synthetic
        evidence
    """

    if not isinstance(
        node,
        dict,
    ):
        _graph_error(
            f"Node {index} is not an object."
        )

    if "id" not in node:
        _graph_error(
            f"Node {index} is missing an ID."
        )

    return _normalize_node_id(
        node["id"]
    )


# ============================================================
# 5. GRAPH EDGE VALIDATION
# ============================================================

def _validate_edge(
    edge: Any,
    index: int,
    node_ids: set[str],
) -> None:
    """
    Validate a correlation graph edge.

    Each edge must reference existing nodes.

    Causal relationships are not accepted
    because this engine provides
    investigative associations only.
    """

    if not isinstance(
        edge,
        dict,
    ):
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

    source = _normalize_node_id(
        edge["source"]
    )

    target = _normalize_node_id(
        edge["target"]
    )

    if source not in node_ids:
        _graph_error(
            f"Edge {index} references "
            "an unknown source event."
        )

    if target not in node_ids:
        _graph_error(
            f"Edge {index} references "
            "an unknown target event."
        )

    if source == target:
        _graph_error(
            f"Edge {index} contains "
            "a self-reference."
        )

    if edge.get("causal") is True:
        _graph_error(
            f"Edge {index} claims "
            "confirmed attack causality."
        )

    shared_attributes = edge.get(
        "shared_attributes"
    )

    if (
        shared_attributes is not None
        and not isinstance(
            shared_attributes,
            list,
        )
    ):
        _graph_error(
            f"Edge {index} has invalid "
            "shared attributes."
        )


# ============================================================
# 6. CORRELATION RESPONSE VALIDATION
# ============================================================

def _validate_chain_response(
    result: Any,
) -> dict:
    """
    Validate the complete attack graph.

    Frontend-required structure:
        {
            "nodes": [...],
            "edges": [...]
        }

    Additional service fields are preserved.

    No nodes, edges, techniques, or evidence
    are generated by this validation.
    """

    if result is None:
        raise HTTPException(
            status_code=404,
            detail=(
                "SIEM investigation case not found."
            ),
        )

    if not isinstance(
        result,
        dict,
    ):
        _graph_error(
            "Correlation response is "
            "not a dictionary."
        )

    nodes = result.get(
        "nodes"
    )

    edges = result.get(
        "edges"
    )

    if not isinstance(
        nodes,
        list,
    ):
        _graph_error(
            "Correlation response "
            "has invalid nodes."
        )

    if not isinstance(
        edges,
        list,
    ):
        _graph_error(
            "Correlation response "
            "has invalid edges."
        )

    if len(nodes) > MAX_GRAPH_NODES:
        logger.error(
            "Correlation graph exceeds node limit: %s",
            len(nodes),
        )

        raise HTTPException(
            status_code=502,
            detail=(
                "Correlation service returned "
                "a graph exceeding the "
                "configured node limit."
            ),
        )

    if len(edges) > MAX_GRAPH_EDGES:
        logger.error(
            "Correlation graph exceeds edge limit: %s",
            len(edges),
        )

        raise HTTPException(
            status_code=502,
            detail=(
                "Correlation service returned "
                "a graph exceeding the "
                "configured edge limit."
            ),
        )

    node_ids = set()

    # --------------------------------------------------------
    # VALIDATE NODES
    # --------------------------------------------------------

    for index, node in enumerate(
        nodes
    ):
        node_id = _validate_node(
            node,
            index,
        )

        if node_id in node_ids:
            _graph_error(
                "Duplicate graph node ID "
                f"at index {index}."
            )

        node_ids.add(
            node_id
        )

    # --------------------------------------------------------
    # VALIDATE EDGES
    # --------------------------------------------------------

    edge_ids = set()

    for index, edge in enumerate(
        edges
    ):
        _validate_edge(
            edge,
            index,
            node_ids,
        )

        edge_key = (
            str(edge["source"]),
            str(edge["target"]),
            str(
                edge.get(
                    "relationship",
                    edge.get(
                        "reason",
                        "",
                    ),
                )
            ),
        )

        if edge_key in edge_ids:
            _graph_error(
                "Duplicate graph relationship "
                f"at index {index}."
            )

        edge_ids.add(
            edge_key
        )

    # --------------------------------------------------------
    # OPTIONAL TECHNIQUE VALIDATION
    # --------------------------------------------------------

    techniques = result.get(
        "techniques"
    )

    if (
        techniques is not None
        and not isinstance(
            techniques,
            list,
        )
    ):
        _graph_error(
            "MITRE techniques must be a list."
        )

    # --------------------------------------------------------
    # OPTIONAL SUMMARY VALIDATION
    # --------------------------------------------------------

    summary = result.get(
        "summary"
    )

    if (
        summary is not None
        and not isinstance(
            summary,
            dict,
        )
    ):
        _graph_error(
            "Correlation summary must "
            "be an object."
        )

    return result


# ============================================================
# 7. CORRELATION SERVICE EXECUTION
# ============================================================

def _run_correlation(
    case_id: str,
) -> dict:
    """
    Run the evidence-based correlation service.

    Missing cases return HTTP 404.
    Invalid graph data returns HTTP 502.
    Unexpected failures return HTTP 500.
    """

    normalized_id = _validate_case_id(
        case_id
    )

    try:
        result = correlation.build_chain(
            normalized_id
        )

    except HTTPException:
        raise

    except (
        KeyError,
        LookupError,
    ) as exc:
        logger.info(
            "Attack chain case not found: %s",
            normalized_id,
        )

        raise HTTPException(
            status_code=404,
            detail=(
                "SIEM investigation case not found."
            ),
        ) from exc

    except ValueError as exc:
        logger.warning(
            "Correlation validation failed "
            "for case %s: %s",
            normalized_id,
            exc,
        )

        raise HTTPException(
            status_code=422,
            detail=(
                "Case data could not be correlated. "
                "Check the case ID and "
                "available evidence."
            ),
        ) from exc

    except Exception as exc:
        logger.exception(
            "Attack chain reconstruction "
            "failed for case %s",
            normalized_id,
        )

        raise HTTPException(
            status_code=500,
            detail=(
                "Attack chain reconstruction failed. "
                "Check backend logs."
            ),
        ) from exc

    return _validate_chain_response(
        result
    )


# ============================================================
# 8. HEALTH CHECK
# ============================================================

@router.get(
    "/chain/health",
    summary=(
        "Check Attack Chain API registration"
    ),
)
def attack_chain_health():
    """
    Checks API registration only.

    Does not verify:
        - Database connectivity
        - Investigation case existence
        - Evidence completeness
        - Correlation accuracy
    """

    return {
        "status": "ok",
        "module": MODULE_NAME,
        "version": API_VERSION,
        "mode": ENGINE_MODE,
        "endpoint": (
            "/api/cases/{case_id}/chain"
        ),
        "service": (
            "backend.services.correlation"
        ),
        "database_checked": False,
        "evidence_checked": False,
        "correlation_verified": False,
    }


# ============================================================
# 9. CAPABILITIES
# ============================================================

@router.get(
    "/chain/capabilities",
    summary=(
        "Get Attack Chain API capabilities"
    ),
)
def attack_chain_capabilities():
    """
    Report the API's implemented features.

    Does not perform database queries
    or reconstruct an investigation.
    """

    engine_info = {}

    try:
        engine_info = correlation.capabilities()

    except Exception:
        logger.exception(
            "Could not retrieve correlation "
            "engine capabilities."
        )

    if not isinstance(
        engine_info,
        dict,
    ):
        engine_info = {}

    return {
        "module": MODULE_NAME,
        "version": API_VERSION,
        "mode": ENGINE_MODE,

        "features": [
            "Existing SIEM case integration",
            "Evidence-based event reconstruction",
            "Temporal event correlation",
            "Shared identifier relationships",
            "MITRE ATT&CK hypothesis mappings",
            "Synthetic evidence transparency",
            "Graph validation",
            "Duplicate node detection",
            "Duplicate relationship detection",
            "Bounded graph responses",
            "Safe error handling",
        ],

        "engine_capabilities": engine_info,

        "graph_limits": {
            "max_nodes": MAX_GRAPH_NODES,
            "max_edges": MAX_GRAPH_EDGES,
            "max_node_id_length": (
                MAX_NODE_ID_LENGTH
            ),
        },

        "limitations": [
            "Correlation does not prove causality.",
            "Graph relationships are investigative hypotheses.",
            "No external scanning is performed.",
            "No attack execution is performed.",
            "No synthetic security events are generated.",
            "Findings depend on stored SIEM evidence.",
        ],

        "endpoints": {
            "chain": (
                "GET /api/cases/{case_id}/chain"
            ),
            "health": (
                "GET /api/cases/chain/health"
            ),
            "capabilities": (
                "GET /api/cases/chain/capabilities"
            ),
        },
    }


# ============================================================
# 10. ATTACK CHAIN ENDPOINT
# ============================================================

@router.get(
    "/{case_id}/chain",
    summary=(
        "Reconstruct an existing SIEM investigation"
    ),
    description=(
        "Retrieve an evidence-based graph of "
        "security events associated with an "
        "existing SIEM investigation case. "
        "Relationships indicate investigative "
        "associations, not confirmed causality."
    ),
    responses={
        200: {
            "description": (
                "Investigation graph returned successfully"
            ),
        },
        404: {
            "description": (
                "Investigation case not found"
            ),
        },
        422: {
            "description": (
                "Invalid investigation case ID "
                "or evidence"
            ),
        },
        500: {
            "description": (
                "Attack chain reconstruction failure"
            ),
        },
        502: {
            "description": (
                "Invalid correlation service response"
            ),
        },
    },
)
def case_chain(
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
        GET /api/cases/{case_id}/chain

    Workflow:
        1. Validate the case ID.
        2. Load stored SIEM evidence.
        3. Run temporal correlation.
        4. Validate graph nodes and edges.
        5. Return the evidence-based graph.

    No investigation evidence is fabricated.
    """

    return _run_correlation(
        case_id
    )


# ============================================================
# END OF FILE
# ============================================================
