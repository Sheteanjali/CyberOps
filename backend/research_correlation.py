from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
import math
import re
from typing import Any, Callable, Mapping


IDENTITY_FIELDS = ("host", "user", "indicator")
DEFAULT_IDENTITY_WEIGHTS = {
    "host": 0.45,
    "user": 0.35,
    "indicator": 0.20,
}
CORRELATION_FIELDS = (
    "host",
    "user",
    "indicator",
    "source_destination",
    "event_type",
    "severity",
    "relationship",
    "frequency",
    "sequence",
    "time",
)
DEFAULT_CORRELATION_WEIGHTS = {
    "host": 0.16,
    "user": 0.10,
    "indicator": 0.18,
    "source_destination": 0.12,
    "event_type": 0.06,
    "severity": 0.03,
    "relationship": 0.12,
    "frequency": 0.08,
    "sequence": 0.08,
    "time": 0.07,
}
SEVERITY_RANKS = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
MAX_EXPLANATION_LINKS = 10_000
RELATIONSHIP_FIELDS = (
    "session_id",
    "process_id",
    "connection_id",
    "flow_id",
    "correlation_id",
)


def _parse_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _normalized(value: Any) -> str | None:
    if value is None:
        return None
    result = str(value).strip().casefold()
    return result or None


def _indicator_similarity(first: Any, second: Any) -> float:
    left = _normalized(first)
    right = _normalized(second)
    if left is None or right is None:
        return 0.0
    if left == right:
        return 1.0
    left_tokens = set(re.findall(r"[a-z0-9]+", left))
    right_tokens = set(re.findall(r"[a-z0-9]+", right))
    union = left_tokens | right_tokens
    return len(left_tokens & right_tokens) / len(union) if union else 0.0


def _candidate_keys(event: dict[str, Any]) -> list[tuple[str, str]]:
    keys: set[tuple[str, str]] = set()
    for field in (
        "host",
        "user",
        "indicator",
        "source_id",
        "destination_id",
        "src",
        "dst",
        "event_type",
        "alert_fingerprint",
        *RELATIONSHIP_FIELDS,
    ):
        value = _normalized(event.get(field))
        if value is not None:
            keys.add((field, value))
    indicator = _normalized(event.get("indicator"))
    if indicator is not None:
        for token in re.findall(r"[a-z0-9]+", indicator):
            if len(token) >= 3 and token not in {
                "indicator",
                "noise",
                "alert",
                "invalid",
                "ioc",
                "com",
                "net",
            }:
                keys.add(("indicator_token", token))
    event_id = _normalized(event.get("event_id"))
    if event_id is not None:
        keys.add(("event_id", event_id))
    related_ids = event.get("related_event_ids")
    if isinstance(related_ids, (list, tuple, set)):
        keys.update(
            ("related_event_id", normalized)
            for value in related_ids
            if (normalized := _normalized(value)) is not None
        )
    return sorted(keys)


def independent_alerts(
    events: list[dict[str, Any]],
) -> list[list[str]]:
    """Treat every alert as an independent analyst workload item."""
    return [[str(event["event_id"])] for event in events]


def _validate_window(window_minutes: int) -> None:
    if (
        isinstance(window_minutes, bool)
        or not isinstance(window_minutes, int)
        or window_minutes < 0
    ):
        raise ValueError("window_minutes must be a non-negative integer")


def _connected_components(
    events: list[dict[str, Any]],
    window_minutes: int,
    score_pair: Callable[
        [dict[str, Any], dict[str, Any]], dict[str, Any] | None
    ],
    *,
    capture_details: bool = False,
) -> tuple[
    list[list[str]],
    list[dict[str, Any]],
    int,
    list[int],
    list[bool],
    list[dict[str, Any]],
]:
    _validate_window(window_minutes)
    ordered = sorted(events, key=lambda event: _parse_time(event["timestamp"]))
    timestamps = [_parse_time(event["timestamp"]) for event in ordered]
    parent = list(range(len(ordered)))
    size = [1] * len(ordered)

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(first: int, second: int) -> int:
        root_first = find(first)
        root_second = find(second)
        if root_first == root_second:
            return root_first
        if size[root_first] < size[root_second]:
            root_first, root_second = root_second, root_first
        parent[root_second] = root_first
        size[root_first] += size[root_second]
        link_counts[root_first] += link_counts[root_second]
        link_score_sums[root_first] += link_score_sums[root_second]
        relationship_link_counts[root_first] += relationship_link_counts[root_second]
        sequence_link_counts[root_first] += sequence_link_counts[root_second]
        if capture_details and root_second in evidence_by_root:
            evidence_by_root.setdefault(root_first, []).extend(
                evidence_by_root.pop(root_second)
            )
        return root_first

    active: dict[tuple[str, str], set[int]] = defaultdict(set)
    event_keys: list[list[tuple[str, str]]] = []
    first_active = 0
    window_seconds = window_minutes * 60
    evidence_by_root: dict[int, list[dict[str, Any]]] = {}
    link_counts = [0] * len(ordered)
    link_score_sums = [0.0] * len(ordered)
    relationship_link_counts = [0] * len(ordered)
    sequence_link_counts = [0] * len(ordered)
    stored_link_count = 0
    link_count = 0

    for index, event in enumerate(ordered):
        while (
            first_active < index
            and (timestamps[index] - timestamps[first_active]).total_seconds()
            > window_seconds
        ):
            for key in event_keys[first_active]:
                active[key].discard(first_active)
                if not active[key]:
                    del active[key]
            first_active += 1

        keys = _candidate_keys(event)
        candidates: set[int] = set()
        for key in keys:
            candidates.update(active.get(key, ()))
        related_ids = event.get("related_event_ids")
        if not isinstance(related_ids, (list, tuple, set)):
            related_ids = ()
        for related_id in related_ids:
            normalized_id = _normalized(related_id)
            if normalized_id is not None:
                candidates.update(active.get(("event_id", normalized_id), ()))
        current_id = _normalized(event.get("event_id"))
        if current_id is not None:
            candidates.update(active.get(("related_event_id", current_id), ()))

        for candidate in sorted(candidates):
            if (timestamps[index] - timestamps[candidate]).total_seconds() > window_seconds:
                continue
            match = score_pair(ordered[candidate], event)
            if match is None:
                continue
            root = union(candidate, index)
            link_count += 1
            link_counts[root] += 1
            link_score_sums[root] += float(match.get("score", 0.0))
            factors = match.get("factors", {})
            if factors.get("relationship", {}).get("value", 0) > 0:
                relationship_link_counts[root] += 1
            if factors.get("sequence", {}).get("value", 0) > 0:
                sequence_link_counts[root] += 1
            if capture_details:
                root_links = evidence_by_root.setdefault(root, [])
                if stored_link_count < MAX_EXPLANATION_LINKS:
                    root_links.append({
                        "event_ids": [
                            str(ordered[candidate]["event_id"]),
                            str(event["event_id"]),
                        ],
                        **match,
                    })
                    stored_link_count += 1

        event_keys.append(keys)
        for key in keys:
            active[key].add(index)

    components: dict[int, list[str]] = defaultdict(list)
    for index, event in enumerate(ordered):
        components[find(index)].append(str(event["event_id"]))
    event_time_by_id = {
        str(event["event_id"]): timestamp
        for event, timestamp in zip(ordered, timestamps)
    }
    roots_and_groups = sorted(
        components.items(),
        key=lambda item: min(
            event_time_by_id[event_id] for event_id in item[1]
        ),
    )
    groups = [group for _, group in roots_and_groups]
    group_link_counts = [link_counts[root] for root, _ in roots_and_groups]
    group_links_truncated = [
        link_count_for_group > len(evidence_by_root.get(root, []))
        for (root, _), link_count_for_group in zip(
            roots_and_groups,
            group_link_counts,
        )
    ]
    group_link_summaries = [
        {
            "mean_score": (
                link_score_sums[root] / link_counts[root]
                if link_counts[root] else 0.0
            ),
            "relationship_link_count": relationship_link_counts[root],
            "sequence_link_count": sequence_link_counts[root],
        }
        for root, _ in roots_and_groups
    ]
    links = [
        link
        for root, _ in roots_and_groups
        for link in evidence_by_root.get(root, [])
    ]
    return (
        groups,
        links,
        link_count,
        group_link_counts,
        group_links_truncated,
        group_link_summaries,
    )


def _baseline_score(
    first: dict[str, Any],
    second: dict[str, Any],
    *,
    method: str,
    window_minutes: int,
) -> dict[str, Any] | None:
    if (
        first.get("scenario") is not None
        and second.get("scenario") is not None
        and first.get("scenario") != second.get("scenario")
    ):
        return None
    if first.get("host") is None or first.get("host") != second.get("host"):
        return None
    if method == "rule_based" and not (
        (
            first.get("user") is not None
            and first.get("user") == second.get("user")
        )
        or (
            first.get("indicator") is not None
            and first.get("indicator") == second.get("indicator")
        )
    ):
        return None

    delta = abs(
        (_parse_time(first["timestamp"]) - _parse_time(second["timestamp"]))
        .total_seconds()
    ) / 60
    factors = {
        "host": {
            "value": 1.0,
            "evidence": f"shared host {first['host']}",
        },
        "time": {
            "value": max(0.0, 1.0 - delta / window_minutes)
            if window_minutes
            else 1.0,
            "evidence": f"events are {delta:.2f} minutes apart",
        },
    }
    if method == "rule_based":
        shared_field = (
            "user"
            if first.get("user") is not None
            and first.get("user") == second.get("user")
            else "indicator"
        )
        factors[shared_field] = {
            "value": 1.0,
            "evidence": f"shared {shared_field} {first[shared_field]}",
        }
    return {
        "method": method,
        "score": 1.0,
        "factors": factors,
        "explanation": "; ".join(
            factor["evidence"] for factor in factors.values()
        ),
    }


def time_window_correlation(
    events: list[dict[str, Any]],
    window_minutes: int = 15,
) -> list[list[str]]:
    """Connect alerts on the same host when they fall in the time window."""
    groups, _, _, _, _, _ = _connected_components(
        events,
        window_minutes,
        lambda first, second: _baseline_score(
            first,
            second,
            method="time_window",
            window_minutes=window_minutes,
        ),
    )
    return groups


def rule_based_correlation(
    events: list[dict[str, Any]],
    window_minutes: int = 15,
) -> list[list[str]]:
    """Require a shared host and a shared user or indicator."""
    groups, _, _, _, _, _ = _connected_components(
        events,
        window_minutes,
        lambda first, second: _baseline_score(
            first,
            second,
            method="rule_based",
            window_minutes=window_minutes,
        ),
    )
    return groups


def _validate_threshold(similarity_threshold: float) -> None:
    if (
        isinstance(similarity_threshold, bool)
        or not isinstance(similarity_threshold, (int, float))
        or not math.isfinite(similarity_threshold)
        or not 0 <= similarity_threshold <= 1
    ):
        raise ValueError("similarity_threshold must be between 0 and 1")


def _resolve_weights(
    identity_weights: Mapping[str, float] | None,
    correlation_weights: Mapping[str, float] | None,
) -> dict[str, float]:
    if identity_weights is not None and set(identity_weights) - set(IDENTITY_FIELDS):
        raise ValueError("identity_weights supports host, user, and indicator")
    if correlation_weights is not None and set(correlation_weights) - set(CORRELATION_FIELDS):
        raise ValueError("correlation_weights contains an unsupported field")

    if correlation_weights is None and identity_weights is not None:
        weights = {field: 0.0 for field in CORRELATION_FIELDS}
        weights.update(DEFAULT_IDENTITY_WEIGHTS)
    else:
        weights = DEFAULT_CORRELATION_WEIGHTS.copy()
    if correlation_weights is not None:
        weights.update(correlation_weights)
    if identity_weights is not None:
        weights.update(identity_weights)

    for field, weight in weights.items():
        if (
            isinstance(weight, bool)
            or not isinstance(weight, (int, float))
            or not math.isfinite(weight)
            or weight < 0
        ):
            raise ValueError(f"Invalid correlation weight for {field}")
        weights[field] = float(weight)
    if sum(weights.values()) <= 0:
        raise ValueError("At least one correlation weight must be positive")
    return weights


def _field_similarity(
    first: dict[str, Any],
    second: dict[str, Any],
    *,
    window_minutes: int,
) -> dict[str, dict[str, Any]]:
    factors: dict[str, dict[str, Any]] = {}

    host_a, host_b = _normalized(first.get("host")), _normalized(second.get("host"))
    if host_a and host_a == host_b:
        factors["host"] = {"value": 1.0, "evidence": f"shared host {first['host']}"}

    user_a, user_b = _normalized(first.get("user")), _normalized(second.get("user"))
    if user_a and user_a == user_b:
        factors["user"] = {"value": 1.0, "evidence": f"shared user {first['user']}"}

    indicator_score = _indicator_similarity(
        first.get("indicator"),
        second.get("indicator"),
    )
    if indicator_score > 0:
        factors["indicator"] = {
            "value": indicator_score,
            "evidence": (
                "matching indicator"
                if indicator_score == 1
                else f"indicator token similarity {indicator_score:.2f}"
            ),
        }

    source_a = _normalized(first.get("source_id")) or _normalized(first.get("src"))
    destination_a = _normalized(first.get("destination_id")) or _normalized(first.get("dst"))
    source_b = _normalized(second.get("source_id")) or _normalized(second.get("src"))
    destination_b = _normalized(second.get("destination_id")) or _normalized(second.get("dst"))
    source_destination_score = 0.0
    source_destination_evidence = ""
    if source_a and source_b and source_a == source_b:
        source_destination_score = 0.75
        source_destination_evidence = "shared source identifier"
    if destination_a and destination_b and destination_a == destination_b:
        source_destination_score = max(source_destination_score, 0.75)
        source_destination_evidence = "shared destination identifier"
    if (
        (source_a and destination_b and source_a == destination_b)
        or (destination_a and source_b and destination_a == source_b)
    ):
        source_destination_score = 1.0
        source_destination_evidence = "source/destination flow relationship"
    if source_destination_score:
        factors["source_destination"] = {
            "value": source_destination_score,
            "evidence": source_destination_evidence,
        }

    event_type_a = _normalized(first.get("event_type"))
    event_type_b = _normalized(second.get("event_type"))
    if event_type_a and event_type_a == event_type_b:
        factors["event_type"] = {
            "value": 1.0,
            "evidence": f"same event type {first['event_type']}",
        }

    severity_a = _normalized(first.get("severity"))
    severity_b = _normalized(second.get("severity"))
    if severity_a in SEVERITY_RANKS and severity_b in SEVERITY_RANKS:
        severity_score = 1.0 - abs(
            SEVERITY_RANKS[severity_a] - SEVERITY_RANKS[severity_b]
        ) / max(SEVERITY_RANKS.values())
        if severity_score > 0:
            factors["severity"] = {
                "value": severity_score,
                "evidence": f"severity proximity {severity_a}/{severity_b}",
            }

    first_id = _normalized(first.get("event_id"))
    second_id = _normalized(second.get("event_id"))
    related_a_values = first.get("related_event_ids")
    related_b_values = second.get("related_event_ids")
    if not isinstance(related_a_values, (list, tuple, set)):
        related_a_values = ()
    if not isinstance(related_b_values, (list, tuple, set)):
        related_b_values = ()
    related_a = {
        _normalized(value)
        for value in related_a_values
        if _normalized(value) is not None
    }
    related_b = {
        _normalized(value)
        for value in related_b_values
        if _normalized(value) is not None
    }
    relationship_evidence = None
    if (first_id and first_id in related_b) or (second_id and second_id in related_a):
        relationship_evidence = "explicit related-event reference"
    else:
        for field in RELATIONSHIP_FIELDS:
            value_a = _normalized(first.get(field))
            value_b = _normalized(second.get(field))
            if value_a and value_a == value_b:
                relationship_evidence = f"shared {field} {first[field]}"
                break
    if relationship_evidence:
        factors["relationship"] = {
            "value": 1.0,
            "evidence": relationship_evidence,
        }

    fingerprint_a = _normalized(first.get("alert_fingerprint"))
    fingerprint_b = _normalized(second.get("alert_fingerprint"))
    if fingerprint_a and fingerprint_a == fingerprint_b:
        factors["frequency"] = {
            "value": 1.0,
            "evidence": "repeated alert fingerprint",
        }

    scenario_a = _normalized(first.get("scenario"))
    scenario_b = _normalized(second.get("scenario"))
    sequence_a = first.get("sequence_index")
    sequence_b = second.get("sequence_index")
    if (
        scenario_a
        and scenario_a == scenario_b
        and isinstance(sequence_a, int)
        and not isinstance(sequence_a, bool)
        and isinstance(sequence_b, int)
        and not isinstance(sequence_b, bool)
        and sequence_b - sequence_a == 1
    ):
        factors["sequence"] = {
            "value": 1.0,
            "evidence": (
                f"adjacent sequence stages {sequence_a} and {sequence_b} "
                f"within {scenario_a} context"
            ),
        }

    delta_minutes = abs(
        (_parse_time(first["timestamp"]) - _parse_time(second["timestamp"]))
        .total_seconds()
    ) / 60
    factors["time"] = {
        "value": max(0.0, 1.0 - delta_minutes / window_minutes)
        if window_minutes
        else 1.0,
        "evidence": f"events are {delta_minutes:.2f} minutes apart",
    }
    return factors


def _proposed_score(
    first: dict[str, Any],
    second: dict[str, Any],
    *,
    window_minutes: int,
    similarity_threshold: float,
    weights: Mapping[str, float],
) -> dict[str, Any] | None:
    if (
        first.get("scenario") is not None
        and second.get("scenario") is not None
        and first.get("scenario") != second.get("scenario")
    ):
        return None

    factors = _field_similarity(
        first,
        second,
        window_minutes=window_minutes,
    )
    total_weight = sum(weights.values())
    score = sum(
        weights[field] * factors.get(field, {}).get("value", 0.0)
        for field in CORRELATION_FIELDS
    ) / total_weight
    if score < similarity_threshold:
        return None

    contributions = {
        field: weights[field] * factors[field]["value"] / total_weight
        for field in factors
        if weights[field] > 0 and factors[field]["value"] > 0
    }
    explanation = "; ".join(
        factors[field]["evidence"]
        for field in sorted(
            contributions,
            key=lambda key: (-contributions[key], key),
        )
    )
    return {
        "method": "proposed",
        "score": score,
        "factors": factors,
        "contributions": contributions,
        "explanation": explanation,
    }


def proposed_correlation(
    events: list[dict[str, Any]],
    window_minutes: int = 30,
    similarity_threshold: float = 0.5,
    identity_weights: Mapping[str, float] | None = None,
    correlation_weights: Mapping[str, float] | None = None,
) -> list[list[str]]:
    """Correlate by weighted identity and behavioral evidence in a time window."""
    _validate_threshold(similarity_threshold)
    if identity_weights is None and correlation_weights is None:
        identity_weights = DEFAULT_IDENTITY_WEIGHTS
    weights = _resolve_weights(identity_weights, correlation_weights)
    groups, _, _, _, _, _ = _connected_components(
        events,
        window_minutes,
        lambda first, second: _proposed_score(
            first,
            second,
            window_minutes=window_minutes,
            similarity_threshold=similarity_threshold,
            weights=weights,
        ),
    )
    return groups


def correlate_with_explanations(
    events: list[dict[str, Any]],
    method: str = "proposed",
    window_minutes: int = 30,
    similarity_threshold: float = 0.5,
    identity_weights: Mapping[str, float] | None = None,
    correlation_weights: Mapping[str, float] | None = None,
) -> dict[str, Any]:
    """Return correlation groups plus the accepted pairwise evidence links."""
    _validate_window(window_minutes)
    if method == "independent":
        groups = independent_alerts(events)
        return {
            "groups": groups,
            "links": [],
            "link_count": 0,
            "links_truncated": False,
            "group_link_counts": [0] * len(groups),
            "group_links_truncated": [False] * len(groups),
            "group_link_summaries": [
                {
                    "mean_score": 0.0,
                    "relationship_link_count": 0,
                    "sequence_link_count": 0,
                }
                for _ in groups
            ],
        }
    if method in {"time_window", "rule_based"}:
        scorer = lambda first, second: _baseline_score(
            first,
            second,
            method=method,
            window_minutes=window_minutes,
        )
    elif method == "proposed":
        _validate_threshold(similarity_threshold)
        weights = _resolve_weights(identity_weights, correlation_weights)
        scorer = lambda first, second: _proposed_score(
            first,
            second,
            window_minutes=window_minutes,
            similarity_threshold=similarity_threshold,
            weights=weights,
        )
    else:
        raise ValueError(f"Unknown correlation method: {method}")

    (
        groups,
        links,
        link_count,
        group_link_counts,
        group_links_truncated,
        group_link_summaries,
    ) = _connected_components(
        events,
        window_minutes,
        scorer,
        capture_details=True,
    )
    return {
        "groups": groups,
        "links": links,
        "link_count": link_count,
        "links_truncated": link_count > len(links),
        "group_link_counts": group_link_counts,
        "group_links_truncated": group_links_truncated,
        "group_link_summaries": group_link_summaries,
    }


def correlate(
    events: list[dict[str, Any]],
    method: str = "proposed",
    window_minutes: int = 30,
    similarity_threshold: float = 0.5,
    identity_weights: Mapping[str, float] | None = None,
    correlation_weights: Mapping[str, float] | None = None,
) -> list[list[str]]:
    """Return predicted event groups, preserving the legacy identity-weight option."""
    if method == "independent":
        return independent_alerts(events)
    if method == "time_window":
        return time_window_correlation(events, window_minutes)
    if method == "rule_based":
        return rule_based_correlation(events, window_minutes)
    if method == "proposed":
        return proposed_correlation(
            events,
            window_minutes,
            similarity_threshold,
            identity_weights,
            correlation_weights,
        )
    raise ValueError(f"Unknown correlation method: {method}")
