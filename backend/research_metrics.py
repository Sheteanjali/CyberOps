from __future__ import annotations

import math
from collections import Counter
from typing import Any

from .research_ground_truth import build_ground_truth


def _pair_set(clusters: list[list[str]]) -> set[tuple[str, str]]:
    pairs: set[tuple[str, str]] = set()
    for cluster in clusters:
        members = sorted(set(cluster))
        for index, first in enumerate(members):
            for second in members[index + 1:]:
                pairs.add((first, second))
    return pairs


def _match_incidents(
    predicted_clusters: list[list[str]],
    true_clusters: dict[str, set[str]],
    *,
    match_threshold: float,
) -> list[dict[str, Any]]:
    event_to_incidents: dict[str, list[str]] = {}
    for incident_id, event_ids in true_clusters.items():
        for event_id in event_ids:
            event_to_incidents.setdefault(event_id, []).append(incident_id)

    candidates: list[list[tuple[str, int, float]]] = []
    for cluster in predicted_clusters:
        overlaps: dict[str, int] = {}
        for event_id in set(map(str, cluster)):
            for incident_id in event_to_incidents.get(event_id, ()):
                overlaps[incident_id] = overlaps.get(incident_id, 0) + 1
        eligible = [
            (
                incident_id,
                overlap,
                overlap / len(true_clusters[incident_id]),
            )
            for incident_id, overlap in overlaps.items()
            if (
                overlap >= 2
                and overlap / len(true_clusters[incident_id]) >= match_threshold
            )
        ]
        eligible.sort(key=lambda item: (-item[2], -item[1], item[0]))
        candidates.append(eligible)

    matched_incident_to_group: dict[str, int] = {}
    matched_group_to_incident: dict[int, str] = {}

    # Iterative augmenting paths yield a maximum-cardinality one-to-one match
    # without adding a graph-library dependency or using labels in correlation.
    for start_group in range(len(predicted_clusters)):
        queue = [start_group]
        seen_groups = {start_group}
        seen_incidents: set[str] = set()
        parent_incident: dict[str, int] = {}
        parent_group: dict[int, str] = {}
        free_incident = None

        while queue and free_incident is None:
            group_index = queue.pop(0)
            for incident_id, _, _ in candidates[group_index]:
                if incident_id in seen_incidents:
                    continue
                seen_incidents.add(incident_id)
                parent_incident[incident_id] = group_index
                owner = matched_incident_to_group.get(incident_id)
                if owner is None:
                    free_incident = incident_id
                    break
                if owner not in seen_groups:
                    seen_groups.add(owner)
                    parent_group[owner] = incident_id
                    queue.append(owner)

        if free_incident is None:
            continue

        incident_id = free_incident
        while True:
            group_index = parent_incident[incident_id]
            matched_group_to_incident[group_index] = incident_id
            matched_incident_to_group[incident_id] = group_index
            if group_index == start_group:
                break
            incident_id = parent_group[group_index]

    matches = []
    for group_index, incident_id in sorted(matched_group_to_incident.items()):
        overlap = len(
            set(map(str, predicted_clusters[group_index]))
            & true_clusters[incident_id]
        )
        matches.append({
            "predicted_group_index": group_index,
            "incident_id": incident_id,
            "overlap_events": overlap,
            "incident_coverage": overlap / len(true_clusters[incident_id]),
        })
    return matches


def _alert_fingerprint(event: dict[str, Any]) -> tuple[Any, ...]:
    explicit = event.get("alert_fingerprint")
    if explicit:
        return ("fingerprint", str(explicit))
    return (
        "fields",
        *(
            str(event.get(field, "")).strip().casefold()
            for field in (
                "event_type",
                "source",
                "source_id",
                "destination_id",
                "host",
                "user",
                "severity",
                "indicator",
                "timestamp",
            )
        ),
    )


def evaluate(
    events: list[dict[str, Any]],
    predicted_clusters: list[list[str]],
    processing_time_ms: float = 0.0,
    incident_match_threshold: float = 0.5,
) -> dict[str, Any]:
    """Evaluate event grouping against synthetic incident membership."""
    event_ids = [str(event["event_id"]) for event in events]
    if len(event_ids) != len(set(event_ids)):
        raise ValueError("event_id values must be unique")
    if (
        isinstance(processing_time_ms, bool)
        or not isinstance(processing_time_ms, (int, float))
        or not math.isfinite(processing_time_ms)
        or processing_time_ms < 0
    ):
        raise ValueError("processing_time_ms must be non-negative")
    if (
        isinstance(incident_match_threshold, bool)
        or not isinstance(incident_match_threshold, (int, float))
        or not math.isfinite(incident_match_threshold)
        or not 0 < incident_match_threshold <= 1
    ):
        raise ValueError("incident_match_threshold must be in (0, 1]")

    known_ids = set(event_ids)
    predicted_members: set[str] = set()
    for cluster in predicted_clusters:
        for event_id in cluster:
            normalized_id = str(event_id)
            if normalized_id not in known_ids:
                raise ValueError(f"Unknown event in predicted cluster: {normalized_id}")
            if normalized_id in predicted_members:
                raise ValueError(
                    f"Event appears in multiple predicted groups: {normalized_id}"
                )
            predicted_members.add(normalized_id)
    if predicted_members != known_ids:
        raise ValueError("Predicted groups must contain every event exactly once")

    ground_truth = build_ground_truth(events)
    true_clusters = {
        incident_id: sorted(event_ids)
        for incident_id, event_ids in ground_truth.items()
    }
    truth_pairs = _pair_set(list(true_clusters.values()))
    predicted_pairs = _pair_set(predicted_clusters)
    true_positive = len(truth_pairs & predicted_pairs)
    false_positive = len(predicted_pairs - truth_pairs)
    false_negative = len(truth_pairs - predicted_pairs)
    possible_pairs = len(event_ids) * (len(event_ids) - 1) // 2
    negative_pairs = possible_pairs - len(truth_pairs)

    precision = (
        true_positive / (true_positive + false_positive)
        if true_positive + false_positive else 0.0
    )
    recall = (
        true_positive / (true_positive + false_negative)
        if true_positive + false_negative else 0.0
    )
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall else 0.0
    )
    false_positive_rate = (
        false_positive / negative_pairs if negative_pairs else 0.0
    )

    incident_matches = _match_incidents(
        predicted_clusters,
        {key: set(value) for key, value in true_clusters.items()},
        match_threshold=float(incident_match_threshold),
    )
    total_incidents = len(true_clusters)
    detected_incidents = len(incident_matches)
    missed_incidents = total_incidents - detected_incidents
    missed_incident_rate = (
        missed_incidents / total_incidents if total_incidents else 0.0
    )
    false_positive_incidents = len(predicted_clusters) - detected_incidents
    incident_precision = (
        detected_incidents / (detected_incidents + false_positive_incidents)
        if detected_incidents + false_positive_incidents
        else 0.0
    )
    incident_recall = (
        detected_incidents / total_incidents if total_incidents else 0.0
    )
    incident_f1 = (
        2 * incident_precision * incident_recall
        / (incident_precision + incident_recall)
        if incident_precision + incident_recall
        else 0.0
    )

    total_alerts = len(events)
    generated_cases = len(predicted_clusters)
    event_by_id = {str(event["event_id"]): event for event in events}
    duplicate_alerts = 0
    for cluster in predicted_clusters:
        signatures = Counter(
            _alert_fingerprint(event_by_id[str(event_id)])
            for event_id in cluster
        )
        duplicate_alerts += sum(count - 1 for count in signatures.values())
    unique_alerts = total_alerts - duplicate_alerts
    dataset_unique_alerts = len({_alert_fingerprint(event) for event in events})
    dataset_duplicate_alerts = total_alerts - dataset_unique_alerts
    alert_reduction = (
        (total_alerts - generated_cases) / total_alerts
        if total_alerts else 0.0
    )

    return {
        "total_alerts": total_alerts,
        "generated_cases": generated_cases,
        "unique_alerts": unique_alerts,
        "duplicate_alerts": duplicate_alerts,
        "dataset_unique_alerts": dataset_unique_alerts,
        "dataset_duplicate_alerts": dataset_duplicate_alerts,
        "duplicate_alert_reduction_percentage": (
            duplicate_alerts / total_alerts * 100.0 if total_alerts else 0.0
        ),
        "true_incidents": total_incidents,
        "detected_incidents": detected_incidents,
        "missed_incidents": missed_incidents,
        "false_positive_incidents": false_positive_incidents,
        "false_negative_incidents": missed_incidents,
        "incident_precision": incident_precision,
        "incident_recall": incident_recall,
        "incident_f1": incident_f1,
        "incident_matches": incident_matches,
        "incident_match_threshold": float(incident_match_threshold),
        "incident_detection_rate": (
            1.0 - missed_incident_rate if total_incidents else 0.0
        ),
        "missed_incident_rate": missed_incident_rate,
        "alert_reduction": alert_reduction,
        "alert_reduction_percentage": alert_reduction * 100.0,
        "pairwise_precision": precision,
        "pairwise_recall": recall,
        "pairwise_f1": f1,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": false_positive_rate,
        "true_positive_pairs": true_positive,
        "false_positive_pairs": false_positive,
        "false_negative_pairs": false_negative,
        "true_negative_pairs": negative_pairs - false_positive,
        "processing_time_ms": float(processing_time_ms),
    }
