from __future__ import annotations

from collections import defaultdict
from typing import Any


def build_ground_truth(
    events: list[dict[str, Any]],
) -> dict[str, set[str]]:
    """
    Creates ground-truth incident membership from the
    synthetic dataset's predefined incident IDs.
    """
    incidents: dict[str, set[str]] = defaultdict(set)

    for event in events:
        incident_id = event.get("incident_id")

        if incident_id:
            incidents[str(incident_id)].add(
                str(event["event_id"])
            )

    return dict(incidents)


def get_event_labels(
    events: list[dict[str, Any]],
) -> dict[str, str | None]:
    """
    Returns event_id -> ground-truth incident ID.

    Noise events receive None.
    """
    labels: dict[str, str | None] = {}

    for event in events:
        labels[str(event["event_id"])] = (
            str(event["incident_id"])
            if event.get("incident_id")
            else None
        )

    return labels