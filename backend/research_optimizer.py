from __future__ import annotations

from backend.research_correlation import correlate
from backend.research_metrics import evaluate


def optimize(
    events: list[dict],
    windows: list[int] | None = None,
) -> list[dict]:
    if windows is None:
        windows = [5, 10, 15, 20, 30, 45, 60]

    results = []

    for window in windows:
        if window < 0:
            raise ValueError(
                "Windows cannot be negative"
            )

        clusters = correlate(
            events,
            method="proposed",
            window_minutes=window,
        )

        metrics = evaluate(events, clusters)

        # A transparent score for exploration only.
        # The weights are not validated scientific constants.
        score = (
            0.7 * metrics["pairwise_f1"]
            + 0.3 * metrics["alert_reduction"]
        )

        results.append({
            "window_minutes": window,
            "score": score,
            "metrics": metrics,
        })

    return sorted(
        results,
        key=lambda result: result["score"],
        reverse=True,
    )