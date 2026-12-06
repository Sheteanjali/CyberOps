from __future__ import annotations

import hashlib
import itertools
import json
import math
import statistics
from collections import Counter, defaultdict
from datetime import datetime, timezone
from time import perf_counter
from typing import Any, Mapping

from .research_correlation import (
    CORRELATION_FIELDS,
    DEFAULT_CORRELATION_WEIGHTS,
    DEFAULT_IDENTITY_WEIGHTS,
    correlate,
    correlate_with_explanations,
)
from .research_data_generator import (
    SCENARIOS,
    SEVERITIES,
    generate_dataset,
)
from .research_metrics import evaluate
from .research_statistics import bootstrap_ci, paired_comparison


VERSION = "2.0.0"
ALGORITHMS = (
    "independent",
    "time_window",
    "rule_based",
    "proposed",
)
ALGORITHM_VERSIONS = {name: VERSION for name in ALGORITHMS}
RESEARCH_METRICS = (
    "incident_precision",
    "incident_recall",
    "incident_f1",
    "pairwise_precision",
    "pairwise_recall",
    "pairwise_f1",
    "false_positive_rate",
    "false_positive_incidents",
    "false_negative_incidents",
    "missed_incident_rate",
    "alert_reduction_percentage",
    "duplicate_alert_reduction_percentage",
    "processing_time_ms",
)
DEFAULT_PRIORITY_WEIGHTS = {
    "severity": 0.35,
    "alert_volume": 0.15,
    "indicator_relevance": 0.15,
    "correlation_confidence": 0.20,
    "relationship_evidence": 0.10,
    "sequence_evidence": 0.05,
}
SEVERITY_SCORES = {
    "info": 0,
    "low": 25,
    "medium": 50,
    "high": 75,
    "critical": 100,
}


def _validate_configuration(
    event_volume: int,
    noise_level: float,
    scenario: str,
    severity: str,
    seed: int,
    repeats: int,
    window_minutes: int,
    similarity_threshold: float,
    identity_weights: Mapping[str, float] | None,
    correlation_weights: Mapping[str, float] | None,
    priority_weights: Mapping[str, float] | None,
    duplicate_rate: float,
    incident_match_threshold: float,
) -> None:
    if isinstance(event_volume, bool) or not isinstance(event_volume, int) or not 20 <= event_volume <= 2000:
        raise ValueError("event_volume must be an integer from 20 to 2000")
    if isinstance(noise_level, bool) or not isinstance(noise_level, (int, float)) or not math.isfinite(noise_level) or not 0 <= noise_level <= 0.9:
        raise ValueError("noise_level must be between 0 and 0.9")
    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown attack scenario: {scenario}")
    if severity not in (*SEVERITIES, "mixed"):
        raise ValueError(f"Unknown severity: {severity}")
    if isinstance(seed, bool) or not isinstance(seed, int) or not 0 <= seed <= 2_147_483_647:
        raise ValueError("seed must be an integer from 0 to 2147483647")
    if isinstance(repeats, bool) or not isinstance(repeats, int) or not 1 <= repeats <= 30:
        raise ValueError("repeats must be an integer from 1 to 30")
    if isinstance(window_minutes, bool) or not isinstance(window_minutes, int) or not 0 <= window_minutes <= 1440:
        raise ValueError("window_minutes must be an integer from 0 to 1440")
    if isinstance(similarity_threshold, bool) or not isinstance(similarity_threshold, (int, float)) or not math.isfinite(similarity_threshold) or not 0 <= similarity_threshold <= 1:
        raise ValueError("similarity_threshold must be between 0 and 1")
    if identity_weights is not None:
        if set(identity_weights) - {"host", "user", "indicator"}:
            raise ValueError("identity_weights supports host, user, and indicator")
        if any(
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
            for value in identity_weights.values()
        ):
            raise ValueError("identity weights must be finite and non-negative")
        if sum(identity_weights.values()) <= 0:
            raise ValueError("At least one identity weight must be positive")
    if correlation_weights is not None:
        if set(correlation_weights) - set(CORRELATION_FIELDS):
            raise ValueError("correlation_weights contains an unsupported field")
        if any(
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
            for value in correlation_weights.values()
        ):
            raise ValueError("correlation weights must be finite and non-negative")
    if not any(
        weight > 0
        for weight in _effective_correlation_weights(
            identity_weights,
            correlation_weights,
        ).values()
    ):
        raise ValueError("At least one correlation weight must be positive")
    if priority_weights is not None:
        if set(priority_weights) - set(DEFAULT_PRIORITY_WEIGHTS):
            raise ValueError("priority_weights contains an unsupported field")
        if any(
            isinstance(value, bool)
            or not isinstance(value, (int, float))
            or not math.isfinite(value)
            or value < 0
            for value in priority_weights.values()
        ):
            raise ValueError("priority weights must be finite and non-negative")
        if sum(priority_weights.values()) <= 0:
            raise ValueError("At least one priority weight must be positive")
    if (
        isinstance(duplicate_rate, bool)
        or not isinstance(duplicate_rate, (int, float))
        or not math.isfinite(duplicate_rate)
        or not 0 <= duplicate_rate <= 0.3
    ):
        raise ValueError("duplicate_rate must be between 0 and 0.3")
    if (
        isinstance(incident_match_threshold, bool)
        or not isinstance(incident_match_threshold, (int, float))
        or not math.isfinite(incident_match_threshold)
        or not 0 < incident_match_threshold <= 1
    ):
        raise ValueError("incident_match_threshold must be in (0, 1]")


def _mean(values: list[float]) -> float:
    return statistics.fmean(values) if values else 0.0


def _effective_correlation_weights(
    identity_weights: Mapping[str, float] | None,
    correlation_weights: Mapping[str, float] | None,
) -> dict[str, float]:
    if correlation_weights is None and identity_weights is not None:
        weights = {field: 0.0 for field in CORRELATION_FIELDS}
        weights.update(DEFAULT_IDENTITY_WEIGHTS)
    else:
        weights = DEFAULT_CORRELATION_WEIGHTS.copy()
    weights.update(dict(correlation_weights or {}))
    weights.update(dict(identity_weights or {}))
    return weights


def _fingerprint_dataset(events: list[dict[str, Any]]) -> str:
    encoded = json.dumps(
        events,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _priority_group(
    events: list[dict[str, Any]],
    links: list[dict[str, Any]],
    weights: Mapping[str, float],
    link_summary: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    severity_score = max(
        (SEVERITY_SCORES.get(str(event.get("severity", "")).lower(), 0)
         for event in events),
        default=0,
    )
    fingerprints = [
        str(event.get("alert_fingerprint") or event.get("event_id"))
        for event in events
    ]
    unique_alerts = len(set(fingerprints))
    alert_volume_score = min(unique_alerts, 5) / 5 * 100
    indicators = [
        str(event.get("indicator")).strip().casefold()
        for event in events
        if event.get("indicator")
    ]
    indicator_counts = Counter(indicators)
    indicator_score = (
        100.0 if any(count > 1 for count in indicator_counts.values())
        else 25.0 if indicator_counts
        else 0.0
    )
    correlation_score = float(
        (link_summary or {}).get(
            "mean_score",
            statistics.fmean(
                float(link.get("score", 0.0)) for link in links
            ) if links else 0.0,
        )
    ) * 100
    relationship_score = 100.0 if (
        (link_summary or {}).get("relationship_link_count", 0)
        or any(
            link.get("factors", {}).get("relationship", {}).get("value", 0) > 0
            for link in links
        )
    ) else 0.0
    sequence_score = 100.0 if (
        (link_summary or {}).get("sequence_link_count", 0)
        or any(
            link.get("factors", {}).get("sequence", {}).get("value", 0) > 0
            for link in links
        )
    ) else 0.0
    factor_values = {
        "severity": float(severity_score),
        "alert_volume": alert_volume_score,
        "indicator_relevance": indicator_score,
        "correlation_confidence": correlation_score,
        "relationship_evidence": relationship_score,
        "sequence_evidence": sequence_score,
    }
    total_weight = sum(weights.values())
    contributions = {
        field: weights[field] * value / total_weight
        for field, value in factor_values.items()
    }
    priority_score = sum(contributions.values())
    priority = (
        "critical" if priority_score >= 80
        else "high" if priority_score >= 60
        else "medium" if priority_score >= 35
        else "low"
    )
    return {
        "priority_score": round(priority_score, 2),
        "priority": priority,
        "priority_factors": factor_values,
        "priority_contributions": contributions,
        "severity": max(
            events,
            key=lambda event: SEVERITY_SCORES.get(
                str(event.get("severity", "")).lower(), 0
            ),
        ).get("severity") if events else "info",
        "unique_alert_count": unique_alerts,
    }


def _build_investigation_details(
    events: list[dict[str, Any]],
    correlation: dict[str, Any],
    priority_weights: Mapping[str, float],
) -> dict[str, Any]:
    event_index: dict[str, dict[str, Any]] = {}
    allowed_fields = (
        "event_id",
        "timestamp",
        "event_type",
        "host",
        "user",
        "source",
        "severity",
        "indicator",
        "source_id",
        "destination_id",
        "src",
        "dst",
        "scenario",
        "sequence_index",
        "related_event_ids",
        "session_id",
        "alert_fingerprint",
        "is_duplicate",
        "duplicate_of",
    )
    for event in events:
        event_index[str(event["event_id"])] = {
            field: event[field]
            for field in allowed_fields
            if field in event
        }

    groups = correlation["groups"]
    group_for_event = {
        event_id: index
        for index, group in enumerate(groups)
        for event_id in group
    }
    links_by_group: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for link in correlation["links"]:
        group_index = group_for_event.get(link["event_ids"][0])
        if group_index is not None:
            links_by_group[group_index].append(link)

    group_details = []
    for index, event_ids in enumerate(groups):
        group_events = sorted(
            (event_index[event_id] for event_id in event_ids),
            key=lambda event: event["timestamp"],
        )
        links = links_by_group[index]
        duplicates: dict[str, list[str]] = defaultdict(list)
        for event in group_events:
            fingerprint = str(
                event.get("alert_fingerprint") or event["event_id"]
            )
            duplicates[fingerprint].append(str(event["event_id"]))
        duplicate_signatures = [
            {
                "representative_event_id": event_ids_for_signature[0],
                "event_ids": event_ids_for_signature,
                "count": len(event_ids_for_signature),
            }
            for event_ids_for_signature in duplicates.values()
            if len(event_ids_for_signature) > 1
        ]
        explanation_parts = []
        seen_explanations = set()
        for link in links:
            explanation = str(link.get("explanation", "")).strip()
            if explanation and explanation not in seen_explanations:
                seen_explanations.add(explanation)
                explanation_parts.append(explanation)
        actual_link_count = correlation["group_link_counts"][index]
        links_truncated = correlation["group_links_truncated"][index]
        summary = (
            "Correlated from observed pairwise evidence: "
            + "; ".join(explanation_parts[:4])
            if explanation_parts
            else (
                "Correlation links were accepted, but edge-level evidence was omitted by the payload limit."
                if actual_link_count
                else "No accepted correlation links; retained as an independent alert group."
            )
        )
        priority = _priority_group(
            group_events,
            links,
            priority_weights,
            correlation["group_link_summaries"][index],
        )
        stored_link_count = len(links)
        if links_truncated:
            if explanation_parts:
                summary += (
                    f" {actual_link_count - stored_link_count} accepted link(s) "
                    "were omitted from the detail payload limit."
                )
        group_details.append({
            "group_id": f"group-{index + 1:04d}",
            "event_ids": list(event_ids),
            "event_count": len(event_ids),
            "duplicate_alert_count": sum(
                item["count"] - 1 for item in duplicate_signatures
            ),
            "duplicate_signatures": duplicate_signatures,
            "link_count": actual_link_count,
            "links_truncated": links_truncated,
            "correlation_score": correlation["group_link_summaries"][index]["mean_score"],
            "relationship_link_count": correlation["group_link_summaries"][index]["relationship_link_count"],
            "sequence_link_count": correlation["group_link_summaries"][index]["sequence_link_count"],
            "explanation": summary,
            "links": links,
            **priority,
        })
    group_details.sort(
        key=lambda group: (
            -float(group["priority_score"]),
            -float(group["correlation_score"]),
            group["group_id"],
        )
    )
    return {
        "event_index": event_index,
        "groups": group_details,
        "link_count": correlation["link_count"],
        "links_truncated": correlation["links_truncated"],
    }


def run_soc_experiment(
    *,
    event_volume: int = 300,
    noise_level: float = 0.2,
    scenario: str = "mixed",
    severity: str = "mixed",
    seed: int = 42,
    repeats: int = 5,
    window_minutes: int = 15,
    similarity_threshold: float = 0.5,
    identity_weights: Mapping[str, float] | None = None,
    correlation_weights: Mapping[str, float] | None = None,
    priority_weights: Mapping[str, float] | None = None,
    duplicate_rate: float = 0.05,
    incident_match_threshold: float = 0.5,
    include_investigation_details: bool = True,
) -> dict[str, Any]:
    experiment_started_at = datetime.now(timezone.utc).isoformat()
    _validate_configuration(
        event_volume,
        noise_level,
        scenario,
        severity,
        seed,
        repeats,
        window_minutes,
        similarity_threshold,
        identity_weights,
        correlation_weights,
        priority_weights,
        duplicate_rate,
        incident_match_threshold,
    )
    effective_weights = _effective_correlation_weights(
        identity_weights,
        correlation_weights,
    )
    effective_priority_weights = {
        **DEFAULT_PRIORITY_WEIGHTS,
        **dict(priority_weights or {}),
    }
    configuration = {
        "event_volume": event_volume,
        "noise_level": float(noise_level),
        "scenario": scenario,
        "severity": severity,
        "seed": seed,
        "repeats": repeats,
        "window_minutes": window_minutes,
        "similarity_threshold": float(similarity_threshold),
        "correlation_weights": effective_weights,
        "identity_weights": (
            {
                **DEFAULT_IDENTITY_WEIGHTS,
                **dict(identity_weights),
            }
            if identity_weights is not None
            else None
        ),
        "priority_weights": effective_priority_weights,
        "duplicate_rate": float(duplicate_rate),
        "incident_match_threshold": float(incident_match_threshold),
    }
    results_by_algorithm: dict[str, list[dict[str, Any]]] = {
        algorithm: [] for algorithm in ALGORITHMS
    }
    run_seeds: list[int] = []
    dataset_fingerprints: list[str] = []
    investigation_details: dict[str, Any] | None = None

    for repetition in range(repeats):
        run_seed = seed + repetition
        if run_seed > 2_147_483_647:
            raise ValueError("seed plus repeats exceeds 2147483647")
        run_seeds.append(run_seed)
        events = generate_dataset(
            seed=run_seed,
            event_volume=event_volume,
            noise_level=noise_level,
            scenario=scenario,
            severity=severity,
            duplicate_rate=duplicate_rate,
        )
        dataset_fingerprints.append(_fingerprint_dataset(events))
        if repetition == 0:
            first_run_correlations: dict[str, Any] = {}

        for algorithm in ALGORITHMS:
            started = perf_counter()
            groups = correlate(
                events,
                method=algorithm,
                window_minutes=window_minutes,
                similarity_threshold=similarity_threshold,
                correlation_weights=effective_weights,
            )
            processing_time_ms = (perf_counter() - started) * 1000
            results_by_algorithm[algorithm].append(
                evaluate(
                    events,
                    groups,
                    processing_time_ms,
                    incident_match_threshold,
                )
            )
            if repetition == 0 and include_investigation_details:
                details = correlate_with_explanations(
                    events,
                    method=algorithm,
                    window_minutes=window_minutes,
                    similarity_threshold=similarity_threshold,
                    correlation_weights=effective_weights,
                )
                if details["groups"] != groups:
                    raise RuntimeError(
                        f"Explained correlation diverged for {algorithm}"
                    )
                first_run_correlations[algorithm] = _build_investigation_details(
                    events,
                    details,
                    effective_priority_weights,
                )
        if repetition == 0 and include_investigation_details:
            investigation_details = {
                "event_index": first_run_correlations["independent"]["event_index"],
                "algorithms": {
                    algorithm: {
                        "groups": details["groups"],
                        "link_count": details["link_count"],
                        "links_truncated": details["links_truncated"],
                    }
                    for algorithm, details in first_run_correlations.items()
                },
            }

    algorithm_summaries: dict[str, dict[str, Any]] = {}
    for algorithm, runs in results_by_algorithm.items():
        means = {
            key: _mean([float(run[key]) for run in runs])
            for key in runs[0]
            if isinstance(runs[0][key], (int, float))
            and not isinstance(runs[0][key], bool)
        }
        algorithm_summaries[algorithm] = {
            "mean_metrics": means,
            "confidence_intervals": {
                metric: bootstrap_ci(
                    [float(run[metric]) for run in runs],
                    iterations=2000,
                    seed=seed + ALGORITHMS.index(algorithm),
                )
                for metric in RESEARCH_METRICS
            },
            "runs": runs,
        }

    paired_comparisons = []
    for first, second in itertools.combinations(ALGORITHMS, 2):
        for metric in RESEARCH_METRICS:
            paired_comparisons.append({
                "algorithm_a": first,
                "algorithm_b": second,
                "metric": metric,
                **paired_comparison(
                    [
                        float(run[metric])
                        for run in results_by_algorithm[first]
                    ],
                    [
                        float(run[metric])
                        for run in results_by_algorithm[second]
                    ],
                    iterations=2000,
                    seed=seed + RESEARCH_METRICS.index(metric),
                ),
            })

    identity = {
        **configuration,
        "engine_version": VERSION,
        "algorithm_versions": ALGORITHM_VERSIONS,
        "dataset_fingerprints": dataset_fingerprints,
    }
    run_id = hashlib.sha256(
        json.dumps(identity, sort_keys=True).encode("utf-8")
    ).hexdigest()[:20]

    return {
        "experiment": "soc_alert_correlation",
        "title": "SOC Alert Correlation and Alert Fatigue Reduction",
        "simulation": "synthetic",
        "run_id": run_id,
        "configuration": configuration,
        "algorithm_versions": ALGORITHM_VERSIONS,
        "run_seeds": run_seeds,
        "dataset_fingerprints": dataset_fingerprints,
        "experiment_status": "completed",
        "started_at": experiment_started_at,
        "completed_at": datetime.now(timezone.utc).isoformat(),
        "comparison_table": [
            {
                "algorithm": algorithm,
                **summary["mean_metrics"],
                "confidence_intervals": summary["confidence_intervals"],
            }
            for algorithm, summary in algorithm_summaries.items()
        ],
        "algorithms": algorithm_summaries,
        "incident_details": investigation_details,
        "paired_comparisons": paired_comparisons,
        "limitations": [
            "All events and incident labels are synthetic; results do not establish production SOC performance.",
            "Pairwise scores evaluate event grouping, while incident detection requires at least two same-incident events in one predicted group.",
            "Processing time is measured locally and varies with hardware and system load.",
            "Bootstrap intervals and permutation tests describe these repeated synthetic runs and do not correct for multiple comparisons.",
            "Scenarios simplify telemetry and do not model vendor-specific alert semantics.",
        ],
    }


def run_robustness_sweep(
    *,
    seed: int = 42,
    repeats: int = 3,
    severity: str = "mixed",
    event_volumes: list[int] | None = None,
    noise_levels: list[float] | None = None,
    scenarios: list[str] | None = None,
    windows: list[int] | None = None,
    similarity_thresholds: list[float] | None = None,
    duplicate_rate: float = 0.05,
    incident_match_threshold: float = 0.5,
    correlation_weights: Mapping[str, float] | None = None,
    priority_weights: Mapping[str, float] | None = None,
) -> dict[str, Any]:
    if event_volumes is None:
        event_volumes = [100, 300]
    if noise_levels is None:
        noise_levels = [0.1, 0.4]
    if scenarios is None:
        scenarios = ["mixed", "credential_compromise"]
    if windows is None:
        windows = [5, 15]
    if similarity_thresholds is None:
        similarity_thresholds = [0.4, 0.6]

    axes = (
        ("event_volumes", event_volumes),
        ("noise_levels", noise_levels),
        ("scenarios", scenarios),
        ("windows", windows),
        ("similarity_thresholds", similarity_thresholds),
    )
    for name, values in axes:
        if not values:
            raise ValueError(f"{name} must not be empty")
        if len(values) != len(set(values)):
            raise ValueError(f"{name} must not contain duplicates")
    total_points = math.prod(len(values) for _, values in axes)
    if total_points > 50:
        raise ValueError(
            "Robustness sweep is limited to 50 parameter combinations"
        )
    estimated_events = total_points * max(event_volumes) * repeats
    if estimated_events > 500_000:
        raise ValueError(
            "Robustness sweep exceeds the 500,000-event processing budget"
        )

    results = []
    for volume, noise, scenario, window, threshold in itertools.product(
        event_volumes,
        noise_levels,
        scenarios,
        windows,
        similarity_thresholds,
    ):
        experiment = run_soc_experiment(
            event_volume=volume,
            noise_level=noise,
            scenario=scenario,
            severity=severity,
            seed=seed,
            repeats=repeats,
            window_minutes=window,
            similarity_threshold=threshold,
            duplicate_rate=duplicate_rate,
            incident_match_threshold=incident_match_threshold,
            correlation_weights=correlation_weights,
            priority_weights=priority_weights,
            include_investigation_details=False,
        )
        results.append({
            "configuration": {
                "event_volume": volume,
                "noise_level": noise,
                "scenario": scenario,
                "window_minutes": window,
                "similarity_threshold": threshold,
                "duplicate_rate": duplicate_rate,
                "incident_match_threshold": incident_match_threshold,
                "correlation_weights": _effective_correlation_weights(
                    None,
                    correlation_weights,
                ),
            },
            "run_id": experiment["run_id"],
            "algorithms": {
                algorithm: {
                    **{
                        metric: experiment["algorithms"][algorithm]["mean_metrics"][metric]
                        for metric in RESEARCH_METRICS
                    },
                    **{
                        metric: experiment["algorithms"][algorithm]["mean_metrics"][metric]
                        for metric in ("total_alerts", "unique_alerts", "generated_cases")
                    },
                }
                for algorithm in ALGORITHMS
            },
        })

    configuration = {
        "seed": seed,
        "repeats": repeats,
        "severity": severity,
        "duplicate_rate": duplicate_rate,
        "incident_match_threshold": incident_match_threshold,
        "correlation_weights": _effective_correlation_weights(
            None,
            correlation_weights,
        ),
        "priority_weights": {
            **DEFAULT_PRIORITY_WEIGHTS,
            **dict(priority_weights or {}),
        },
        **{name: values for name, values in axes},
    }
    run_id = hashlib.sha256(
        json.dumps(
            {"configuration": configuration, "engine_version": VERSION},
            sort_keys=True,
        ).encode("utf-8")
    ).hexdigest()[:20]
    return {
        "experiment": "soc_alert_correlation_robustness",
        "title": "SOC Correlation Robustness and Sensitivity Sweep",
        "simulation": "synthetic",
        "run_id": run_id,
        "configuration": configuration,
        "algorithm_versions": ALGORITHM_VERSIONS,
        "parameter_combinations": total_points,
        "results": results,
        "limitations": [
            "Each sweep point uses the same base seed and repeats for paired reproducibility.",
            "Only the explicitly selected parameter grid is evaluated; conclusions do not generalize beyond it.",
            "Synthetic results are not a substitute for testing on authorized, representative SOC telemetry.",
        ],
    }


def build_research_report(experiment: Mapping[str, Any]) -> str:
    lines = [
        f"# {experiment.get('title', 'SOC Research Experiment')}",
        "",
        f"- Experiment ID: {experiment.get('experiment_id', 'not persisted')}",
        f"- Reproducible run ID: {experiment.get('run_id', 'not available')}",
        f"- Created at: {experiment.get('created_at', 'not available')}",
        f"- Data: {experiment.get('simulation', 'synthetic')}",
        "",
        "## Configuration",
        "",
        "```json",
        json.dumps(experiment.get("configuration", {}), indent=2, sort_keys=True),
        "```",
        "",
    ]

    if experiment.get("comparison_table"):
        lines.extend([
            "## Algorithm comparison",
            "",
            "| Algorithm | Incident P | Incident R | Incident F1 | Pairwise F1 | Pairwise FPR | Incident FP | Incident FN | Missed rate | Case reduction (%) | Duplicate reduction (%) | Processing time (ms) |",
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
        ])
        for row in experiment["comparison_table"]:
            lines.append(
                "| {algorithm} | {incident_precision:.4f} | {incident_recall:.4f} | "
                "{incident_f1:.4f} | {pairwise_f1:.4f} | {false_positive_rate:.4f} | "
                "{false_positive_incidents:.2f} | {false_negative_incidents:.2f} | "
                "{missed_incident_rate:.4f} | {alert_reduction_percentage:.2f} | "
                "{duplicate_alert_reduction_percentage:.2f} | {processing_time_ms:.3f} |".format(
                    **row
                )
            )
        lines.extend(["", "## Paired comparisons", ""])
        lines.extend([
            "| Algorithm A | Algorithm B | Metric | Mean difference (B - A) | 95% bootstrap CI | p-value | Cohen's dz |",
            "|---|---|---|---:|---:|---:|---:|",
        ])
        for comparison in experiment.get("paired_comparisons", []):
            interval = comparison["confidence_interval"]
            effect = comparison.get("cohens_dz")
            lines.append(
                "| {algorithm_a} | {algorithm_b} | {metric} | {mean_difference:.5f} | "
                "[{lower:.5f}, {upper:.5f}] | {p_value:.5f} | {effect} |".format(
                    **comparison,
                    lower=interval["lower"],
                    upper=interval["upper"],
                    effect=f"{effect:.4f}" if effect is not None else "undefined",
                )
            )
        details = experiment.get("incident_details", {})
        proposed_groups = details.get("algorithms", {}).get("proposed", {}).get("groups", [])
        if proposed_groups:
            lines.extend([
                "",
                "## Highest-priority proposed groups",
                "",
                "Priority values are synthetic heuristics, not probabilities or confirmed incidents.",
                "",
                "| Group | Priority | Score (0–100) | Events | Duplicate replays | Correlation score | Explanation |",
                "|---|---|---:|---:|---:|---:|---|",
            ])
            for group in proposed_groups[:5]:
                explanation = str(group.get("explanation", "")).replace("|", "\\|")
                lines.append(
                    f"| {group['group_id']} | {group['priority']} | "
                    f"{group['priority_score']:.2f} | {group['event_count']} | "
                    f"{group['duplicate_alert_count']} | "
                    f"{group['correlation_score']:.4f} | {explanation} |"
                )

    if experiment.get("results"):
        lines.extend([
            "",
            "## Robustness sweep results",
            "",
            f"Evaluated {experiment.get('parameter_combinations', len(experiment['results']))} parameter combinations.",
            "",
            "| Configuration | Algorithm | Incident F1 | Pairwise F1 | False-positive rate | Missed incident rate | Case reduction (%) |",
            "|---|---|---:|---:|---:|---:|",
        ])
        for point in experiment["results"]:
            configuration = json.dumps(point["configuration"], sort_keys=True)
            for algorithm, metrics in point["algorithms"].items():
                lines.append(
                    f"| `{configuration}` | {algorithm} | {metrics['incident_f1']:.4f} | "
                    f"{metrics['pairwise_f1']:.4f} | "
                    f"{metrics['false_positive_rate']:.4f} | "
                    f"{metrics['missed_incident_rate']:.4f} | "
                    f"{metrics['alert_reduction_percentage']:.2f} |"
                )

    lines.extend(["", "## Limitations", ""])
    lines.extend(
        f"- {item}" for item in experiment.get("limitations", [])
    )
    return "\n".join(lines) + "\n"
