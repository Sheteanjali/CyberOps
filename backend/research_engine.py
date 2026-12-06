"""CyberLab AI reproducible defensive research experiments.

Standard library only.
Synthetic data only; no shell, network, real malware or user data.

Research extension:
- Paired baseline/trial experiments
- Incident-level SOC correlation evaluation
- Pairwise bootstrap confidence intervals
- Ablation and parameter experiments
- Reproducible run identifiers
"""

from __future__ import annotations

import hashlib
import json
import random
import statistics
from datetime import datetime, timezone
from typing import Any

VERSION = "2.0.0"

EXPERIMENTS = {
    "phishing": {
        "title": "Phishing detector threshold optimization",
        "parameters": {"threshold": [0.1, 0.9]},
        "metric": "f1",
    },
    "soc": {
        "title": "SOC event correlation and alert fatigue",
        "parameters": {"window": [1, 12], "min_signals": [1, 4]},
        "metric": "pairwise_f1",
    },
    "ransomware": {
        "title": "Network propagation and containment",
        "parameters": {
            "detection_delay": [0, 12],
            "isolation_capacity": [0, 8],
        },
        "metric": "infection_reduction",
    },
    "dlp": {
        "title": "Sensitive data leakage policy evaluation",
        "parameters": {"threshold": [0.1, 0.9]},
        "metric": "leakage_prevention_rate",
    },
}


# ---------------------------------------------------------
# Catalog
# ---------------------------------------------------------

def catalog():
    return {
        "engine": "CyberLab AI Experimental Security Research Engine",
        "version": VERSION,
        "synthetic_data": True,
        "soc_alert_correlation": {
            "algorithms": [
                "independent",
                "time_window",
                "rule_based",
                "proposed",
            ],
            "endpoint": "/api/research/soc-correlation/run",
            "robustness_endpoint": "/api/research/soc-correlation/sweep",
            "data_source": "synthetic",
        },
        "experiments": [
            {"id": key, **value}
            for key, value in EXPERIMENTS.items()
        ],
    }


# ---------------------------------------------------------
# Dataset
# ---------------------------------------------------------

def _dataset(seed: int, n: int):
    """Generate a reproducible synthetic classification dataset."""

    rng = random.Random(seed)
    rows = []

    for i in range(n):
        malicious = rng.random() < 0.38

        signals = [
            min(
                1.0,
                max(
                    0.0,
                    rng.gauss(
                        (.68 if malicious else .30)
                        + rng.uniform(-.09, .09),
                        .21,
                    ),
                ),
            )
            for _ in range(4)
        ]

        # Synthetic campaign membership.
        # Campaign identity is ground truth only and is never
        # used as a feature by the SOC correlation algorithm.
        incident = (
            f"INC-{i // 4:04d}"
            if malicious and i % 4 != 3
            else None
        )

        host = (
            f"HOST-{i // 4:04d}"
            if incident is not None
            else f"HOST-N-{i:04d}"
        )

        rows.append({
            "id": f"S{i:04d}",
            "label": malicious,
            "signals": signals,
            "time": i // 4,
            "incident": incident,
            "host": host,
        })

    return rows


# ---------------------------------------------------------
# Validation
# ---------------------------------------------------------

def _validate(experiment, parameters):
    if experiment not in EXPERIMENTS:
        raise ValueError("Unknown experiment")

    if not isinstance(parameters, dict):
        raise ValueError("Parameters must be an object")

    allowed = EXPERIMENTS[experiment]["parameters"]
    out = {}

    for key, value in parameters.items():
        if key not in allowed:
            raise ValueError(f"Unknown parameter: {key}")

        if isinstance(value, bool) or not isinstance(
            value, (int, float)
        ):
            raise ValueError(
                f"Numeric parameter required: {key}"
            )

        low, high = allowed[key]

        if not low <= value <= high:
            raise ValueError(
                f"{key} must be between {low} and {high}"
            )

        out[key] = float(value)

    return out


# ---------------------------------------------------------
# Classification metrics
# ---------------------------------------------------------

def _confusion(labels, predicted):
    tp = sum(y and p for y, p in zip(labels, predicted))
    fp = sum(not y and p for y, p in zip(labels, predicted))
    fn = sum(y and not p for y, p in zip(labels, predicted))
    tn = sum(not y and not p for y, p in zip(labels, predicted))

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(
            fp / (fp + tn), 4
        ) if fp + tn else 0.0,
    }


# ---------------------------------------------------------
# SOC correlation
# ---------------------------------------------------------

def _soc_evaluation(rows, params):
    """
    Incident-level evaluation of synthetic alert correlation.

    Ground truth:
        Synthetic incident membership.

    Prediction:
        Alerts are selected based on signals and grouped
        using host/time-window correlation.

    Ground-truth IDs are NOT correlation features.
    """

    window = int(params.get("window", 5))
    minimum = int(params.get("min_signals", 2))

    # Event alert generation
    active_alerts = []

    for row in rows:
        count = sum(
            signal >= 0.58
            for signal in row["signals"]
        )

        if count >= minimum:
            active_alerts.append({
                **row,
                "signal_count": count,
            })

    # Predicted grouping using host + time window.
    # Do not use incident labels for predicted grouping.
    groups = []

    for alert in active_alerts:
        placed = False

        for group in groups:
            first = group[0]

            if (
                alert["host"] == first["host"]
                and abs(alert["time"] - first["time"])
                <= window
            ):
                group.append(alert)
                placed = True
                break

        if not placed:
            groups.append([alert])

    # Ground truth pairs: same incident.
    truth_pairs = set()

    for i in range(len(rows)):
        a = rows[i]

        if a["incident"] is None:
            continue

        for j in range(i + 1, len(rows)):
            b = rows[j]

            if a["incident"] == b["incident"]:
                truth_pairs.add((a["id"], b["id"]))

    # Predicted pairs: events grouped together.
    predicted_pairs = set()

    for group in groups:
        ids = sorted({
            alert["id"]
            for alert in group
        })

        for i in range(len(ids)):
            for j in range(i + 1, len(ids)):
                predicted_pairs.add(
                    (ids[i], ids[j])
                )

    tp = len(truth_pairs & predicted_pairs)
    fp = len(predicted_pairs - truth_pairs)
    fn = len(truth_pairs - predicted_pairs)

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0

    f1 = (
        2 * precision * recall / (precision + recall)
        if precision + recall
        else 0.0
    )

    true_incidents = {
        row["incident"]
        for row in rows
        if row["incident"] is not None
    }

    detected_incidents = set()

    event_to_incident = {
        row["id"]: row["incident"]
        for row in rows
    }

    for group in groups:
        for alert in group:
            incident_id = event_to_incident[alert["id"]]

            if incident_id is not None:
                detected_incidents.add(incident_id)

    total_incidents = len(true_incidents)

    incident_detection_rate = (
        len(detected_incidents & true_incidents)
        / total_incidents
        if total_incidents
        else 0.0
    )

    raw_alerts = sum(
        sum(signal >= 0.58 for signal in row["signals"])
        for row in rows
    )

    correlated_cases = len(groups)

    alert_reduction_rate = (
        1 - correlated_cases / raw_alerts
        if raw_alerts
        else 0.0
    )

    return {
        "pairwise_tp": tp,
        "pairwise_fp": fp,
        "pairwise_fn": fn,
        "pairwise_precision": round(precision, 4),
        "pairwise_recall": round(recall, 4),
        "pairwise_f1": round(f1, 4),
        "true_incidents": total_incidents,
        "detected_incidents": len(
            detected_incidents & true_incidents
        ),
        "missed_incidents": (
            total_incidents
            - len(detected_incidents & true_incidents)
        ),
        "incident_detection_rate": round(
            incident_detection_rate, 4
        ),
        "raw_alerts": raw_alerts,
        "correlated_cases": correlated_cases,
        "alert_reduction_rate": round(
            alert_reduction_rate, 4
        ),
        "correlation_groups": [
            [alert["id"] for alert in group]
            for group in groups
        ],
    }


# ---------------------------------------------------------
# Other experiments
# ---------------------------------------------------------

def _classification(experiment, seed, n, params):
    rows = _dataset(seed, n)
    labels = [row["label"] for row in rows]

    if experiment == "phishing":
        scores = [
            .35 * row["signals"][0]
            + .30 * row["signals"][1]
            + .20 * row["signals"][2]
            + .15 * row["signals"][3]
            for row in rows
        ]

        predictions = [
            score >= params.get("threshold", .5)
            for score in scores
        ]

    elif experiment == "dlp":
        scores = [
            .50 * row["signals"][0]
            + .35 * row["signals"][2]
            + .15 * row["signals"][3]
            for row in rows
        ]

        predictions = [
            score >= params.get("threshold", .5)
            for score in scores
        ]

    else:
        return _soc_evaluation(rows, params)

    result = _confusion(labels, predictions)

    if experiment == "dlp":
        result["leakage_prevention_rate"] = result["recall"]
        result["false_block_rate"] = result["false_positive_rate"]

    return result


# ---------------------------------------------------------
# Ransomware simulation
# ---------------------------------------------------------

def _ransomware(seed, n, params):
    rng = random.Random(seed)

    nodes = max(10, min(n, 150))
    graph = {i: set() for i in range(nodes)}

    for i in range(nodes):
        for j in range(i + 1, nodes):
            if rng.random() < .055:
                graph[i].add(j)
                graph[j].add(i)

    infected = {0}
    isolated = set()

    timeline = [{
        "tick": 0,
        "infected": 1,
        "isolated": 0,
    }]

    delay = int(params.get("detection_delay", 4))
    capacity = int(params.get("isolation_capacity", 2))

    for tick in range(1, 19):
        if tick > delay and capacity:
            candidates = sorted(infected - isolated)

            for host in candidates[:capacity]:
                isolated.add(host)

        new = set()

        for host in sorted(infected - isolated):
            neighbors = graph[host] - infected - isolated

            for neighbor in sorted(neighbors):
                if rng.random() < .065:
                    new.add(neighbor)

        infected.update(new)

        timeline.append({
            "tick": tick,
            "infected": len(infected),
            "isolated": len(isolated),
        })

    return {
        "infected_hosts": len(infected),
        "total_hosts": nodes,
        "infection_rate": round(len(infected) / nodes, 4),
        "isolated_hosts": len(isolated),
        "timeline": timeline,
    }


# ---------------------------------------------------------
# Experiment dispatcher
# ---------------------------------------------------------

def _run(experiment, seed, n, params):
    if experiment == "ransomware":
        return _ransomware(seed, n, params)

    return _classification(
        experiment,
        seed,
        n,
        params,
    )


# ---------------------------------------------------------
# Bootstrap statistics
# ---------------------------------------------------------

def _bootstrap_ci(
    values,
    confidence=0.95,
    iterations=2000,
    seed=42,
):
    values = list(values)

    if not values:
        return {
            "mean": 0.0,
            "lower": 0.0,
            "upper": 0.0,
        }

    if not 0 < confidence < 1:
        raise ValueError(
            "confidence must be between 0 and 1"
        )

    rng = random.Random(seed)
    means = []

    for _ in range(iterations):
        sample = [
            rng.choice(values)
            for _ in range(len(values))
        ]

        means.append(statistics.mean(sample))

    means.sort()

    tail = (1 - confidence) / 2

    lower = means[
        min(int(tail * iterations), iterations - 1)
    ]

    upper = means[
        min(int((1 - tail) * iterations), iterations - 1)
    ]

    return {
        "mean": round(statistics.mean(values), 4),
        "lower": round(lower, 4),
        "upper": round(upper, 4),
        "confidence": confidence,
        "iterations": iterations,
    }


# ---------------------------------------------------------
# Main experiment
# ---------------------------------------------------------

def run(
    experiment: str,
    seed: int = 42,
    samples: int = 120,
    parameters: dict[str, Any] | None = None,
    repeats: int = 5,
):
    if isinstance(seed, bool) or not isinstance(seed, int):
        raise ValueError("seed must be integer")

    if (
        isinstance(samples, bool)
        or not isinstance(samples, int)
        or not 20 <= samples <= 500
    ):
        raise ValueError("samples must be 20..500")

    if (
        isinstance(repeats, bool)
        or not isinstance(repeats, int)
        or not 1 <= repeats <= 30
    ):
        raise ValueError("repeats must be 1..30")

    params = _validate(
        experiment,
        parameters or {},
    )

    baseline = {
        "phishing": {"threshold": .5},
        "soc": {"window": 5, "min_signals": 2},
        "ransomware": {
            "detection_delay": 4,
            "isolation_capacity": 2,
        },
        "dlp": {"threshold": .5},
    }[experiment]

    trial_params = {
        **baseline,
        **params,
    }

    baseline_runs = []
    trial_runs = []

    for k in range(repeats):
        # Paired run with same seed.
        run_seed = seed + k

        baseline_runs.append(
            _run(
                experiment,
                run_seed,
                samples,
                baseline,
            )
        )

        trial_runs.append(
            _run(
                experiment,
                run_seed,
                samples,
                trial_params,
            )
        )

    key = (
        "infected_hosts"
        if experiment == "ransomware"
        else EXPERIMENTS[experiment]["metric"]
    )

    baseline_values = [
        float(result[key])
        for result in baseline_runs
    ]

    trial_values = [
        float(result[key])
        for result in trial_runs
    ]

    if experiment == "ransomware":
        improvement_values = [
            b - t
            for b, t in zip(
                baseline_values,
                trial_values,
            )
        ]
    else:
        improvement_values = [
            t - b
            for b, t in zip(
                baseline_values,
                trial_values,
            )
        ]

    improvement = statistics.mean(
        improvement_values
    )

    ci = _bootstrap_ci(
        improvement_values,
        seed=seed,
    )

    configuration = {
        "experiment": experiment,
        "seed": seed,
        "samples": samples,
        "repeats": repeats,
        "baseline": baseline,
        "trial": trial_params,
        "engine": VERSION,
    }

    run_id = hashlib.sha256(
        json.dumps(
            configuration,
            sort_keys=True,
        ).encode()
    ).hexdigest()[:16]

    return {
        "experiment": experiment,
        "title": EXPERIMENTS[experiment]["title"],
        "simulation": "synthetic",
        "configuration": configuration,
        "run_id": run_id,
        "metric": key,
        "baseline_mean": round(
            statistics.mean(baseline_values), 4
        ),
        "trial_mean": round(
            statistics.mean(trial_values), 4
        ),
        "improvement": round(improvement, 4),
        "improvement_ci95": ci,
        "baseline_runs": baseline_runs,
        "trial_runs": trial_runs,
        "limitations": [
            "Synthetic data only; results do not establish real-world performance.",
            "Bootstrap interval is descriptive and does not establish statistical significance.",
            "Scenarios use simplified stochastic models.",
            "SOC grouping evaluation uses pairwise event relationships.",
            "SOC incident detection rate does not prove complete incident reconstruction.",
        ],
    }


# ---------------------------------------------------------
# Ablation
# ---------------------------------------------------------

def ablation(
    experiment: str,
    seed: int = 42,
    samples: int = 120,
    repeats: int = 5,
):
    if experiment not in EXPERIMENTS:
        raise ValueError("Unknown experiment")

    if experiment in ("phishing", "dlp"):
        variants = [
            {"threshold": x}
            for x in (.3, .4, .5, .6, .7)
        ]

    elif experiment == "soc":
        variants = [
            {"window": w, "min_signals": m}
            for w, m in [
                (1, 2),
                (3, 2),
                (5, 2),
                (5, 3),
                (8, 3),
            ]
        ]

    else:
        variants = [
            {
                "detection_delay": d,
                "isolation_capacity": c,
            }
            for d, c in [
                (0, 2),
                (2, 2),
                (4, 2),
                (8, 2),
                (4, 0),
                (4, 4),
            ]
        ]

    results = []

    for parameters in variants:
        result = run(
            experiment,
            seed,
            samples,
            parameters,
            repeats,
        )

        results.append({
            "parameters": parameters,
            "baseline_mean": result["baseline_mean"],
            "trial_mean": result["trial_mean"],
            "improvement": result["improvement"],
            "improvement_ci95": result["improvement_ci95"],
            "run_id": result["run_id"],
        })

    return {
        "experiment": experiment,
        "seed": seed,
        "samples": samples,
        "repeats": repeats,
        "metric": EXPERIMENTS[experiment]["metric"],
        "results": results,
        "simulation": "synthetic",
    }


# ---------------------------------------------------------
# Parameter optimization
# ---------------------------------------------------------

def optimize_soc(
    seed: int = 42,
    samples: int = 120,
    repeats: int = 5,
):
    """
    Grid-searches the SOC correlation parameters.

    Objective:
        Balance pairwise F1 and alert reduction.

    This is an explicit weighted research objective,
    not a validated universal metric.
    """

    candidates = []

    for window in (1, 3, 5, 8, 10, 12):
        for minimum in (1, 2, 3, 4):
            result = run(
                "soc",
                seed,
                samples,
                {
                    "window": window,
                    "min_signals": minimum,
                },
                repeats,
            )

            f1 = statistics.mean(
                item["pairwise_f1"]
                for item in result["trial_runs"]
            )

            reduction = statistics.mean(
                item["alert_reduction_rate"]
                for item in result["trial_runs"]
            )

            # Objective weights are configurable by researchers.
            score = .7 * f1 + .3 * reduction

            candidates.append({
                "parameters": result[
                    "configuration"
                ]["trial"],
                "pairwise_f1": round(f1, 4),
                "alert_reduction": round(
                    reduction, 4
                ),
                "score": round(score, 4),
                "run_id": result["run_id"],
            })

    candidates.sort(
        key=lambda item: item["score"],
        reverse=True,
    )

    return {
        "experiment": "soc",
        "objective": (
            "0.7 * pairwise_f1 + 0.3 * alert_reduction"
        ),
        "candidates": candidates,
        "best": candidates[0] if candidates else None,
        "simulation": "synthetic",
    }