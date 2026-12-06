from __future__ import annotations

import pytest

from backend.research_correlation import (
    CORRELATION_FIELDS,
    correlate,
    correlate_with_explanations,
)
from backend.research_data_generator import generate_dataset
from backend.research_metrics import evaluate
from backend.research_soc import run_robustness_sweep, run_soc_experiment
from backend.research_statistics import paired_comparison


def _event(event_id, timestamp, incident, host, user, indicator):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "incident_id": incident,
        "host": host,
        "user": user,
        "indicator": indicator,
    }


def test_generator_supports_exact_volume_scenario_and_severity():
    events = generate_dataset(
        event_volume=100,
        noise_level=0.25,
        seed=7,
        scenario="data_exfiltration",
        severity="high",
    )

    assert len(events) == 100
    assert all(event["scenario"] == "data_exfiltration" for event in events)
    assert {event["severity"] for event in events} == {"high"}
    assert sum(event["is_noise"] for event in events) == 25
    assert all(event["incident_id"] is None for event in events if event["is_noise"])
    assert generate_dataset(
        event_volume=100,
        noise_level=0.25,
        seed=7,
        scenario="data_exfiltration",
        severity="high",
    ) == events


def test_generator_creates_reproducible_duplicates_without_losing_volume():
    events = generate_dataset(
        event_volume=40,
        noise_level=0.1,
        duplicate_rate=0.2,
        seed=17,
    )

    duplicates = [event for event in events if event["is_duplicate"]]
    by_id = {event["event_id"]: event for event in events}
    assert len(events) == 40
    assert len(duplicates) == 7
    assert all(
        event["alert_fingerprint"]
        == by_id[event["duplicate_of"]]["alert_fingerprint"]
        for event in duplicates
    )
    assert all(
        event["incident_id"] == by_id[event["duplicate_of"]]["incident_id"]
        for event in duplicates
    )
    independent_metrics = evaluate(
        events,
        correlate(events, method="independent"),
    )
    proposed_metrics = evaluate(
        events,
        correlate(events, method="proposed"),
    )
    assert independent_metrics["duplicate_alerts"] == 0
    assert proposed_metrics["duplicate_alerts"] == len(duplicates)
    assert proposed_metrics["unique_alerts"] < independent_metrics["unique_alerts"]


def test_correlation_algorithms_apply_distinct_rules_and_time_windows():
    events = [
        _event("A", "2026-01-01T10:00:00+00:00", "I1", "H1", "U1", "X1"),
        _event("B", "2026-01-01T10:02:00+00:00", "I1", "H1", "U2", "X2"),
        _event("C", "2026-01-01T10:20:00+00:00", "I2", "H1", "U1", "X3"),
    ]

    independent = correlate(events, method="independent")
    time_window = correlate(events, method="time_window", window_minutes=5)
    rule_based = correlate(events, method="rule_based", window_minutes=5)
    proposed = correlate(
        events,
        method="proposed",
        window_minutes=5,
        similarity_threshold=0.4,
    )

    assert independent == [["A"], ["B"], ["C"]]
    assert any(set(group) == {"A", "B"} for group in time_window)
    assert all(len(group) == 1 for group in rule_based)
    assert any(set(group) == {"A", "B"} for group in proposed)
    assert all("C" not in group or len(group) == 1 for group in proposed)


def test_explained_correlation_uses_configured_relationship_evidence_not_labels():
    events = [
        {
            **_event("A", "2026-01-01T10:00:00+00:00", "I1", "H1", "U1", "first"),
            "session_id": "session-7",
            "scenario": "phishing",
            "sequence_index": 0,
            "severity": "high",
        },
        {
            **_event("B", "2026-01-01T10:02:00+00:00", "I1", "H2", "U2", "second"),
            "session_id": "session-7",
            "scenario": "phishing",
            "sequence_index": 1,
            "severity": "critical",
        },
    ]
    weights = {field: 0.0 for field in CORRELATION_FIELDS}
    weights["relationship"] = 1.0

    first = correlate_with_explanations(
        events,
        method="proposed",
        correlation_weights=weights,
    )
    relabeled = [
        {**event, "incident_id": f"unrelated-{index}"}
        for index, event in enumerate(events)
    ]
    second = correlate_with_explanations(
        relabeled,
        method="proposed",
        correlation_weights=weights,
    )

    assert first["groups"] == [["A", "B"]]
    assert first["groups"] == second["groups"]
    link = first["links"][0]
    assert link["factors"]["relationship"]["evidence"] == "shared session_id session-7"
    assert link["contributions"]["relationship"] == 1.0


def test_proposed_similarity_factors_include_severity_indicator_and_duplicates():
    weights = {field: 0.0 for field in CORRELATION_FIELDS}
    weights["severity"] = 1.0
    severity_events = [
        {
            **_event("S1", "2026-01-01T10:00:00+00:00", "I1", "H1", "U1", "X1"),
            "event_type": "login",
            "severity": "high",
        },
        {
            **_event("S2", "2026-01-01T10:01:00+00:00", "I1", "H2", "U2", "X2"),
            "event_type": "login",
            "severity": "critical",
        },
    ]
    severity_result = correlate_with_explanations(
        severity_events,
        similarity_threshold=0.7,
        correlation_weights=weights,
    )
    assert severity_result["groups"] == [["S1", "S2"]]
    assert severity_result["links"][0]["factors"]["severity"]["value"] == 0.75

    weights = {field: 0.0 for field in CORRELATION_FIELDS}
    weights["indicator"] = 1.0
    indicator_events = [
        {
            **_event("I1", "2026-01-01T10:00:00+00:00", None, "H1", "U1", "alpha.example.com"),
            "event_type": "one",
        },
        {
            **_event("I2", "2026-01-01T10:01:00+00:00", None, "H2", "U2", "alpha.example.net"),
            "event_type": "two",
        },
    ]
    indicator_result = correlate_with_explanations(
        indicator_events,
        similarity_threshold=0.5,
        correlation_weights=weights,
    )
    assert indicator_result["groups"] == [["I1", "I2"]]
    assert indicator_result["links"][0]["factors"]["indicator"]["value"] == 0.5

    weights = {field: 0.0 for field in CORRELATION_FIELDS}
    weights["frequency"] = 1.0
    duplicate_events = [
        {
            **_event("D1", "2026-01-01T10:00:00+00:00", None, "H1", "U1", "X1"),
            "alert_fingerprint": "same-alert",
        },
        {
            **_event("D2", "2026-01-01T10:01:00+00:00", None, "H2", "U2", "X2"),
            "alert_fingerprint": "same-alert",
        },
    ]
    duplicate_result = correlate_with_explanations(
        duplicate_events,
        correlation_weights=weights,
    )
    assert duplicate_result["groups"] == [["D1", "D2"]]
    assert "repeated alert fingerprint" in duplicate_result["links"][0]["factors"]["frequency"]["evidence"]


def test_evaluation_reports_noise_false_positives_and_missed_incidents():
    events = [
        _event("A", "2026-01-01T10:00:00+00:00", "I1", "H1", "U1", "X1"),
        _event("B", "2026-01-01T10:02:00+00:00", "I1", "H1", "U1", "X1"),
        _event("C", "2026-01-01T10:03:00+00:00", "I2", "H2", "U2", "X2"),
        _event("N", "2026-01-01T10:04:00+00:00", None, "H1", "U1", "N"),
    ]

    metrics = evaluate(events, [["A", "B", "N"], ["C"]], 2.5)

    assert metrics["precision"] == 1 / 3
    assert metrics["recall"] == 1.0
    assert metrics["false_positive_rate"] == 2 / 5
    assert metrics["missed_incident_rate"] == 0.5
    assert metrics["alert_reduction_percentage"] == 50.0
    assert metrics["processing_time_ms"] == 2.5


def test_incident_metrics_match_groups_one_to_one():
    events = [
        _event("A", "2026-01-01T10:00:00+00:00", "I1", "H1", "U1", "X1"),
        _event("B", "2026-01-01T10:01:00+00:00", "I1", "H1", "U1", "X1"),
        _event("C", "2026-01-01T10:02:00+00:00", "I1", "H1", "U1", "X1"),
        _event("D", "2026-01-01T10:03:00+00:00", "I1", "H1", "U1", "X1"),
        _event("E", "2026-01-01T10:04:00+00:00", "I2", "H2", "U2", "X2"),
        _event("F", "2026-01-01T10:05:00+00:00", "I2", "H2", "U2", "X2"),
    ]

    metrics = evaluate(events, [["A", "B"], ["C", "D"], ["E", "F"]])

    assert metrics["incident_precision"] == 2 / 3
    assert metrics["incident_recall"] == 1.0
    assert metrics["incident_f1"] == 0.8
    assert metrics["false_positive_incidents"] == 1
    assert metrics["false_negative_incidents"] == 0


def test_experiment_is_reproducible_except_for_measured_runtime():
    first = run_soc_experiment(
        event_volume=40,
        noise_level=0.25,
        seed=19,
        repeats=2,
    )
    second = run_soc_experiment(
        event_volume=40,
        noise_level=0.25,
        seed=19,
        repeats=2,
    )

    assert first["run_id"] == second["run_id"]
    assert first["dataset_fingerprints"] == second["dataset_fingerprints"]
    assert first["run_seeds"] == [19, 20]
    assert first["incident_details"]["algorithms"]["proposed"]["groups"]
    for event in first["incident_details"]["event_index"].values():
        assert "incident_id" not in event
    for algorithm in first["algorithms"]:
        first_runs = first["algorithms"][algorithm]["runs"]
        second_runs = second["algorithms"][algorithm]["runs"]
        for first_metrics, second_metrics in zip(first_runs, second_runs):
            assert {
                key: value
                for key, value in first_metrics.items()
                if key != "processing_time_ms"
            } == {
                key: value
                for key, value in second_metrics.items()
                if key != "processing_time_ms"
            }
    assert len(first["paired_comparisons"]) == 6 * 13


def test_paired_statistics_include_ci_effect_and_significance():
    result = paired_comparison(
        [0.1, 0.2, 0.3, 0.4],
        [0.2, 0.3, 0.4, 0.5],
    )

    assert result["mean_difference"] == 0.1
    assert result["p_value"] == 0.125
    assert result["cohens_dz"] is None
    assert abs(result["confidence_interval"]["lower"] - 0.1) < 1e-12
    assert abs(result["confidence_interval"]["upper"] - 0.1) < 1e-12


def test_robustness_sweep_validates_grid_and_reports_results():
    result = run_robustness_sweep(
        seed=4,
        repeats=1,
        event_volumes=[20],
        noise_levels=[0.1],
        scenarios=["phishing"],
        windows=[5],
        similarity_thresholds=[0.5],
    )

    assert result["parameter_combinations"] == 1
    assert len(result["results"]) == 1
    assert set(result["results"][0]["algorithms"]) == {
        "independent",
        "time_window",
        "rule_based",
        "proposed",
    }


def test_robustness_sweep_rejects_excessive_processing_budget():
    with pytest.raises(ValueError, match="processing budget"):
        run_robustness_sweep(
            repeats=30,
            event_volumes=[1000, 2000],
            noise_levels=[0.1, 0.2, 0.3, 0.4, 0.5],
            scenarios=[
                "mixed",
                "phishing",
                "credential_compromise",
                "lateral_movement",
                "data_exfiltration",
            ],
            windows=[5],
            similarity_thresholds=[0.5],
        )
