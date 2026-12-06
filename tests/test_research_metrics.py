from backend.research_metrics import evaluate
from backend.research_correlation import correlate


def sample_events():
    return [
        {
            "event_id": "E1",
            "incident_id": "I1",
            "timestamp": "2026-01-01T10:00:00+00:00",
            "host": "WS-01",
            "user": "user1",
            "indicator": "x1",
        },
        {
            "event_id": "E2",
            "incident_id": "I1",
            "timestamp": "2026-01-01T10:05:00+00:00",
            "host": "WS-01",
            "user": "user1",
            "indicator": "x1",
        },
        {
            "event_id": "E3",
            "incident_id": "I2",
            "timestamp": "2026-01-01T11:00:00+00:00",
            "host": "WS-02",
            "user": "user2",
            "indicator": "x2",
        },
        {
            "event_id": "E4",
            "incident_id": "I2",
            "timestamp": "2026-01-01T11:05:00+00:00",
            "host": "WS-02",
            "user": "user2",
            "indicator": "x2",
        },
    ]


def test_perfect_grouping():
    events = sample_events()

    groups = [
        ["E1", "E2"],
        ["E3", "E4"],
    ]

    metrics = evaluate(events, groups)

    assert metrics["pairwise_precision"] == 1.0
    assert metrics["pairwise_recall"] == 1.0
    assert metrics["pairwise_f1"] == 1.0
    assert metrics["missed_incidents"] == 0


def test_independent_alerts():
    events = sample_events()

    groups = correlate(
        events,
        method="independent",
    )

    metrics = evaluate(events, groups)

    assert metrics["pairwise_recall"] == 0.0
    assert metrics["missed_incidents"] == 2
    assert metrics["missed_incident_rate"] == 1.0


def test_proposed_correlation():
    events = sample_events()

    groups = correlate(
        events,
        method="proposed",
        window_minutes=30,
    )

    metrics = evaluate(events, groups)

    assert metrics["pairwise_recall"] == 1.0
    assert metrics["pairwise_f1"] == 1.0


def test_alert_reduction():
    events = sample_events()

    groups = [
        ["E1", "E2"],
        ["E3", "E4"],
    ]

    metrics = evaluate(events, groups)

    assert metrics["alert_reduction"] > 0