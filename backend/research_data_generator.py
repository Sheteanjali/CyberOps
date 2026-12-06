from __future__ import annotations

import hashlib
import json
import math
import random
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping


SCENARIOS = {
    "mixed": None,
    "phishing": ("phishing", "login_anomaly", "process_anomaly"),
    "credential_compromise": (
        "login_anomaly",
        "process_anomaly",
        "network_anomaly",
    ),
    "lateral_movement": (
        "login_anomaly",
        "process_anomaly",
        "network_anomaly",
    ),
    "data_exfiltration": (
        "data_access_anomaly",
        "network_anomaly",
        "login_anomaly",
    ),
    "ransomware_simulation": (
        "process_anomaly",
        "network_anomaly",
        "data_access_anomaly",
    ),
}

SEVERITIES = ("low", "medium", "high", "critical")
DEFAULT_SEVERITY_WEIGHTS = {
    "low": 0.4,
    "medium": 0.3,
    "high": 0.2,
    "critical": 0.1,
}
MAX_DUPLICATE_RATE = 0.3


def _alert_fingerprint(event: Mapping[str, Any]) -> str:
    fields = (
        "event_type",
        "source",
        "source_id",
        "destination_id",
        "host",
        "user",
        "severity",
        "indicator",
    )
    signature = {field: event.get(field) for field in fields}
    encoded = json.dumps(signature, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _validate_severity_weights(
    severity_weights: Mapping[str, float] | None,
) -> dict[str, float]:
    if severity_weights is None:
        return DEFAULT_SEVERITY_WEIGHTS.copy()

    if set(severity_weights) != set(SEVERITIES):
        raise ValueError(
            "severity_weights must define low, medium, high, and critical"
        )

    weights = {}
    for severity, weight in severity_weights.items():
        if (
            isinstance(weight, bool)
            or not isinstance(weight, (int, float))
            or not math.isfinite(weight)
            or weight < 0
        ):
            raise ValueError(
                f"Invalid severity weight for {severity}"
            )
        weights[severity] = float(weight)

    if sum(weights.values()) <= 0:
        raise ValueError("At least one severity weight must be positive")

    return weights


def generate_dataset(
    incidents: int = 40,
    seed: int = 42,
    noise_alerts: int = 30,
    *,
    event_volume: int | None = None,
    noise_level: float | None = None,
    scenario: str = "mixed",
    severity: str = "mixed",
    severity_weights: Mapping[str, float] | None = None,
    duplicate_rate: float = 0.0,
) -> list[dict[str, Any]]:
    """
    Generates synthetic SOC events for controlled research experiments.

    This is synthetic data, not real security telemetry.
    """
    rng = random.Random(seed)
    events: list[dict[str, Any]] = []

    if scenario not in SCENARIOS:
        raise ValueError(f"Unknown attack scenario: {scenario}")
    if severity not in (*SEVERITIES, "mixed"):
        raise ValueError(f"Unknown severity: {severity}")
    if event_volume is not None and (
        isinstance(event_volume, bool)
        or not isinstance(event_volume, int)
        or not 2 <= event_volume <= 2000
    ):
        raise ValueError("event_volume must be an integer from 2 to 2000")
    if noise_level is not None and (
        isinstance(noise_level, bool)
        or not isinstance(noise_level, (int, float))
        or not math.isfinite(noise_level)
        or not 0 <= noise_level <= 0.9
    ):
        raise ValueError("noise_level must be between 0 and 0.9")
    if (
        isinstance(duplicate_rate, bool)
        or not isinstance(duplicate_rate, (int, float))
        or not math.isfinite(duplicate_rate)
        or not 0 <= duplicate_rate <= MAX_DUPLICATE_RATE
    ):
        raise ValueError(
            f"duplicate_rate must be between 0 and {MAX_DUPLICATE_RATE}"
        )
    if (
        isinstance(incidents, bool)
        or not isinstance(incidents, int)
        or incidents < 0
    ):
        raise ValueError("incidents must be a non-negative integer")
    if (
        isinstance(noise_alerts, bool)
        or not isinstance(noise_alerts, int)
        or noise_alerts < 0
    ):
        raise ValueError("noise_alerts must be a non-negative integer")

    weights = _validate_severity_weights(severity_weights)
    severity_names = list(weights)
    severity_probabilities = list(weights.values())
    fixed_severity = None if severity == "mixed" else severity

    def choose_severity() -> str:
        if fixed_severity:
            return fixed_severity
        return rng.choices(
            severity_names,
            weights=severity_probabilities,
            k=1,
        )[0]

    def choose_scenario_types() -> tuple[str, ...]:
        scenario_types = SCENARIOS[scenario]
        if scenario_types is not None:
            return scenario_types
        return rng.choice(
            [value for value in SCENARIOS.values() if value is not None]
        )

    base_time = datetime(2026, 1, 1, tzinfo=timezone.utc)

    if event_volume is None:
        incident_sizes = [
            rng.randint(2, 4)
            for _ in range(incidents)
        ]
        generated_noise = noise_alerts
        duplicate_count = 0
    else:
        if noise_level is None:
            noise_level = 0.2
        generated_noise = round(event_volume * noise_level)
        attack_event_count = event_volume - generated_noise
        if attack_event_count < 2:
            generated_noise = event_volume
            attack_event_count = 0
        duplicate_count = round(attack_event_count * duplicate_rate)
        unique_attack_event_count = attack_event_count - duplicate_count
        if unique_attack_event_count < 2:
            duplicate_count = 0
            unique_attack_event_count = attack_event_count
        incident_count = math.ceil(unique_attack_event_count / 4)
        if incident_count and unique_attack_event_count < incident_count * 2:
            incident_count = unique_attack_event_count // 2
        incident_sizes = [2] * incident_count
        remaining = unique_attack_event_count - sum(incident_sizes)
        while remaining:
            available = [
                index for index, size in enumerate(incident_sizes)
                if size < 4
            ]
            if not available:
                raise ValueError(
                    "event_volume and noise_level cannot form incident groups"
                )
            index = rng.choice(available)
            increment = min(4 - incident_sizes[index], remaining)
            incident_sizes[index] += increment
            remaining -= increment

    for incident_num, incident_size in enumerate(incident_sizes):
        incident_id = f"INC-{incident_num + 1:04d}"

        host = f"WS-{rng.randint(1, 30):02d}"
        user = f"user{rng.randint(1, 20)}"
        source_id = f"actor-{rng.randint(1, 500):03d}.invalid"
        indicator = f"ioc-{rng.getrandbits(32):08x}.invalid"
        session_id = f"session-{rng.getrandbits(64):016x}"
        incident_event_ids: list[str] = []
        event_types = choose_scenario_types()

        incident_start = base_time + timedelta(
            minutes=incident_num * 20
        )

        for event_num in range(incident_size):
            event_type = event_types[event_num % len(event_types)]
            event_time = incident_start + timedelta(
                minutes=event_num * 3 + rng.randint(0, 2)
            )
            event_id = f"EVT-{rng.getrandbits(64):016X}"
            event = {
                "event_id": event_id,
                "incident_id": incident_id,
                "timestamp": event_time.isoformat(),
                "event_type": event_type,
                "host": host,
                "user": user,
                "source_id": source_id,
                "destination_id": host,
                "src": source_id,
                "dst": host,
                "source": rng.choice([
                    "email" if event_type == "phishing" else "endpoint",
                    "network",
                    "identity",
                ]),
                "severity": choose_severity(),
                "indicator": indicator,
                "scenario": scenario,
                "sequence_index": event_num,
                "related_event_ids": (
                    [incident_event_ids[-1]]
                    if event_num > 0 and rng.random() < 0.35
                    else []
                ),
                "session_id": (
                    session_id
                    if rng.random() < 0.35
                    else None
                ),
                "is_noise": False,
                "is_duplicate": False,
            }
            event["alert_fingerprint"] = _alert_fingerprint(event)
            events.append(event)
            incident_event_ids.append(event_id)

    attack_events = [event for event in events if event["incident_id"] is not None]
    for _ in range(duplicate_count):
        source_event = rng.choice(attack_events)
        duplicate = source_event.copy()
        duplicate["event_id"] = f"DUP-{rng.getrandbits(64):016X}"
        duplicate["related_event_ids"] = [source_event["event_id"]]
        duplicate["is_duplicate"] = True
        duplicate["duplicate_of"] = source_event["event_id"]
        events.append(duplicate)

    # Independent noise events
    for noise_num in range(generated_noise):
        event_time = base_time + timedelta(
            minutes=rng.randint(0, max(incidents, len(incident_sizes)) * 20 + 100)
        )
        noise_types = choose_scenario_types()
        host = f"WS-{rng.randint(1, 30):02d}"
        event = {
            "event_id": f"NOISE-{noise_num}",
            "incident_id": None,
            "timestamp": event_time.isoformat(),
            "event_type": rng.choice(noise_types),
            "host": host,
            "user": f"user{rng.randint(1, 20)}",
            "source_id": f"noise-{noise_num:04d}.invalid",
            "destination_id": host,
            "src": f"noise-{noise_num:04d}.invalid",
            "dst": host,
            "source": rng.choice([
                "endpoint",
                "email",
                "network",
                "identity",
            ]),
            "severity": choose_severity(),
            "indicator": f"noise-{noise_num}",
            "scenario": scenario,
            "sequence_index": None,
            "related_event_ids": [],
            "session_id": None,
            "is_noise": True,
            "is_duplicate": False,
        }
        event["alert_fingerprint"] = _alert_fingerprint(event)
        events.append(event)

    events.sort(key=lambda item: item["timestamp"])

    return events