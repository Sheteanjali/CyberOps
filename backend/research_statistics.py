from __future__ import annotations

import random
from itertools import product
import math
from typing import Sequence


def bootstrap_ci(
    values: Sequence[float],
    confidence: float = 0.95,
    iterations: int = 2000,
    seed: int = 42,
) -> dict:
    if not values:
        return {
            "mean": 0.0,
            "lower": 0.0,
            "upper": 0.0,
        }

    if not 0 < confidence < 1:
        raise ValueError("confidence must be between 0 and 1")

    if iterations < 1:
        raise ValueError("iterations must be positive")

    rng = random.Random(seed)
    data = list(values)
    if any(not math.isfinite(value) for value in data):
        raise ValueError("values must be finite")

    means = []

    for _ in range(iterations):
        sample = [
            rng.choice(data)
            for _ in range(len(data))
        ]

        means.append(
            sum(sample) / len(sample)
        )

    means.sort()

    tail = (1 - confidence) / 2

    lower_index = int(tail * iterations)
    upper_index = min(
        int((1 - tail) * iterations),
        iterations - 1,
    )

    return {
        "mean": sum(data) / len(data),
        "lower": means[lower_index],
        "upper": means[upper_index],
        "confidence": confidence,
        "iterations": iterations,
    }


def paired_comparison(
    baseline: Sequence[float],
    proposed: Sequence[float],
    iterations: int = 10000,
    seed: int = 42,
) -> dict:
    """
    Compares paired results from the same experiment seeds.

    Returns descriptive statistics, not a formal
    significance test.
    """
    if len(baseline) != len(proposed):
        raise ValueError(
            "Paired arrays must have equal lengths"
        )

    if not baseline:
        return {
            "mean_difference": 0.0,
            "std_difference": 0.0,
            "effect_size": 0.0,
            "cohens_dz": None,
            "p_value": 1.0,
            "significance_method": "paired sign-flip permutation test",
            "confidence_interval": bootstrap_ci([]),
        }

    if iterations < 1:
        raise ValueError("iterations must be positive")
    if any(
        not math.isfinite(value)
        for value in (*baseline, *proposed)
    ):
        raise ValueError("paired values must be finite")

    differences = [
        p - b
        for b, p in zip(baseline, proposed)
    ]

    mean_difference = (
        sum(differences) / len(differences)
    )

    population_variance = (
        sum(
            (value - mean_difference) ** 2
            for value in differences
        )
        / len(differences)
    )

    std_difference = population_variance ** 0.5
    sample_std = (
        sum(
            (value - mean_difference) ** 2
            for value in differences
        )
        / (len(differences) - 1)
    ) ** 0.5 if len(differences) > 1 else 0.0
    if std_difference <= 1e-12:
        std_difference = 0.0
    if sample_std <= 1e-12:
        sample_std = 0.0

    effect_size = (
        mean_difference / std_difference
        if std_difference > 0
        else 0.0
    )

    observed = abs(mean_difference)
    if len(differences) <= 16:
        all_signs = product((-1.0, 1.0), repeat=len(differences))
        extreme = sum(
            abs(
                sum(value * sign for value, sign in zip(differences, signs))
                / len(differences)
            ) >= observed - 1e-15
            for signs in all_signs
        )
        p_value = extreme / (2 ** len(differences))
        significance_method = "exact paired sign-flip permutation test"
    else:
        rng = random.Random(seed)
        extreme = 0
        for _ in range(iterations):
            permuted_mean = sum(
                value * rng.choice((-1.0, 1.0))
                for value in differences
            ) / len(differences)
            if abs(permuted_mean) >= observed - 1e-15:
                extreme += 1
        p_value = (extreme + 1) / (iterations + 1)
        significance_method = (
            "Monte Carlo paired sign-flip permutation test"
        )

    return {
        "mean_difference": mean_difference,
        "std_difference": std_difference,
        "effect_size": effect_size,
        "cohens_dz": (
            mean_difference / sample_std if sample_std > 0 else None
        ),
        "p_value": p_value,
        "significance_method": significance_method,
        "confidence_interval": bootstrap_ci(
            differences,
            iterations=iterations,
            seed=seed,
        ),
        "paired_runs": len(differences),
    }