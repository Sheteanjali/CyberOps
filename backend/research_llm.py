from __future__ import annotations

import os
from typing import Any

from backend.research_prompts import (
    RESEARCH_ANALYST_SYSTEM_PROMPT,
)


def _fallback_analysis(
    results: dict[str, Any],
) -> str:
    metrics = results.get("metrics", results)

    f1 = metrics.get("pairwise_f1", 0)
    reduction = metrics.get("alert_reduction", 0)
    recall = metrics.get(
        "incident_detection_rate", 0
    )
    missed = metrics.get("missed_incidents", 0)

    return (
        "Experiment summary (rule-based analysis):\n\n"
        f"- Pairwise F1: {f1:.4f}\n"
        f"- Alert reduction: {reduction:.2%}\n"
        f"- Incident detection rate: {recall:.2%}\n"
        f"- Missed incidents: {missed}\n\n"
        "Interpretation:\n"
        f"The measured alert reduction is {reduction:.2%}. "
        "This value should be interpreted together with "
        "pairwise precision and recall. A high reduction "
        "alone does not demonstrate successful correlation.\n\n"
        "Limitations:\n"
        "This analysis uses the supplied experiment results. "
        "It does not independently validate the dataset, "
        "the correlation algorithm, or the experiment design."
    )


def analyze_results(
    results: dict[str, Any],
) -> str:
    """
    Optional LLM analysis.

    Without an API key or compatible SDK, the function
    returns a deterministic metric-based analysis.
    """
    api_key = os.getenv("OPENAI_API_KEY")

    if not api_key:
        return _fallback_analysis(results)

    try:
        from openai import OpenAI

        client = OpenAI(api_key=api_key)

        response = client.chat.completions.create(
            model=os.getenv(
                "RESEARCH_LLM_MODEL",
                "gpt-4o-mini",
            ),
            messages=[
                {
                    "role": "system",
                    "content": RESEARCH_ANALYST_SYSTEM_PROMPT,
                },
                {
                    "role": "user",
                    "content": (
                        "Analyze these measured experiment "
                        "results. Do not invent data:\n"
                        f"{results}"
                    ),
                },
            ],
            temperature=0.2,
        )

        content = response.choices[0].message.content

        if content:
            return content

        return _fallback_analysis(results)

    except Exception:
        return _fallback_analysis(results)