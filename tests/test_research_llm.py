from backend.research_llm import analyze_results


def test_fallback_analysis():
    results = {
        "metrics": {
            "pairwise_f1": 0.8,
            "alert_reduction": 0.4,
            "incident_detection_rate": 0.9,
            "missed_incidents": 1,
        }
    }

    analysis = analyze_results(results)

    assert isinstance(analysis, str)
    assert "Experiment summary" in analysis
    assert "Alert reduction" in analysis