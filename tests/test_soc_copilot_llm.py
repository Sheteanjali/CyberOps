from backend.services import copilot_engine


def test_llm_status_is_disabled_without_provider(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("CYBERLAB_OLLAMA_MODEL", raising=False)

    status = copilot_engine.llm_status()

    assert status["available"] is False
    assert status["provider"] is None
    assert "Set OPENAI_API_KEY" in status["note"]


def test_generate_llm_analysis_reports_unconfigured(monkeypatch):
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("CYBERLAB_OLLAMA_MODEL", raising=False)

    result = copilot_engine.generate_llm_analysis(
        {"nodes": [], "edges": []},
        "CASE-TEST",
        "Summarize this case.",
        {"score": 0, "severity": "low"},
        [],
        {},
        [],
        [],
    )

    assert result["called"] is False
    assert result["status"] == "unavailable"


def test_generate_llm_analysis_accepts_structured_ollama(monkeypatch):
    monkeypatch.setenv("CYBERLAB_OLLAMA_MODEL", "llama3")
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setenv("CYBERLAB_OLLAMA_HOST", "http://127.0.0.1:11434")

    class Response:
        def raise_for_status(self):
            return None

        def json(self):
            return {
                "message": {
                    "content": (
                        '{"summary":"Test summary","findings":[],'
                        '"evidence_references":["EV-1"],'
                        '"investigation_suggestions":[],'
                        '"limitations":["Verify source logs"],'
                        '"analyst_verification":["Check original logs"],'
                        '"confidence":"low"}'
                    )
                }
            }

    monkeypatch.setattr(
        copilot_engine.requests,
        "post",
        lambda *args, **kwargs: Response(),
    )

    result = copilot_engine.generate_llm_analysis(
        {
            "nodes": [{
                "id": "EV-1",
                "timestamp": "2026-01-01T00:00:00Z",
                "event_type": "login_failed",
                "raw_payload": {},
            }],
            "edges": [],
        },
        "CASE-TEST",
        "Summarize this case.",
        {"score": 30, "severity": "medium"},
        [],
        {},
        [],
        ["EV-1"],
    )

    assert result["called"] is True
    assert result["status"] == "succeeded"
    assert result["provider"] == "ollama"
    assert result["structured"]["summary"] == "Test summary"
