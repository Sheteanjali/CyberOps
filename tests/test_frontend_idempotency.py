from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "frontend" / "script.js"


def test_frontend_analysis_requests_use_shared_idempotency_helper():
    source = SCRIPT.read_text(encoding="utf-8")

    assert "CYBERLAB_ANALYSIS_PENDING_KEYS" in source
    assert "CYBERLAB_ANALYSIS_IN_FLIGHT" in source
    assert "window.crypto.randomUUID" in source
    assert 'headers: {' in source
    assert '"Idempotency-Key": key' in source
    assert "await cyberLabFetchAnalysis(url," in source
    assert "await cyberLabFetchAnalysis(u," in source
    assert "CYBERLAB_ANALYSIS_PENDING_KEYS.delete(normalizedUrl)" in source


def test_frontend_has_no_bypassing_analysis_fetch_calls():
    source = SCRIPT.read_text(encoding="utf-8")

    assert source.count('fetch("/api/analyze"') == 1
    assert 'fetch(\'/api/analyze\'' not in source
    assert 'fetch("/api/analyze"' in source


def test_frontend_double_click_and_409_handling_are_present():
    source = SCRIPT.read_text(encoding="utf-8")

    assert "CYBERLAB_ANALYSIS_IN_FLIGHT.get(normalizedUrl)" in source
    assert "button.disabled = busy" in source
    assert "response.status === 409" in source
    assert "different URL" in source
