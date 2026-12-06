from fastapi.testclient import TestClient

from backend.main import app


client = TestClient(app)


def test_standalone_academy_assets_are_served_without_soc_iframes():
    page = client.get("/static/academy.html")
    stylesheet = client.get("/static/academy.css")
    script = client.get("/static/academy.js")

    assert page.status_code == 200
    assert 'id="academyMain"' in page.text
    assert 'src="/static/academy.js"' in page.text
    assert 'href="/static/academy.css"' in page.text
    assert "<iframe" not in page.text
    assert stylesheet.status_code == 200
    assert script.status_code == 200


def test_academy_has_progressive_curriculum_and_local_progress_only():
    script = client.get("/static/academy.js").text

    level_titles = [
        "Cybersecurity Fundamentals",
        "Computer and Internet Fundamentals",
        "Networking Fundamentals and Security",
        "Web-Based Security",
        "Application Security",
        "Operating System and Endpoint Security",
        "Cryptography and Data Security",
        "Cloud and Modern Security",
        "Cybersecurity Domains",
        "Advanced and Emerging Cybersecurity Topics",
    ]
    assert all(title in script for title in level_titles)
    assert script.count('lesson("') == 20
    assert 'localStorage.setItem(STORAGE_KEY' in script
    assert "submitQuiz()" in script
    assert "state.completed[item.id] = new Date().toISOString()" in script


def test_academy_does_not_call_command_labs_or_operational_apis():
    script = client.get("/static/academy.js").text
    page = client.get("/static/academy.html").text

    forbidden_routes = (
        "/api/labs/",
        "/api/cases",
        "/api/alerts",
        "/api/evidence",
        "/api/response-plans",
        "/api/twin/",
    )
    assert all(route not in script for route in forbidden_routes)
    assert "command execution" in page
    assert "No scanning, command execution, or real-world actions" in page


def test_unified_learning_navigation_opens_independent_academy():
    script = client.get("/static/unified.js").text
    assert 'if (viewId === "learning")' in script
    assert 'window.location.assign("/static/academy.html")' in script
