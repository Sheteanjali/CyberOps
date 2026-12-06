from fastapi.testclient import TestClient

from backend.main import app


client = TestClient(app)


def test_shared_theme_stylesheet_is_used_by_all_frontend_workspaces():
    pages = (
        ("/", "platform-theme"),
        ("/static/advanced.html?embedded=1", "platform-theme"),
        ("/static/index.html?embedded=1", "platform-theme"),
        ("/static/academy.html", "platform-theme"),
    )

    for path, theme_class in pages:
        response = client.get(path)
        assert response.status_code == 200
        assert 'href="/static/theme.css"' in response.text
        assert f'<body class="{theme_class}">' in response.text


def test_shared_theme_defines_the_single_white_design_system():
    response = client.get("/static/theme.css")

    assert response.status_code == 200
    assert "body.platform-theme" in response.text
    assert "background: #ffffff" in response.text
    for token in (
        "--theme-background: #ffffff",
        "--theme-surface: #f8fafc",
        "--theme-heading: #172554",
        "--theme-primary: #2563eb",
        "--theme-learning: #7c3aed",
        "--theme-success: #16a34a",
        "--theme-warning: #d97706",
        "--theme-text: #334155",
        "--theme-border: #e2e8f0",
    ):
        assert token in response.text
    assert "academy-theme" not in response.text


def test_academy_has_dashboard_back_link_and_uses_shared_theme():
    response = client.get("/static/academy.html")

    assert response.status_code == 200
    assert '<a class="academy-back button button-primary" href="/">← Back to Main Dashboard</a>' in response.text
    assert '<body class="platform-theme">' in response.text


def test_academy_home_supports_level_filters_and_recorded_learning_history():
    script = client.get("/static/academy.js").text

    assert 'id="curriculumCategory"' in script
    assert 'id="moduleGrid"' in script
    assert 'class="history-list"' in script
    assert "Object.entries(state.completed)" in script
    assert "state.scores[id]" in script
