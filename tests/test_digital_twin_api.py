from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from backend import database
from backend.main import app


def test_digital_twin_dashboard_routes_use_persistent_sessions(
    tmp_path,
    monkeypatch,
):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'twin.db'}",
        connect_args={"check_same_thread": False},
    )
    monkeypatch.setattr(database, "engine", engine)
    monkeypatch.setattr(
        database,
        "SessionLocal",
        sessionmaker(bind=engine, expire_on_commit=False),
    )
    monkeypatch.setattr(database, "_INITIALIZED", False)

    client = TestClient(app)

    try:
        sessions = client.get("/api/twin/sessions")
        assert sessions.status_code == 200
        assert sessions.json()["sessions"] == []

        created = client.post(
            "/api/twin/sessions",
            json={"name": "Dashboard Test Twin"},
        )
        assert created.status_code == 201
        session_id = created.json()["session_id"]

        listed = client.get("/api/twin/sessions")
        assert listed.status_code == 200
        assert listed.json()["sessions"] == [
            {
                "session_id": session_id,
                "name": "Dashboard Test Twin",
            }
        ]

        state = client.get(
            f"/api/twin/{session_id}/state"
        )
        assert state.status_code == 200
        assert state.json()["state"]["asset_summary"]["total"] == 3

        action = client.post(
            f"/api/twin/{session_id}/actions",
            json={
                "asset_id": "workstation",
                "action": "isolate",
            },
        )
        assert action.status_code == 200
        assert action.json()["state"]["assets"][1]["isolated"] is True
    finally:
        engine.dispose()
