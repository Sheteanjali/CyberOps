from fastapi.testclient import TestClient

from backend.api import osint_graph, soc_copilot
from backend.main import app
from backend.services import correlation, siem_engine


client = TestClient(app)


def test_siem_hunt_accepts_dashboard_query_payload(monkeypatch):
    received = {}

    def fake_events(*, q, limit):
        received["query"] = q
        received["limit"] = limit
        return [{"event_type": "phishing_email"}]

    monkeypatch.setattr(siem_engine, "events", fake_events)

    response = client.post(
        "/api/siem/hunt",
        json={"query": "phishing", "limit": 25},
    )

    assert response.status_code == 200
    assert received == {"query": "phishing", "limit": 25}
    assert response.json()["count"] == 1


def test_attack_chain_dashboard_path_matches_api_route(monkeypatch):
    case_id = "efa14c00-4939-41b0-941e-1e97b6669ff2"
    monkeypatch.setattr(
        correlation,
        "build_chain",
        lambda value: {
            "case_id": value,
            "nodes": [],
            "edges": [],
        },
    )

    response = client.get(
        f"/api/cases/{case_id}/chain"
    )

    assert response.status_code == 200
    assert response.json()["case_id"] == case_id


def test_osint_case_graph_dashboard_path_matches_api_route(monkeypatch):
    monkeypatch.setattr(
        osint_graph,
        "graph",
        lambda value: {
            "case_id": value,
            "nodes": [{"id": "ip:192.0.2.1"}],
            "edges": [],
        },
    )

    response = client.get(
        "/api/intelligence/case-1/graph"
    )

    assert response.status_code == 200
    assert response.json()["nodes"] == [
        {"id": "ip:192.0.2.1"}
    ]


def test_legacy_osint_search_uses_stored_siem_evidence(monkeypatch):
    received = {}

    def fake_events(*, limit):
        received["limit"] = limit
        return [
            {
                "id": "event-1",
                "event_type": "network_connection",
                "source_ip": "198.51.100.10",
                "description": "Observed connection",
            }
        ]

    monkeypatch.setattr(siem_engine, "events", fake_events)

    response = client.post(
        "/api/osint-graph/search",
        json={
            "indicator": "198.51.100.10",
            "type": "ip",
        },
    )

    assert response.status_code == 200
    assert received == {"limit": 500}
    assert {
        node["id"] for node in response.json()["nodes"]
    } == {
        "event:event-1",
        "ip:198.51.100.10",
    }


def test_soc_copilot_dashboard_path_matches_api_route(monkeypatch):
    monkeypatch.setattr(
        soc_copilot.svc,
        "answer",
        lambda case_id, question: {
            "case_id": case_id,
            "question": question,
            "answer": "Evidence summary",
            "evidence_event_ids": [],
        },
    )

    response = client.post(
        "/api/copilot/ask",
        json={
            "case_id": "case-1",
            "question": "Summarize this case",
        },
    )

    assert response.status_code == 200
    assert response.json()["answer"] == "Evidence summary"


def test_frontend_routes_share_the_unified_application_shell():
    paths = ["/", "/advanced", "/advanced.html", "/research", "/research.html"]
    responses = [client.get(path) for path in paths]

    assert all(response.status_code == 200 for response in responses)
    assert all(
        'id="primaryNavigation"' in response.text
        and 'id="socFrame"' in response.text
        and 'id="learningFrame"' in response.text
        for response in responses
    )
    assert all(response.text == responses[0].text for response in responses[1:])
