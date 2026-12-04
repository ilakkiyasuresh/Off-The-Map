"""Engine HTTP API end to end with FastAPI's TestClient: validation, auth, headers and the block flow."""
import pytest
from fastapi.testclient import TestClient

import app as engine
import security

KEY = {"x-otm-key": "test-internal-key"}


@pytest.fixture
def client():
    engine.store.reset()
    security.limiter.hits.clear()
    with TestClient(engine.app) as c:
        yield c


def ingest(client, **kw):
    body = {"decoy": "ssh", "src_ip": "203.0.113.50", "kind": "command", "payload": {"cmd": "whoami"}}
    body.update(kw)
    return client.post("/internal/event", json=body, headers=KEY)


def test_internal_api_needs_the_key(client):
    r = client.post("/internal/event", json={"decoy": "ssh", "src_ip": "203.0.113.50", "kind": "command"})
    assert r.status_code == 401
    r = client.post("/internal/event", json={"decoy": "ssh", "src_ip": "203.0.113.50", "kind": "command"},
                    headers={"x-otm-key": "wrong"})
    assert r.status_code == 401


@pytest.mark.parametrize("bad", [
    {"src_ip": "not-an-ip"},
    {"kind": "DROP TABLE"},
    {"decoy": "x" * 200},
])
def test_ingest_validates_fields(client, bad):
    assert ingest(client, **bad).status_code == 422


def test_ingest_then_list_sessions_and_events(client):
    r = ingest(client)
    assert r.status_code == 200
    sid = r.json()["session_id"]
    sessions = client.get("/api/sessions").json()
    assert sessions[0]["id"] == sid
    events = client.get(f"/api/events?session_id={sid}").json()
    assert events[0]["techniques"][0]["id"] == "T1033"


def test_query_and_path_params_are_bounded(client):
    assert client.get("/api/events?limit=999999").status_code == 422
    assert client.get("/api/sessions/not-a-session").status_code == 422
    assert client.post("/api/sessions/S-ABC123/push/gcp").status_code == 422


def test_block_preview_apply_and_remove(client):
    sid = ingest(client).json()["session_id"]
    preview = client.post(f"/api/sessions/{sid}/block/preview").json()
    assert preview["allowed"] is True
    r = client.post(f"/api/sessions/{sid}/block").json()
    assert r["block"]["ip"] == "203.0.113.50"
    assert client.get(f"/api/sessions/{sid}").json()["status"] == "blocked"
    again = client.post(f"/api/sessions/{sid}/block").json()
    assert again.get("already") is True
    assert client.delete(f"/api/blocks/{r['block']['id']}").status_code == 200


def test_allowlisted_source_is_refused_a_block(client):
    sid = ingest(client, src_ip="172.18.0.1").json()["session_id"]
    assert client.post(f"/api/sessions/{sid}/block").status_code == 409


def test_dossier_rules_only_cites_real_events(client):
    sid = ingest(client).json()["session_id"]
    ingest(client, payload={"cmd": "cat /etc/passwd"})
    d = client.post(f"/api/sessions/{sid}/dossier").json()
    ids = {e["id"] for e in client.get(f"/api/events?session_id={sid}").json()}
    assert d["source"] == "rules"
    for t in d["data"]["techniques"]:
        assert set(t["evidence_event_ids"]) <= ids


def test_security_headers_on_api_but_not_on_disguised_aws(client):
    r = client.get("/api/stats")
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    aws = client.get("/aws/")
    assert aws.status_code == 403 and "AccessDenied" in aws.text
    assert "content-security-policy" not in aws.headers


def test_dashboard_token_when_configured(client, monkeypatch):
    monkeypatch.setattr(security, "DASHBOARD_TOKEN", "tok")
    assert client.get("/api/stats").status_code == 401
    assert client.get("/api/stats", headers={"Authorization": "Bearer tok"}).status_code == 200
    r = client.get("/api/stats?token=tok")
    assert r.status_code == 200 and security.TOKEN_COOKIE in r.cookies


def test_rate_limit_returns_429(client, monkeypatch):
    monkeypatch.setitem(security.limiter.limits, "api", (2, 60.0))
    codes = [client.get("/api/stats").status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_oversized_body_is_rejected(client):
    r = client.post("/internal/event", content=b"x", headers={**KEY, "content-length": str(security.MAX_BODY + 1),
                                                                "content-type": "application/json"})
    assert r.status_code == 413
