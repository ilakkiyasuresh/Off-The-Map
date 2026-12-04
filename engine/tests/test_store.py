"""Event store: sessions, events, blocks and the UPDATE column whitelist."""
import time

import pytest

from store import Store


@pytest.fixture
def store(tmp_path):
    return Store(str(tmp_path / "t.db"))


def test_same_ip_reuses_its_session(store):
    now = time.time()
    a = store.session_for("203.0.113.9", now)
    b = store.session_for("203.0.113.9", now + 5)
    assert a["id"] == b["id"]
    assert a["id"].startswith("S-")


def test_add_event_updates_session_rollups(store):
    sid = store.session_for("203.0.113.9", time.time())["id"]
    store.add_event(ts=time.time(), session_id=sid, src_ip="203.0.113.9", decoy="ssh", kind="command",
                    severity="high", summary="$ id", payload={"cmd": "id"},
                    techniques=[{"id": "T1033", "name": "x", "tactic": "Discovery"}])
    s = store.get_session(sid)
    assert s["event_count"] == 1
    assert s["max_severity"] == "high"
    assert store.events(sid)[0]["payload"] == {"cmd": "id"}


def test_update_session_rejects_unknown_columns(store):
    sid = store.session_for("203.0.113.9", time.time())["id"]
    store.update_session(sid, status="blocked")
    assert store.get_session(sid)["status"] == "blocked"
    with pytest.raises(ValueError):
        store.update_session(sid, **{"status=1; DROP TABLE sessions; --": "x"})


def test_block_lifecycle(store):
    sid = store.session_for("203.0.113.9", time.time())["id"]
    b = store.add_block(session_id=sid, ip="203.0.113.9", ttl_s=3600, rule={"ip": "203.0.113.9"})
    assert [x["id"] for x in store.list_blocks(active_only=True)] == [b["id"]]
    store.update_block(b["id"], status="removed")
    assert store.list_blocks(active_only=True) == []
    with pytest.raises(ValueError):
        store.update_block(b["id"], nope=1)


def test_reset_clears_everything(store):
    store.session_for("203.0.113.9", time.time())
    store.reset()
    assert store.list_sessions() == []
    assert store.stats()["events"] == 0
