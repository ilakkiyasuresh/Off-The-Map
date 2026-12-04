"""Rate limiter and dashboard-token helpers."""
import security


def test_rate_limiter_blocks_after_limit_and_recovers():
    rl = security.RateLimiter({"api": (3, 10.0)})
    assert all(rl.allow("1.2.3.4", "api", now=t)[0] for t in (0, 1, 2))
    ok, retry = rl.allow("1.2.3.4", "api", now=3)
    assert not ok and retry >= 1
    assert rl.allow("5.6.7.8", "api", now=3)[0]  # other clients unaffected
    assert rl.allow("1.2.3.4", "api", now=10.5)[0]  # window slid


def test_route_groups():
    assert security.route_group("/api/stats") == "api"
    assert security.route_group("/aws/x") == "public"
    assert security.route_group("/t/abc.gif") == "public"
    assert security.route_group("/internal/event") is None
    assert security.route_group("/") is None


def test_token_ok_open_when_unset(monkeypatch):
    monkeypatch.setattr(security, "DASHBOARD_TOKEN", "")
    assert security.token_ok(None)


def test_token_ok_requires_exact_token(monkeypatch):
    monkeypatch.setattr(security, "DASHBOARD_TOKEN", "s3cret")
    assert security.token_ok("s3cret")
    assert not security.token_ok("s3cre")
    assert not security.token_ok(None)


def test_request_token_sources():
    assert security.request_token({"authorization": "Bearer abc"}, {}, {}) == "abc"
    assert security.request_token({}, {security.TOKEN_COOKIE: "c"}, {}) == "c"
    assert security.request_token({}, {}, {"token": "q"}) == "q"
