"""Block rules: safety checks must never let the system lock out loopback, admins or infrastructure."""
import pytest

import response


def checks_by_name(ip):
    return {c["name"]: c for c in response.safety_checks(ip)}


def test_public_attacker_ip_is_blockable():
    rule = response.build_rule("203.0.113.7", "S-ABC123")
    assert rule["allowed"] is True
    assert "203.0.113.7" in rule["dialects"]["nftables"]
    assert rule["ttl_s"] > 0


def test_invalid_ip_is_refused():
    rule = response.build_rule("not-an-ip", "S-ABC123")
    assert rule["allowed"] is False


@pytest.mark.parametrize("ip", ["127.0.0.1", "0.0.0.0", "::1", "224.0.0.1"])
def test_host_breaking_addresses_are_refused(ip):
    assert response.build_rule(ip, "S-ABC123")["allowed"] is False


def test_docker_bridge_is_allowlisted_by_default(monkeypatch):
    monkeypatch.delenv("ALLOWLIST_CIDRS", raising=False)
    assert response.allowlisted("172.18.0.1") == "docker-bridge"
    assert response.build_rule("172.18.0.1", "S-ABC123")["allowed"] is False


def test_admin_allowlist_is_never_blocked(monkeypatch):
    monkeypatch.setenv("ALLOWLIST_CIDRS", "198.51.100.0/24")
    assert response.allowlisted("198.51.100.20") == "198.51.100.0/24"
    assert not checks_by_name("198.51.100.20")["Not in admin allowlist"]["ok"]
    assert response.build_rule("198.51.100.20", "S-ABC123")["allowed"] is False


def test_protected_infrastructure_is_never_blocked(monkeypatch):
    monkeypatch.setenv("OTM_PROTECTED", "10.9.0.0/16")
    assert response.build_rule("10.9.4.4", "S-ABC123")["allowed"] is False


def test_garbage_in_cidr_env_is_ignored(monkeypatch):
    monkeypatch.setenv("OTM_PROTECTED", "nonsense, 10.9.0.0/16")
    assert len(response._cidrs("OTM_PROTECTED")) == 1


def test_ipv6_rule_uses_ip6_family():
    rule = response.build_rule("2001:db8::5", "S-ABC123")
    assert rule["allowed"] is True
    assert "ip6" in rule["dialects"]["nftables"]


@pytest.mark.parametrize("provider", ["cloudflare", "aws"])
def test_cloud_push_is_a_dry_run_with_placeholder_secrets(provider):
    req = response.cloud_push_request(provider, "203.0.113.7", "S-ABC123")
    assert req["dry_run"] is True
    assert req["url"].startswith("https://")
    flat = str(req)
    assert "203.0.113.7" in flat
    assert "<" in str(req["headers"])  # credentials are always placeholders


def test_unknown_cloud_provider_raises():
    with pytest.raises(ValueError):
        response.cloud_push_request("gcp", "203.0.113.7", "S-ABC123")
