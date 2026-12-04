"""Decoy web console: SQL-injection detector used to raise T1190 alerts."""
import pytest

web = pytest.importorskip("web")


@pytest.mark.parametrize("payload", ["admin' --", "' or 1=1 --", "x' OR 'a'='a", "1 UNION SELECT password FROM users", "admin'#"])
def test_sqli_payloads_are_detected(payload):
    assert web.SQLI.search(payload)


@pytest.mark.parametrize("normal", ["admin", "priya.iyer", "Acme@123", "o'brien"])
def test_normal_usernames_are_not_flagged(normal):
    assert not web.SQLI.search(normal)
