"""Returning-attacker fingerprinting: same tooling from a new IP should link, strangers should not."""
import fingerprint as fp


def profile(events):
    prof = fp.new_profile()
    for e in events:
        fp.update(prof, e)
    return prof


SSH = {"fingerprint": "ssh:SSH-2.0-OpenSSH_9.6", "kind": "ssh_connect", "payload": {}}
UA = {"fingerprint": "ua:sqlmap/1.8", "kind": "http_request", "payload": {"user_agent": "sqlmap/1.8"}}


def test_same_client_and_tools_link_above_threshold():
    a = profile([SSH, UA])
    b = profile([SSH, UA])
    score, why = fp.score(a, b)
    assert score >= fp.MIN_SCORE
    assert any("SSH client" in w for w in why)


def test_unrelated_sessions_do_not_link():
    a = profile([SSH])
    b = profile([{"fingerprint": "ua:Mozilla/5.0 Firefox", "kind": "http_request", "payload": {}}])
    assert fp.score(a, b)[0] < fp.MIN_SCORE


def test_cadence_needs_three_gaps():
    prof = fp.new_profile()
    for t in (0.0, 2.0, 4.0):
        fp.update(prof, {"kind": "command", "payload": {"t": t}})
    assert fp.cadence(prof) is None
    fp.update(prof, {"kind": "command", "payload": {"t": 6.0}})
    assert fp.cadence(prof) == 2.0


def test_summary_is_json_friendly():
    s = fp.summary(profile([SSH, UA]))
    assert s["ssh"] == ["SSH-2.0-OpenSSH_9.6"]
    assert isinstance(s["tools"], list)
