"""Fake filesystem for the SSH decoy: path handling and isolation between sessions."""
from fakefs import FakeFS


def test_resolve_handles_home_relative_and_dotdot():
    fs = FakeFS()
    assert fs.resolve("/home/deploy", "~/x", "/home/deploy") == "/home/deploy/x"
    assert fs.resolve("/var/log", "../..", "/home/deploy") == "/"
    assert fs.resolve("/tmp", "", "/home/deploy") == "/tmp"


def test_core_files_exist():
    fs = FakeFS()
    assert fs.isdir("/etc")
    assert "root:x:0:0" in fs.read("/etc/passwd")


def test_shadow_is_denied_to_normal_users():
    fs = FakeFS()
    assert fs.denied("/root/.bash_history", "deploy") or fs.denied("/root", "deploy")
    assert not fs.denied("/root", "root")


def test_write_and_remove_stay_in_this_session():
    a, b = FakeFS(), FakeFS()
    assert a.write("/tmp/x.sh", "echo hi")
    assert a.read("/tmp/x.sh") == "echo hi"
    assert not b.exists("/tmp/x.sh")
    assert a.remove("/tmp/x.sh") and not a.exists("/tmp/x.sh")


def test_write_needs_an_existing_parent_directory():
    assert not FakeFS().write("/no/such/dir/file", "x")
