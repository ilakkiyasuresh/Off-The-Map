"""Bait files: realistic, deterministic fake data that always carries its canary."""
import re

import bait

TOK = {"token": "abc123def0", "hostname": "abc123def0.cnry.offthemap.lan", "beacon_url": "http://x/t/abc123def0.gif",
       "cred_user": "svc_backup_1a2b", "cred_pass": "Bk!secret", "aws_key_id": "AKIAABCDEFGHIJKLMNOP", "aws_secret": "s" * 40}


def test_fake_data_is_deterministic():
    assert bait.customers(5) == bait.customers(5)
    assert len(bait.customers(5)) == 5


def test_fake_aws_key_has_the_real_format():
    ak, sk = bait.fake_aws_key()
    assert re.fullmatch(r"AKIA[A-Z0-9]{16}", ak)
    assert len(sk) == 40


def test_aws_pair_prefers_the_alerting_key_minted_by_the_engine():
    assert bait.aws_pair(TOK) == ("AKIAABCDEFGHIJKLMNOP", "s" * 40)


def test_sql_dump_carries_dns_and_http_canaries_and_bait_creds():
    dump = bait.sql_dump("customers", TOK)
    assert TOK["hostname"] in dump
    assert TOK["beacon_url"] in dump
    assert "svc_backup_1a2b" in dump
    assert dump.count("INSERT INTO `customers`") == 1


def test_env_file_leaks_the_bait_credentials():
    env = bait.env_file(TOK)
    assert "DB_USERNAME=svc_backup_1a2b" in env
    assert "AKIAABCDEFGHIJKLMNOP" in env
