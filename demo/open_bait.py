"""Simulate a stolen bait file being opened/imported somewhere else.

Importing the dump into MySQL makes the server resolve the replication host inside it; this script
does exactly that lookup (and nothing else), against the canary DNS server.

    python open_bait.py loot/customers_backup.sql --dns 192.168.1.20:5353
"""
import os
import re
import sys

from dnslib import DNSRecord


def open_bait(path: str, dns: str = None):
    dns = dns or f"{os.environ.get('DNS_HOST', '127.0.0.1')}:{os.environ.get('DNS_PORT', '5353')}"
    host, port = dns.rsplit(":", 1)
    with open(path, encoding="utf-8", errors="replace") as fh:
        text = fh.read()
    domain = os.environ.get("CANARY_DOMAIN", "cnry.offthemap.lan")
    names = sorted(set(re.findall(r"[a-f0-9]{10}\." + re.escape(domain), text)))
    if not names:
        print("  no canary hostname found in", path)
        return
    for name in names:
        q = DNSRecord.question(name)
        try:
            ans = DNSRecord.parse(q.send(host, int(port), timeout=3))
            print(f"  resolved {name} via {dns} -> {[str(r.rdata) for r in ans.rr]}")
        except Exception as exc:
            print(f"  lookup of {name} failed: {exc}")


if __name__ == "__main__":
    args = sys.argv[1:]
    dns = None
    if "--dns" in args:
        i = args.index("--dns")
        dns = args[i + 1]
        del args[i:i + 2]
    open_bait(args[0] if args else "loot/customers_backup.sql", dns)
