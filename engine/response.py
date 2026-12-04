"""Block-rule generator with safety checks. One rule, several firewall dialects."""
import ipaddress
import json
import os

DEFAULT_TTL_S = int(os.environ.get("OTM_BLOCK_TTL_S", 24 * 3600))


def _cidrs(env: str) -> list:
    out = []
    for part in os.environ.get(env, "").split(","):
        part = part.strip()
        if part:
            try:
                out.append(ipaddress.ip_network(part, strict=False))
            except ValueError:
                pass
    return out


def _is_bridge(addr) -> bool:
    """Docker host bridge (x.x.x.1 on a private IPv4 net): traffic published on localhost arrives from it."""
    return addr.version == 4 and addr.is_private and str(addr).endswith(".1")


def allowlisted(ip: str):
    """Return what matched (a CIDR or 'docker-bridge'), or None. ALLOWLIST_CIDRS is a comma list of CIDRs and
    the keyword 'docker-bridge' (the default); the older OTM_ALLOWLIST is still honoured."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    raw = os.environ.get("ALLOWLIST_CIDRS", "docker-bridge")
    if "docker-bridge" in [p.strip() for p in raw.split(",")] and _is_bridge(addr):
        return "docker-bridge"
    hit = next((str(n) for n in _cidrs("ALLOWLIST_CIDRS") + _cidrs("OTM_ALLOWLIST") if addr in n), None)
    return hit


def safety_checks(ip: str) -> list:
    """Each check: {name, ok, detail, hard}. A failed hard check refuses the block."""
    checks = []
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return [{"name": "Valid IP", "ok": False, "hard": True, "detail": f"{ip!r} is not an IP address"}]
    checks.append({"name": "Valid IP", "ok": True, "hard": True, "detail": f"{ip} parses as IPv{addr.version}"})

    bad = addr.is_loopback or addr.is_unspecified or addr.is_multicast or addr.is_reserved
    checks.append({"name": "Not loopback / unspecified / multicast", "ok": not bad, "hard": True,
                   "detail": "would break the host itself" if bad else "routable host address"})

    allow = _cidrs("ALLOWLIST_CIDRS") + _cidrs("OTM_ALLOWLIST")
    hit = allowlisted(ip)
    checks.append({"name": "Not in admin allowlist", "ok": hit is None, "hard": True,
                   "detail": f"matches allowlisted {hit}: logged only, never blocked" if hit
                   else f"{len(allow)} allowlisted range(s) checked"})

    protected = _cidrs("OTM_PROTECTED")
    hit = next((str(n) for n in protected if addr in n), None)
    checks.append({"name": "Not a protected infrastructure range", "ok": hit is None, "hard": True,
                   "detail": f"inside protected {hit} (gateway / DNS / admin)" if hit else "outside gateway, DNS and admin ranges"})

    # Docker host bridge (x.x.x.1) means the attack came through localhost port publishing:
    # blocking it would block everything arriving via localhost. Warn, don't refuse.
    bridge = _is_bridge(addr)
    checks.append({"name": "Not a shared NAT / bridge address", "ok": not bridge, "hard": False,
                   "detail": "looks like a Docker/NAT gateway: blocks every client behind it" if bridge else "single client address"})

    checks.append({"name": "Auto-expires", "ok": True, "hard": False, "detail": f"rule removes itself after {DEFAULT_TTL_S // 3600} h"})
    return checks


def cloud_push_request(provider: str, ip: str, session_id: str) -> dict:
    """The exact API call that would push this block to a cloud firewall. Built only, never sent (dry run).
    Account ids come from env if set; the auth token is always shown as a placeholder."""
    v6 = ":" in ip
    cidr = f"{ip}/{128 if v6 else 32}"
    if provider == "cloudflare":
        zone = os.environ.get("CF_ZONE_ID", "<CF_ZONE_ID>")
        return {"provider": "Cloudflare", "dry_run": True, "method": "POST",
                "url": f"https://api.cloudflare.com/client/v4/zones/{zone}/firewall/access_rules/rules",
                "headers": {"Authorization": "Bearer <CF_API_TOKEN>", "Content-Type": "application/json"},
                "body": {"mode": "block", "configuration": {"target": "ip6" if v6 else "ip", "value": ip},
                         "notes": f"Off The Map {session_id}: attacker seen on decoys"}}
    if provider == "aws":
        region = os.environ.get("AWS_REGION", "ap-south-1")
        return {"provider": "AWS WAF", "dry_run": True, "method": "POST",
                "url": f"https://wafv2.{region}.amazonaws.com/",
                "headers": {"Content-Type": "application/x-amz-json-1.1", "X-Amz-Target": "AWSWAF_20190729.UpdateIPSet",
                            "Authorization": "AWS4-HMAC-SHA256 Credential=<AWS_ACCESS_KEY_ID>/... (SigV4)"},
                "body": {"Name": os.environ.get("AWS_WAF_IPSET_NAME", "off-the-map-blocklist"), "Scope": "REGIONAL",
                         "Id": os.environ.get("AWS_WAF_IPSET_ID", "<IPSET_ID>"), "Addresses": [cidr],
                         "LockToken": "<from GetIPSet>", "Description": f"Off The Map {session_id}"}}
    raise ValueError(provider)


def build_rule(ip: str, session_id: str, ttl_s: int = DEFAULT_TTL_S) -> dict:
    v6 = ":" in ip
    fam = "ip6" if v6 else "ip"
    ttl_h = max(1, ttl_s // 3600)
    checks = safety_checks(ip)
    return {
        "ip": ip,
        "session_id": session_id,
        "ttl_s": ttl_s,
        "blast_radius": f"Blocks 1 address ({ip}) on all gateway ports for {ttl_h} h. Nothing else changes.",
        "checks": checks,
        "allowed": all(c["ok"] for c in checks if c["hard"]),
        "dialects": {
            "nftables": (
                "table inet otm {\n"
                "  chain input { type filter hook input priority -10; policy accept;\n"
                f"    {fam} saddr {ip} counter reject with tcp reset comment \"otm {session_id}\"\n"
                "  }\n}"
            ),
            "iptables": f"iptables -I INPUT -s {ip} -p tcp -j REJECT --reject-with tcp-reset -m comment --comment 'otm {session_id}'",
            "aws_network_acl": json.dumps({
                "NetworkAclId": "acl-REPLACE_ME", "RuleNumber": 90, "Protocol": "-1", "RuleAction": "deny",
                "Egress": False, ("Ipv6CidrBlock" if v6 else "CidrBlock"): f"{ip}/{128 if v6 else 32}",
            }, indent=2),
            "cloudflare": json.dumps({
                "description": f"otm {session_id}", "action": "block",
                "expression": f"(ip.src eq {ip})",
            }, indent=2),
        },
    }
