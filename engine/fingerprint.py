"""Returning-attacker detection.

Every session gets a behavioural fingerprint built from what its events reveal:
  * the SSH client version string (``ssh:SSH-2.0-...``),
  * the HTTP user-agent (``ua:...``),
  * tool signatures seen in user-agents, SSH banners or typed commands (sqlmap, nmap, hydra, ...),
  * typing cadence: the median gap between shell commands.
When a session from a NEW address matches an earlier (known or blocked) session closely enough, the
engine links them and flags "Returning attacker (was <old IP>)".
"""
import re
import statistics

TOOLS = {
    "sqlmap": r"sqlmap", "nmap": r"\bnmap\b|nmap scripting engine", "hydra": r"\bhydra\b", "nikto": r"\bnikto\b",
    "gobuster": r"gobuster", "dirb": r"\bdirb\b|dirbuster", "ffuf": r"\bffuf\b", "wfuzz": r"wfuzz",
    "masscan": r"masscan", "zgrab": r"zgrab", "metasploit": r"metasploit|msfconsole", "curl": r"\bcurl/",
    "wget": r"\bwget/", "python-requests": r"python-requests", "paramiko": r"paramiko", "libssh": r"libssh",
    "go-http": r"go-http-client", "kali": r"kali linux", "impacket": r"impacket", "smbclient": r"smbclient",
}
MIN_SCORE = 3


def new_profile() -> dict:
    return {"ssh": set(), "ua": set(), "tools": set(), "t": []}


def update(prof: dict, ev: dict):
    fp = ev.get("fingerprint") or ""
    p = ev.get("payload") or {}
    text = " ".join(str(x) for x in (fp, p.get("user_agent", ""), p.get("client_version", ""), p.get("cmd", "")))
    if fp.startswith("ssh:"):
        prof["ssh"].add(fp)
    elif fp.startswith("ua:"):
        prof["ua"].add(fp)
    for name, rx in TOOLS.items():
        if re.search(rx, text, re.I):
            prof["tools"].add(name)
    if ev.get("kind") == "command" and isinstance(p.get("t"), (int, float)):
        prof["t"].append(float(p["t"]))


def cadence(prof: dict):
    t = sorted(prof["t"])
    gaps = [b - a for a, b in zip(t, t[1:], strict=False) if 0 < b - a < 120]
    return statistics.median(gaps) if len(gaps) >= 3 else None


def score(a: dict, b: dict) -> tuple:
    """(score, [what matched]) between two profiles."""
    why, s = [], 0
    if a["ssh"] & b["ssh"]:
        s += 2
        why.append("SSH client " + sorted(a["ssh"] & b["ssh"])[0][4:])
    if a["ua"] & b["ua"]:
        s += 2
        why.append("user-agent " + sorted(a["ua"] & b["ua"])[0][3:60])
    shared = sorted(a["tools"] & b["tools"])
    if shared:
        s += min(2, len(shared))
        why.append("tools " + ", ".join(shared))
    ca, cb = cadence(a), cadence(b)
    if ca and cb and abs(ca - cb) <= 0.35 * max(ca, cb):
        s += 1
        why.append(f"typing cadence {ca:.1f}s vs {cb:.1f}s")
    return s, why


def summary(prof: dict) -> dict:
    c = cadence(prof)
    return {"ssh": sorted(x[4:] for x in prof["ssh"]), "ua": sorted(x[3:] for x in prof["ua"]),
            "tools": sorted(prof["tools"]), "cadence_s": round(c, 2) if c else None}
