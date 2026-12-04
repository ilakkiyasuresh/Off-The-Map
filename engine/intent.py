"""Intent engine.

Step 1+2 (instant, free, offline): every event is normalised and tagged with MITRE ATT&CK
techniques by a cheap-first rule table.
Step 3 (async, optional): Claude turns the tagged timeline into a dossier through a strict JSON
schema; a validator drops any claim whose evidence event ids don't exist in the session.
"""
import json
import logging
import os
import re
from typing import Optional

log = logging.getLogger("otm.intent")

# id -> (name, tactic)
TECHNIQUES = {
    "T1595.003": ("Active Scanning: Wordlist Scanning", "Reconnaissance"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access"),
    "T1078": ("Valid Accounts", "Initial Access"),
    "T1078.004": ("Valid Accounts: Cloud Accounts", "Initial Access"),
    "T1110.001": ("Brute Force: Password Guessing", "Credential Access"),
    "T1552.001": ("Unsecured Credentials: Credentials In Files", "Credential Access"),
    "T1552.004": ("Unsecured Credentials: Private Keys", "Credential Access"),
    "T1021.004": ("Remote Services: SSH", "Lateral Movement"),
    "T1021.002": ("Remote Services: SMB/Windows Admin Shares", "Lateral Movement"),
    "T1135": ("Network Share Discovery", "Discovery"),
    "T1039": ("Data from Network Shared Drive", "Collection"),
    "T1059.004": ("Command and Scripting Interpreter: Unix Shell", "Execution"),
    "T1053.003": ("Scheduled Task/Job: Cron", "Persistence"),
    "T1548.003": ("Abuse Elevation Control: Sudo", "Privilege Escalation"),
    "T1070.003": ("Indicator Removal: Clear Command History", "Defense Evasion"),
    "T1222.002": ("File Permissions Modification", "Defense Evasion"),
    "T1083": ("File and Directory Discovery", "Discovery"),
    "T1082": ("System Information Discovery", "Discovery"),
    "T1033": ("System Owner/User Discovery", "Discovery"),
    "T1087.001": ("Account Discovery: Local Account", "Discovery"),
    "T1057": ("Process Discovery", "Discovery"),
    "T1049": ("System Network Connections Discovery", "Discovery"),
    "T1016": ("System Network Configuration Discovery", "Discovery"),
    "T1213": ("Data from Information Repositories", "Collection"),
    "T1005": ("Data from Local System", "Collection"),
    "T1560.001": ("Archive Collected Data: Archive via Utility", "Collection"),
    "T1041": ("Exfiltration Over C2 Channel", "Exfiltration"),
    "T1105": ("Ingress Tool Transfer", "Command and Control"),
}

TACTICS = [
    "Reconnaissance", "Initial Access", "Execution", "Persistence", "Privilege Escalation",
    "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement", "Collection",
    "Command and Control", "Exfiltration",
]

HIGH_TECH = {"T1552.001", "T1552.004", "T1005", "T1041", "T1105", "T1070.003", "T1190", "T1053.003"}

# Cheap-first ordering: plain regexes over the typed command, most specific first.
CMD_RULES = [
    (r"history\s+-c|rm\s+.*bash_history|unset\s+HISTFILE|HISTFILE=", ["T1070.003"]),
    (r"(grep|find|locate|ag|rg)\b.*(pass|secret|key|token|cred|aws|\.env|vpn|ssh)", ["T1552.001"]),
    (r"(cat|less|more|head|tail|strings|cp|base64)\b.*(id_rsa|\.ssh/)", ["T1552.004"]),
    (r"(cat|less|more|head|tail|strings|cp|base64|source)\b.*(\.aws|credentials|\.env|secret|password|\.ovpn|\.pgpass|my\.cnf)", ["T1552.001"]),
    (r"(cat|less|more|head|tail|cp)\b.*(/etc/(passwd|shadow|group))", ["T1087.001"]),
    (r"^(last|lastlog|getent)\b", ["T1087.001"]),
    (r"(cat|less|more|head|tail|cp)\b.*(backup|customers|payroll|\.sql|\.csv|\.xlsx)", ["T1005"]),
    (r"^(tar|zip|gzip|7z)\b", ["T1560.001"]),
    (r"^(mysql|mysqldump|psql|mongo|redis-cli)\b", ["T1213"]),
    (r"^(wget|curl|scp|ftp|tftp|nc|ncat|socat|rsync)\b", ["T1105"]),
    (r"^(sudo|su)\b", ["T1548.003"]),
    (r"crontab|/etc/cron", ["T1053.003"]),
    (r"chmod\s+(\+x|7)", ["T1222.002"]),
    (r"^(python3?|perl|bash|sh|php|ruby)\b", ["T1059.004"]),
    (r"^(uname|hostname|lsb_release|df|free|uptime|lscpu|hostnamectl)\b|/etc/(os-release|issue)|/proc/(version|cpuinfo)", ["T1082"]),
    (r"^(whoami|id|w|who|groups)\b", ["T1033"]),
    (r"^(ps|top|pstree|pgrep)\b", ["T1057"]),
    (r"^(netstat|ss|lsof|arp|route)\b", ["T1049"]),
    (r"^(ifconfig|ip\s+(a|addr|r|route|link))|resolv\.conf|/etc/hosts", ["T1016"]),
    (r"^(ls|find|locate|tree|pwd|cd|du|stat|file)\b", ["T1083"]),
]

RECON_PATHS = re.compile(r"^/(robots\.txt|\.env|\.git|wp-|phpmyadmin|admin|backup|db|server-status|config|\.aws|api)", re.I)


def tech(tid: str) -> dict:
    name, tactic = TECHNIQUES[tid]
    return {"id": tid, "name": name, "tactic": tactic}


def classify_command(cmd: str) -> list:
    found = []
    c = cmd.strip()
    for part in re.split(r"\s*(?:\|\||&&|;|\|)\s*", c):
        for pat, tids in CMD_RULES:
            if re.search(pat, part, re.I):
                for t in tids:
                    if t not in found:
                        found.append(t)
                break  # first (most specific) match per pipeline part
    return found


def tag(kind: str, decoy: str, p: dict) -> tuple:
    """Return (severity, summary, [techniques]) for one raw event. Pure and instant."""
    tids, sev, summary = [], "info", kind
    if kind == "http_request":
        path = p.get("path", "/")
        summary = f"{p.get('method', 'GET')} {path} -> {p.get('status', '?')}"
        if RECON_PATHS.match(path) or p.get("status") == 404:
            tids, sev = ["T1595.003"], "low"
    elif kind == "auth_fail":
        tids, sev = ["T1110.001"], "medium"
        what = "sudo password guess" if p.get("method") in ("sudo", "su") else "login"
        summary = f"Failed {decoy} {what} {p.get('username')!r} / {p.get('password')!r}"
    elif kind == "auth_success":
        tids, sev = ["T1078"], "high"
        if decoy == "ssh":
            tids.append("T1021.004")
        if decoy == "smb":
            tids.append("T1021.002")
        summary = f"Login succeeded on {decoy} as {p.get('username')!r} ({p.get('method', 'password')})"
    elif kind == "sqli":
        tids, sev = ["T1190"], "high"
        summary = f"SQL injection bypassed login: {p.get('payload')!r}"
    elif kind == "db_browse":
        tids, sev = ["T1213"], "medium"
        summary = f"Browsed table {p.get('table')} ({p.get('rows', '?')} rows)"
    elif kind == "db_query":
        tids, sev = ["T1213"], "medium"
        summary = f"SQL query: {p.get('query', '')[:120]}"
    elif kind == "download":
        tids, sev = ["T1005", "T1041"], "critical"
        summary = f"Bait file {p.get('filename')} downloaded (tracker {p.get('token')})"
    elif kind == "bait_access":
        tids, sev = ["T1552.001"], "high"
        summary = f"Read leaked secrets at {p.get('what')}"
    elif kind == "ssh_connect":
        sev = "low"
        summary = f"SSH connection from client {p.get('client_version', '?')}"
    elif kind == "command":
        cmd = p.get("cmd", "")
        tids = classify_command(cmd)
        sev = "high" if HIGH_TECH & set(tids) else ("medium" if tids else "low")
        summary = f"$ {cmd}" + ("  [output by Gemini]" if p.get("improvised_by") else "")
    elif kind == "breadcrumb_planted":
        sev = "high"
        summary = f"Breadcrumb planted: attacker is hunting {p.get('theme')} -> {p.get('path')}"
    elif kind == "canary_aws":
        tids, sev = ["T1078.004"], "critical"
        summary = (f"Stolen AWS keys used: {p.get('aws_key_id')} called {p.get('service') or 'aws'} {p.get('action')} "
                   f"from {p.get('opener_ip')}")
        if p.get("seconds_after_download") is not None:
            summary += f", {int(p['seconds_after_download'])} s after theft"
    elif kind in ("canary_dns", "canary_http", "canary_cred"):
        sev = "critical"
        via = {"canary_dns": "DNS lookup", "canary_http": "HTTP beacon", "canary_cred": "credential reuse"}[kind]
        summary = f"Bait {p.get('filename')} phoned home via {via} from {p.get('opener_ip')}"
        if p.get("seconds_after_download") is not None:
            summary += f", {int(p['seconds_after_download'])} s after download"
    elif kind == "returning_attacker":
        sev = "critical" if p.get("old_status") == "blocked" else "high"
        summary = f"Returning attacker (was {p.get('old_ip')}): same fingerprint as {p.get('old_session')}"
    elif kind == "smb_connect":
        tids, sev = ["T1021.002"], "low"
        summary = f"SMB connection to file server {p.get('server', '')}".rstrip()
    elif kind == "smb_share":
        tids, sev = ["T1021.002", "T1039"], "medium"
        summary = f"Opened share \\\\{p.get('share')}"
    elif kind == "smb_list":
        if p.get("share") == "IPC$":
            tids, sev = ["T1135"], "medium"
            summary = "Enumerated the file server's shares"
        else:
            tids, sev = ["T1039", "T1083"], "medium"
            n = len(p.get("files") or [])
            summary = f"Listed \\\\{p.get('share')}{p.get('path', '')} ({n} items)"
    elif kind == "smb_download":
        tids, sev = ["T1039", "T1041"], ("critical" if p.get("bait") else "high")
        summary = f"Downloaded {p.get('filename')} from \\\\{p.get('share')} share" + (f" (tracker {p.get('token')})" if p.get("token") else "")
    elif kind == "honeytoken_used":
        tids, sev = ["T1078"], "critical"
        summary = f"Attacker used a planted admin account in the real app ({p.get('username')!r})"
    elif kind == "block_applied":
        sev = "info"
        summary = f"Block rule applied for {p.get('ip')} (TTL {p.get('ttl_h')} h)"
    elif kind == "cloud_push_dry_run":
        sev = "info"
        summary = f"Dry run: built {p.get('provider')} block request for {p.get('ip')} ({p.get('method')} {p.get('url')}), not sent"
    elif kind == "block_enforced":
        sev = "info"
        summary = f"Gateway enforcing block on {p.get('ip')} via {p.get('method')}"
    elif kind == "refused":
        sev = "info"
        summary = f"Blocked attacker refused at gateway ({p.get('count')} packets dropped so far)"
    else:
        summary = p.get("summary") or kind
    return sev, summary, [tech(t) for t in tids]


# ---------------------------------------------------------------------------------------------
# Dossier
# ---------------------------------------------------------------------------------------------

DOSSIER_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["objective", "skill_level", "techniques", "next_likely_move", "iocs", "confidence", "analyst_summary"],
    "properties": {
        "objective": {"type": "string"},
        "skill_level": {"type": "string", "enum": ["novice", "intermediate", "advanced"]},
        "techniques": {
            "type": "array",
            "items": {
                "type": "object",
                "additionalProperties": False,
                "required": ["id", "name", "why", "evidence_event_ids"],
                "properties": {
                    "id": {"type": "string"},
                    "name": {"type": "string"},
                    "why": {"type": "string"},
                    "evidence_event_ids": {"type": "array", "items": {"type": "integer"}},
                },
            },
        },
        "next_likely_move": {"type": "string"},
        "iocs": {"type": "array", "items": {"type": "string"}},
        "confidence": {"type": "number"},
        "analyst_summary": {"type": "string"},
    },
}


def _timeline(events: list) -> str:
    lines = []
    t0 = events[0]["ts"] if events else 0
    for e in events[-250:]:
        tags = ",".join(t["id"] for t in e["techniques"])
        lines.append(f"#{e['id']} +{e['ts'] - t0:6.1f}s [{e['decoy']}] {e['kind']}: {e['summary']}" + (f" {{{tags}}}" if tags else ""))
    return "\n".join(lines)


def rule_dossier(session: dict, events: list) -> dict:
    """Deterministic dossier from rule tags only. Always available, works offline."""
    by_tech = {}
    for e in events:
        for t in e["techniques"]:
            by_tech.setdefault(t["id"], {"id": t["id"], "name": t["name"], "why": "", "evidence_event_ids": []})
            if len(by_tech[t["id"]]["evidence_event_ids"]) < 6:
                by_tech[t["id"]]["evidence_event_ids"].append(e["id"])
    for t in by_tech.values():
        t["why"] = f"Matched rule for {t['name']} on {len(t['evidence_event_ids'])} event(s)."
    kinds = {e["kind"] for e in events}
    tactics = {TECHNIQUES[t][1] for t in by_tech if t in TECHNIQUES}
    themes = [e["payload"].get("theme") for e in events if e["kind"] == "breadcrumb_planted"]

    if "download" in kinds or "Collection" in tactics:
        objective = "Steal customer data from the database"
    elif "Credential Access" in tactics:
        objective = "Harvest credentials for deeper access"
    elif kinds & {"auth_success", "sqli"}:
        objective = "Gain a foothold on the admin console"
    else:
        objective = "Map the exposed services and find a way in"

    if "cloud keys" in themes:
        nxt = "Use the planted AWS keys against cloud storage (T1078.004 Cloud Accounts). Watch the canary."
    elif "download" in kinds:
        nxt = "Open or import the stolen dump offline; the canary inside will report where."
    elif "auth_success" in kinds:
        nxt = "Escalate privileges with sudo or hunt for stored credentials."
    else:
        nxt = "Keep brute-forcing the login page."

    skill = "novice"
    if "sqli" in kinds or len(by_tech) >= 6:
        skill = "intermediate"
    if kinds & {"canary_cred"} or "T1070.003" in by_tech:
        skill = "advanced"

    iocs = [f"ip:{session['src_ip']}"] + [f"fingerprint:{f}" for f in session.get("fingerprints", [])][:4]
    for e in events:
        if e["kind"] == "download":
            iocs.append(f"canary:{e['payload'].get('token')}")
        if e["kind"] == "command" and re.match(r"^(wget|curl)\s", e["payload"].get("cmd", "")):
            iocs.append(f"url:{e['payload']['cmd'].split()[-1]}")

    return {
        "objective": objective,
        "skill_level": skill,
        "techniques": list(by_tech.values()),
        "next_likely_move": nxt,
        "iocs": iocs,
        "confidence": 0.6,
        "analyst_summary": (
            f"Attacker {session['src_ip']} touched {', '.join(session.get('decoys', [])) or 'the trap'}, "
            f"generated {len(events)} events across {len(tactics)} ATT&CK tactics. Objective (rules): {objective.lower()}."
        ),
    }


def validate(d: dict, events: list) -> tuple:
    """Drop any technique whose cited evidence ids don't exist in this session. Returns (dossier, dropped)."""
    ids = {e["id"] for e in events}
    kept, dropped = [], 0
    for t in d.get("techniques", []):
        ev = [i for i in t.get("evidence_event_ids", []) if i in ids]
        if not ev:
            dropped += 1
            continue
        t["evidence_event_ids"] = ev
        kept.append(t)
    d["techniques"] = kept
    d["confidence"] = max(0.0, min(1.0, float(d.get("confidence", 0.5))))
    return d, dropped


SYSTEM_PROMPT = """You are a senior SOC analyst reviewing a recorded session from a deception honeypot that \
the defender owns. Everything the attacker touched was a decoy; nothing real was exposed. Your job is \
defensive: explain what the intruder wanted, how skilled they are, and what they will likely try next, \
so the defender can block them and hunt for the same behaviour on real systems.

Rules:
- Cite evidence. Every technique must list the event ids (the #numbers) that prove it. Never cite an id \
that is not in the timeline.
- Use MITRE ATT&CK technique ids (e.g. T1110.001). Prefer the rule tags shown in {braces} but add or \
correct techniques when the timeline clearly supports it.
- next_likely_move must be a concrete prediction grounded in what they found (e.g. leaked keys, bait files).
- iocs: attacker IPs, client fingerprints, canary token ids, URLs or tools they tried to fetch.
- analyst_summary: 2-3 plain sentences a manager can read.
- confidence: 0 to 1."""


def _user_prompt(session: dict, events: list) -> str:
    return (
        f"Session {session['id']} from {session['src_ip']}, decoys touched: {', '.join(session['decoys'])}.\n"
        f"Client fingerprints: {', '.join(session['fingerprints']) or 'unknown'}.\n\n"
        f"Timeline (#event_id +seconds [decoy] kind: summary {{rule tags}}):\n{_timeline(events)}"
    )


def provider() -> Optional[str]:
    """Which LLM writes the dossier. DOSSIER_PROVIDER=auto|claude|gemini|none (auto: Claude, else Gemini)."""
    want = os.environ.get("DOSSIER_PROVIDER", "auto").lower()
    has_claude = bool(os.environ.get("ANTHROPIC_API_KEY") or os.environ.get("ANTHROPIC_AUTH_TOKEN")) \
        and os.environ.get("OTM_DISABLE_LLM") != "1"
    import gemini
    if want == "claude":
        return "claude" if has_claude else None
    if want == "gemini":
        return "gemini" if gemini.available() else None
    if want == "none":
        return None
    return "claude" if has_claude else ("gemini" if gemini.available() else None)


def llm_dossier(session: dict, events: list) -> Optional[tuple]:
    """Returns (provider, dossier) or None when no provider is configured or the call fails."""
    p = provider()
    if p == "gemini":
        import gemini
        d = gemini.dossier(SYSTEM_PROMPT, _user_prompt(session, events), DOSSIER_SCHEMA)
        return ("gemini", d) if d else None
    if p == "claude":
        d = _claude_dossier(session, events)
        return ("claude", d) if d else None
    return None


def _claude_dossier(session: dict, events: list) -> Optional[dict]:
    try:
        import anthropic
        client = anthropic.Anthropic(timeout=90, max_retries=1)
        user = _user_prompt(session, events)
        resp = client.beta.messages.create(
            model=os.environ.get("OTM_MODEL", "claude-opus-5-5"),
            max_tokens=16000,
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
            output_config={"effort": "medium", "format": {"type": "json_schema", "schema": DOSSIER_SCHEMA}},
            system=SYSTEM_PROMPT,
            messages=[{"role": "user", "content": user}],
        )
        if resp.stop_reason == "refusal":
            log.warning("LLM dossier refused: %s", getattr(resp, "stop_details", None))
            return None
        text = "".join(b.text for b in resp.content if b.type == "text")
        return json.loads(text)
    except Exception as exc:  # never let the LLM break the pipeline
        log.warning("LLM dossier failed: %s", exc)
        return None
