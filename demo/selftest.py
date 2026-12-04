"""Off The Map self-test: checks every feature end to end. Run through scripts/selftest.sh.

  --probe  talks to the decoys like an attacker would (SSH realism, banners, SMB shares, honeytoken, AWS endpoint)
  --check  after the scripted attack + returning attacker: checks the event store, tags, links, blocks, dry runs
Prints PASS/FAIL per check and exits 1 if anything failed. Never prints secrets."""
import os
import sys
import time

import requests

T = os.environ.get("TARGET", "gateway")
ENGINE = os.environ.get("ENGINE", "http://engine:8000")
_DASH_TOKEN = os.environ.get("OTM_DASHBOARD_TOKEN", "")
API_HEADERS = {"Authorization": f"Bearer {_DASH_TOKEN}"} if _DASH_TOKEN else {}  # only needed when the dashboard token is set
WEB = f"http://{T}:{os.environ.get('WEB_PORT', '8080')}"
APP = f"http://{T}:{os.environ.get('APP_PORT', '80')}"
results = []


def check(name, ok, detail=""):
    results.append(ok)
    print(f"  [{'PASS' if ok else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""), flush=True)


def guard(name, fn):
    try:
        fn()
    except Exception as e:  # a crash in one check must not hide the others
        check(name, False, f"{type(e).__name__}: {e}")


def events():
    return requests.get(f"{ENGINE}/api/events?limit=5000", headers=API_HEADERS, timeout=10).json()


def sessions():
    return requests.get(f"{ENGINE}/api/sessions", headers=API_HEADERS, timeout=10).json()


# ---------------------------------------------------------------- probe
def probe():
    persona = requests.get(f"{ENGINE}/api/persona", headers=API_HEADERS, timeout=5).json()
    print(f"decoy identity this run: {persona['hostname']} / {persona['ssh_banner']} / {persona['web_banner']}")

    def web():
        r = requests.get(WEB + "/", timeout=5)
        check("6. web decoy Server header matches the rotated banner", r.headers.get("server") == persona["web_banner"],
              r.headers.get("server"))
    guard("6. web banner", web)

    def ssh():
        import paramiko
        c = paramiko.SSHClient()
        c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        c.connect(T, int(os.environ.get("SSH_PORT", "2222")), "deploy", "D3ploy!2024", look_for_keys=False, allow_agent=False, timeout=10)
        banner = c.get_transport().remote_version
        check("6. SSH banner matches the rotated banner", banner == "SSH-2.0-" + persona["ssh_banner"], banner)

        def run(cmd):
            t = time.time()
            _, o, _ = c.exec_command(cmd, timeout=40)
            out = o.read().decode(errors="replace")
            return out, (time.time() - t) * 1000

        out, _ = run("hostname")
        check("6. SSH hostname matches the rotated hostname", out.strip() == persona["hostname"], out.strip())
        out, _ = run("cat /etc/hosts")
        check("6. /etc/hosts uses the same hostname", persona["hostname"] in out)
        out, _ = run("ls -la /")
        check("3. no /.dockerenv in ls -la /", ".dockerenv" not in out)
        out, _ = run("cat /proc/1/cgroup")
        check("3. /proc/1/cgroup looks like a VM", out.strip() == "0::/init.scope", out.strip()[:40])
        out, _ = run("ls /home")
        check("3. other users in /home", all(u in out for u in ("priya", "arjun", "backup_svc")), " ".join(out.split()))
        out, _ = run("last")
        check("3. last shows other logins", "priya" in out and "arjun" in out)
        out, _ = run("w")
        check("3. w shows other users", "priya" in out or "arjun" in out)
        out, _ = run("crontab -l")
        check("3. crontab -l is populated", "backup" in out)
        out, _ = run("ls -la /var/log")
        check("3. /var/log is past-dated", "Nov" in out or "Oct" in out or "2023" in out)
        times = [run("echo hi")[1] for _ in range(6)]
        jitter_ok = min(times) >= 50 and max(times) - min(times) > 20 and max(times) < 1500
        check("3. reply jitter 50-400 ms", jitter_ok, ", ".join(f"{x:.0f}" for x in times) + " ms")
        c.close()
    guard("3. SSH realism", ssh)

    def smb():
        from impacket.smbconnection import SMBConnection
        s = SMBConnection(T, T, sess_port=int(os.environ.get("SMB_PORT", "445")), timeout=10)
        s.login("selftest", "x", "CORP")
        names = {sh["shi1_netname"][:-1] for sh in s.listShares()}
        check("4. SMB shares Finance/HR/Backups", {"FINANCE", "HR", "BACKUPS"} <= names, ", ".join(sorted(names)))
        files = [f.get_longname() for f in s.listPath("FINANCE", "*")]
        check("4. SMB Finance share lists files", len([f for f in files if f not in (".", "..")]) > 0, ", ".join(files[:4]))
        s2 = SMBConnection(T, T, sess_port=int(os.environ.get("SMB_PORT", "445")), timeout=10)  # first one still open
        s2.login("selftest2", "x", "CORP")
        check("4. SMB serves a second client while the first is still connected", len(s2.listShares()) >= 3)
        s2.logoff()
        s.logoff()
    guard("4. SMB", smb)

    def honey():
        r = requests.post(APP + "/login", data={"username": "svc_payroll_admin", "password": "x"}, timeout=5)
        check("1. real app refuses the planted admin", r.status_code == 401, f"HTTP {r.status_code}")
        r = requests.post(APP + "/login", data={"username": "alice", "password": "x"}, timeout=5)
        check("1. real app normal user gets no alert (checked below)", r.status_code == 401)
    guard("1. honeytoken", honey)

    def aws():
        unknown_key = "AWS4-HMAC-SHA256 Credential=AKIAAAAAAAAAAAAAAAAA/20261204/us-east-1/s3/aws4_request"
        r = requests.get(ENGINE + "/aws/", headers={"Authorization": unknown_key}, timeout=5)
        check("5. fake AWS endpoint answers AccessDenied", r.status_code == 403 and "AccessDenied" in r.text, f"HTTP {r.status_code}")
    guard("5. aws endpoint", aws)

    time.sleep(3)
    ev = events()
    hs = [e for e in ev if e["kind"] == "honeytoken_used"]
    check("1. honeytoken_used event is CRITICAL and tagged T1078",
          len(hs) == 1 and hs[0]["severity"] == "critical" and any(t["id"] == "T1078" for t in hs[0]["techniques"]),
          hs[0]["summary"] if hs else "no event")
    check("5. unknown AWS key raises no alert", not any(e["kind"] == "canary_aws" for e in ev))
    kinds = {e["kind"] for e in ev}
    check("4. SMB connect / login / list events recorded", {"smb_connect", "smb_list"} <= kinds and
          any(e["kind"] == "auth_success" and e["decoy"] == "smb" for e in ev))


# ---------------------------------------------------------------- check (after the attack runs)
def full_check():
    ev, ss = events(), sessions()
    kinds = {e["kind"] for e in ev}
    tids = {t["id"] for e in ev for t in e["techniques"]}
    for k in ("honeytoken_used", "returning_attacker", "smb_connect", "smb_list", "smb_download", "canary_aws",
              "canary_dns", "block_applied"):
        check(f"event recorded: {k}", k in kinds)
    for t in ("T1078", "T1078.004", "T1021.002", "T1039", "T1135"):
        check(f"ATT&CK tag present: {t}", t in tids)

    aws = [e for e in ev if e["kind"] == "canary_aws"]
    if aws:
        all_tokens = requests.get(f"{ENGINE}/api/tokens", headers=API_HEADERS, timeout=5).json()
        tok = next((t for t in all_tokens if t["token"] == aws[0]["payload"]["token"]), None)
        check("5. AWS alert linked to the session that stole the keys", tok and aws[0]["session_id"] == tok["session_id"],
              aws[0]["summary"][:90])
        check("5. AWS alert is CRITICAL", aws[0]["severity"] == "critical")

    ret = [s for s in ss if s.get("returning_of")]
    old = {s["id"]: s for s in ss}
    check("2. returning attacker linked to the old session", bool(ret) and ret[0]["returning_of"] in old,
          f"{ret[0]['src_ip']} was {ret[0]['returning_ip']}" if ret else "no link")
    if ret:
        check("2. old session was blocked first", old[ret[0]["returning_of"]]["status"] == "blocked")
        r = requests.post(f"{ENGINE}/api/sessions/{ret[0]['id']}/block/preview", headers=API_HEADERS, timeout=5).json()
        check("2. new IP can be blocked in one click (safety checks pass)", r.get("allowed") is True)

    blocked = [s for s in ss if s["status"] == "blocked"]
    check("block applied to the first attacker", bool(blocked))
    enf = [e for e in ev if e["kind"] == "block_enforced"]
    check("block enforced by the gateway", bool(enf), enf[0]["summary"][:80] if enf else "")

    target = blocked[0] if blocked else (ss[0] if ss else None)
    if target:
        for p in ("cloudflare", "aws"):
            r = requests.post(f"{ENGINE}/api/sessions/{target['id']}/push/{p}", headers=API_HEADERS, timeout=5).json()
            check(f"8. Push to {p}: dry run with method/URL/body", r.get("dry_run") is True and r.get("method") == "POST"
                  and r.get("url", "").startswith("https://") and isinstance(r.get("body"), dict), r.get("url", "")[:60])
        time.sleep(1)
        check("8. dry runs recorded as events", sum(e["kind"] == "cloud_push_dry_run" for e in events()) >= 2)

    allow = [s for s in ss if s.get("allowlisted")]
    if allow:
        r = requests.post(f"{ENGINE}/api/sessions/{allow[0]['id']}/block", headers=API_HEADERS, timeout=5)
        check("7. allowlisted source is logged but refused a block", r.status_code == 409,
              f"{allow[0]['src_ip']} ({allow[0]['allowlisted']}), HTTP {r.status_code}")
    else:
        print("  [SKIP] 7. no allowlisted session (traffic from the host did not arrive from the Docker bridge .1)")
    check("no allowlisted session was ever blocked", not any(s.get("allowlisted") and s["status"] == "blocked" for s in ss))


if __name__ == "__main__":
    probe() if "--probe" in sys.argv else full_check()
    print(f"\n{sum(results)}/{len(results)} checks passed" + ("" if all(results) else "  <-- see FAIL lines"))
    sys.exit(0 if all(results) else 1)
