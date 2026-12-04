# Off The Map · Living Hacker Trap

An active deception honeynet. Off The Map exposes believable decoys (an admin console, a database browser,
an SSH box and a Windows file share), keeps the intruder sealed inside them, records every move, grows the bait they are
hunting for, follows stolen files out of the building, and hands the defender a cited ATT&CK dossier
plus a one-click block rule that really blocks.

**Headline metric:** time from first touch to block, shown live on the dashboard.

## Run it

```bash
cp .env.example .env              # add GEMINI_API_KEY (and optionally ANTHROPIC_API_KEY)
docker compose up --build         # one command, ~1-2 min the first time
```

| What | Where |
|---|---|
| Defender dashboard | http://localhost:8000 |
| Decoy admin console (lure) | http://localhost:8080 |
| Decoy SSH (lure) | `ssh deploy@localhost -p 2222` |
| Decoy Windows file share, SMB (lure) | `smbclient -L //localhost -p 1445 -U deploy` (container port 445) |
| The "real" app being protected | http://localhost:8088 (staff sign-in at `/login`) |
| Fake AWS API (stolen keys point here) | http://localhost:8000/aws |
| Canary DNS | `localhost:15353/udp` (container port 5353; 15353 avoids clashes on Windows) |

### Scripted demo attack

```bash
./scripts/demo.sh                 # resets data, runs the attacker; YOU click Block on the dashboard
./scripts/demo.sh --auto-block    # unattended rehearsal: the script clicks Block too
./scripts/demo.sh --fast          # no dramatic pauses
./scripts/reset.sh                # wipe demo data in 1 s
./scripts/selftest.sh             # checks all features end to end (~1 min), prints PASS/FAIL per check
```

The attacker runs in its own container (`docker compose --profile demo run --rm attacker`), so its
traffic comes from a real, distinct IP that the block rule can target. It:

1. probes the console (`/robots.txt`, `/.env`, `/admin`, `/backup`, ...) and checks the real app works,
2. brute-forces the login, then gets in with `admin' OR 1=1--`,
3. browses the DB, reads the leaked SSH password in *Deployment settings*, exports `customers_backup.sql`,
4. SSHes in, runs discovery, `grep -ri aws .` (and Off The Map plants `~/.aws/credentials` for the next `ls`),
   tries `sudo`, `wget`, `history -c`,
5. connects to the SMB file server on 445, lists the shares and downloads `acme_prod_2024-12-03.sql` and
   `Vendor_Bank_Details.txt` from `FINANCE` / `BACKUPS`,
6. tries the planted payroll admin `svc_payroll_admin` on the **real** app's `/login` (honeytoken),
7. "opens" the stolen dump elsewhere (does the DNS lookup a MySQL import would do), so the bait phones home,
   and calls S3 with the stolen AWS keys,
8. keeps curling the real app until the defender clicks **Block**: then it gets `CONNECTION REFUSED`.

**Returning attacker:** after the first attacker is blocked, run
`docker compose --profile demo run --rm attacker-return` . It comes from a different network and IP
(`edge2`) with the same tools; the dashboard flags it "Returning attacker (was <old IP>)" and offers a
one-click block of the new IP.

**From a second laptop** (the plan's two-laptop demo):
`pip install requests paramiko dnslib && TARGET=<defender-laptop-ip> ENGINE=http://<ip>:8000 DNS_HOST=<ip> python demo/attack.py`
(set `APP_PORT=8088`). Open a stolen file from a third device with
`python demo/open_bait.py loot/customers_backup.sql --dns <ip>:5353`.

## Architecture

```
attacker ──► gateway (only container with published ports, enforces nftables blocks)
               ├─ :8088 ─► realapp            (backend network, internal)
               ├─ :8080 ─► decoy-web          (trap network, internal: no route out)
               ├─ :2222 ─► decoy-ssh          (trap network, PROXY protocol keeps the real IP)
               └─ :445  ─► decoy-smb          (trap network, impacket SMB2 server, PROXY protocol)
decoys ──► engine /internal/event ─► SQLite (WAL) ─► rule tagger (ATT&CK) ─► WebSocket ─► dashboard
bait file opened anywhere ─► canary-dns :5353 ─► engine (linked to the session that stole it)
dashboard "Block" ─► engine block rule (+ safety checks) ─► gateway polls ─► nft rule ─► attacker refused
```

| Folder | What |
|---|---|
| `engine/` | FastAPI collector, `gemini.py` Gemini shell improviser + dossier, `store.py` SQLite event store, `intent.py` rule tagger + dossier (Claude optional), `response.py` block rules + safety checks, WebSocket fan-out, serves the dashboard |
| `decoys/` | `web.py` Acme Ops Console + DB browser, `ssh.py` asyncssh server with an emulated shell over `fakefs.py`, `smb.py` SMB file-share decoy, `bait.py` fake data, bait files and breadcrumbs, `persona.py` rotating host identity |
| `canary-dns/` | dnslib server: `<token>.cnry.offthemap.lan` lookups = a bait file was opened |
| `gateway/` | aiohttp reverse proxy + TCP proxy, nftables block enforcement and refused-packet counters |
| `realapp/` | the protected app, so the block is visible |
| `dashboard/` | React + Vite + TypeScript, xterm.js replay |
| `demo/` | scripted attacker and bait opener |
| `schema/event.schema.json` | the event contract every component speaks |

## How each requirement is met

- **Convincing decoys.** nginx/PHP headers, a real-looking login that accepts weak passwords and textbook
  SQLi, a DB browser with 48k "customers", an Ubuntu 22.04 shell with ~60 commands, MOTD, `/etc/passwd`,
  bash history, permission errors where a real box would have them.
- **100% sealed.** The decoys are emulators: nothing the attacker types is executed. They run on an
  `internal: true` Docker network (no route to the internet or the real app), read-only root, all
  capabilities dropped, no-new-privileges, CPU/memory/PID limits. `wget`/`curl`/`ssh` inside the shell fail
  with real-looking DNS/network errors because there is no network.
- **Every move recorded.** Every HTTP request, login try, SQL query, download, SSH command and its output
  is an event in SQLite, pushed live to the dashboard. Terminal sessions replay in xterm.js and export as
  asciicast v2 (`/api/sessions/<id>/cast`).
- **Bait tracking.** Every download is generated on the fly with a fresh token: a canary hostname inside a
  MySQL replication statement (fires on import), an HTTP beacon URL, and minted service credentials (fires if
  reused at any login). Opening it anywhere fires an alert linked to the session that stole it.
- **Living trap.** When the attacker searches for cloud keys, DB passwords, VPN or payroll, the shell plants
  a matching file with fresh tokens for their next `ls`.
- **Gemini makes the shell bottomless.** An emulator always runs out of commands, and a wall of
  `command not found` gives the trap away. When the attacker types something the shell doesn't emulate
  (`lsblk`, `dpkg -l | grep mysql`, `journalctl -u nginx` ...), the decoy asks the engine and the engine asks
  Google Gemini for the exact output an Ubuntu 22.04 box with this host's facts would print. The output is
  only text: nothing is executed, the decoy itself still has no internet, replies are cached per command, any
  reply that mentions honeypots/AI is discarded, and with no key it falls back to `command not found`. The
  replay marks those lines "improvised live by Gemini". Model: `GEMINI_MODEL` (default `gemini-3.6-flash`,
  falls back to `gemini-3.5-flash-lite` if that id is unavailable or over quota).
- **Intent + ATT&CK.** A cheap-first rule table tags every event instantly and offline (~25 techniques).
  *Generate dossier* builds objective / skill / next likely move. With a key set, Claude (`claude-opus-5-5`)
  or Gemini enriches it through the same strict JSON schema (`DOSSIER_PROVIDER=auto|claude|gemini`), and a validator drops any technique whose cited event
  ids do not exist in the session. Each evidence link jumps the replay to that event. The LLM is never on the
  hot path; the dossier is cached per session.
- **One-click block.** The rule comes with safety checks (allowlist, protected ranges, loopback, NAT/bridge
  warning), a blast-radius line, a 24 h TTL, and the same rule as nftables, iptables, AWS Network ACL and
  Cloudflare. Applying it adds a real nftables rule in the gateway; the attacker's next connection to the real
  app is reset, and refused packets are counted on the dashboard.

## Added features (round 2)

| Feature | How it works | Event (ATT&CK) |
|---|---|---|
| **Honeytoken admin** | `svc_payroll_admin` / `Payr0ll!Adm1n` is planted in the SSH notes and the console's settings page. The real app's `/login` always refuses it and reports it. Change the name with `OTM_HONEYTOKEN_USER`. | `honeytoken_used`, critical: "Attacker used a planted admin account in the real app" (T1078) |
| **Returning attacker** | Each session gets a fingerprint: SSH client version, User-Agent, tool signatures (sqlmap, nmap, hydra, paramiko, impacket...) and typing cadence. A new IP that scores 3+ against an earlier session is linked to it. | `returning_attacker`, critical if the old IP was blocked. Dashboard badge + banner with "Open old session" and "Block new IP" |
| **Realistic SSH** | Other users (`priya`, `arjun`, `backup_svc`) with homes and `.bash_history`, past-dated `/var/log`, `dpkg`/`apt` history, `/etc/cron.d`, `crontab -l`, `w`/`who`/`last` with other logins, 50-400 ms reply jitter, Gemini gets the last 10 commands of the session (cache per session), no `/.dockerenv`, `/proc/1/cgroup` reads `0::/init.scope` and container giveaways in AI replies are dropped. | existing `command` events |
| **SMB decoy** | Port 1445 on the host (445 in the stack). Shares `FINANCE`, `HR`, `BACKUPS`; any login works. Every bait file is generated on open with its own canary token and minted credentials. | `smb_connect`, `auth_success` (T1021.002), `smb_list` (T1135 / T1039, T1083), `smb_share`, `smb_download` (T1039, T1041; critical for bait) |
| **Fake AWS keys** | Every credential-bearing bait (`.env`, SQL dump, `~/.aws/credentials`, SMB files) carries its own `AKIA...` key and `endpoint_url = <OTM_BEACON_BASE>/aws`. Any AWS call signed with it (SigV4 header, presigned URL, or legacy) returns a real-looking `AccessDenied` and raises an alert linked to the session that stole the key. | `canary_aws`, critical: "Stolen AWS keys used" (T1078.004) |
| **Rotating identity** | On every engine start a hostname, SSH banner and web `Server` header are picked from lists; every decoy, the bait text and the Gemini prompt use the same name. The dashboard shows it in the header. | (configuration) |
| **Allowlist** | `ALLOWLIST_CIDRS` (comma list of CIDRs plus the keyword `docker-bridge`, the default, which matches the Docker host bridge `x.x.x.1`). Allowlisted sources are still logged in full, marked "Allowlisted", and the block button is replaced by an explanation; the API refuses a block too. | (session flag) |
| **Push to Cloudflare / AWS** | Response panel buttons. They build the exact API call (Cloudflare IP Access Rules, AWS WAFv2 `UpdateIPSet`) with method, URL, headers and JSON body, marked **dry run**. Nothing is sent; tokens are placeholders. | `cloud_push_dry_run`, info |

New settings (all optional, in `.env`):

| Variable | Default | What |
|---|---|---|
| `ALLOWLIST_CIDRS` | `docker-bridge` | sources that are logged but never blocked |
| `OTM_HONEYTOKEN_USER` | `svc_payroll_admin` | planted admin name in the real app |
| `OTM_PERSONA_ROTATE` | `1` | `0` keeps the first hostname/banner (stable demos) |
| `OTM_DECOY_HOSTNAMES`, `OTM_SSH_BANNERS`, `OTM_WEB_BANNERS` | built-in lists | comma lists to rotate through |
| `OTM_SMB_NAME` | `FIN-FS01` | NetBIOS name of the SMB decoy |
| `CF_ZONE_ID`, `AWS_REGION`, `AWS_WAF_IPSET_ID`, `AWS_WAF_IPSET_NAME` | placeholders | only fill in the dry-run requests |
| `OTM_DASHBOARD_TOKEN` | empty (off) | require a token for the dashboard API; open `http://localhost:8000/?token=<value>` once |
| `OTM_RATE_API`, `OTM_RATE_PUBLIC` | `600`, `120` | requests per minute per IP on `/api/*` and on the public canary endpoints |

## Notes and limits

- The gateway needs `NET_ADMIN` (for its own nftables only). Without it, it falls back to refusing
  blocked IPs in the proxy and says so (`enforced by gateway-proxy`).
- If you attack through `localhost`, Docker's userland proxy makes every request come from the bridge
  address (e.g. `172.x.0.1`). The safety check warns about that. Use the attacker container or a second laptop.
- Set `ALLOWLIST_CIDRS` to your own laptop/VPN ranges before the demo (keep `docker-bridge` in the list
  if you also test through `localhost`). The older `OTM_ALLOWLIST` still works.
- `engine/requirements.txt` and `decoys/requirements.txt` pin `opentelemetry-api==1.45.3`: 1.46.0 breaks
  FastAPI's telemetry on a fresh build.
- Canary tokens only receive a DNS lookup or HTTP ping. Nothing ever runs on the attacker's machine.

## Testing

| Check | Command | What it covers |
|-------|---------|----------------|
| Unit + API tests, lint (no Docker, ~10 s) | `sh scripts/test.sh` | 71 pytest tests (intent tagging, dossier evidence validation, block safety checks, fingerprints, store, rate limits, auth, HTTP API end to end, bait files, fake filesystem, SQLi detector), `ruff`, dashboard `eslint` + `tsc` |
| End-to-end self-test (stack running) | `sh scripts/selftest.sh` | 46 checks: probes every decoy like an attacker, runs the scripted attack with auto-block, the returning attacker, and verifies every event, ATT&CK tag, block and dry run |
| CI | `.github/workflows/ci.yml` | runs both of the above on every push |

Install the test tools with `pip install -r engine/requirements-dev.txt -r decoys/requirements.txt` and `cd dashboard && npm ci`.

## Accessibility

The dashboard targets WCAG 2.1 AA and scans clean with axe-core (0 violations, including the replay,
timeline, threat profile and block preview views):

- Skip link, one `h1`, labelled regions for every panel, `main` / `header` / `footer` landmarks.
- Everything clickable is a real `button`: sessions, bait files, feed rows, ATT&CK techniques, evidence
  links and alerts all work with Tab, Enter and Space, with a visible focus ring.
- Live updates are announced: connection and attack status (`role="status"`), the activity feed
  (`role="log"`), alerts (`aria-live="assertive"`, dismissible), replay state.
- Severity and status never rely on colour alone: shapes (◆ ▲ ●), icons (✓ ⚑ ⛔) and screen-reader text.
- Text meets AA contrast; the terminal replay uses xterm's screen-reader mode.
- Honours `prefers-reduced-motion` and Windows high-contrast (`forced-colors`).
- Decoy pages keep their look but use proper labels, landmarks and table headers, so they stay
  realistic and usable.

## Security

See [SECURITY.md](SECURITY.md): what is deliberately fake bait, how the real parts are protected
(containment, input validation, rate limits, security headers, optional dashboard token, pinned
dependencies), and how to report a problem.

## Dev loop

```bash
cd dashboard && npm install && npm run dev     # http://localhost:5173, proxies /api and /ws to :8000
docker compose up --build engine decoy-web     # rebuild one service after a change
cd dashboard && npm run lint && npm run typecheck   # eslint (incl. jsx-a11y) + TypeScript
```
