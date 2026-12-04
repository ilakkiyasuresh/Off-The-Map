# Off The Map · Living Hacker Trap

An active deception honeynet. Off The Map exposes believable decoys (an admin console, a database browser
and an SSH box), keeps the intruder sealed inside them, records every move, grows the bait they are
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
| The "real" app being protected | http://localhost:8088 |
| Canary DNS | `localhost:5353/udp` |

### Scripted demo attack

```bash
./scripts/demo.sh                 # resets data, runs the attacker; YOU click Block on the dashboard
./scripts/demo.sh --auto-block    # unattended rehearsal: the script clicks Block too
./scripts/demo.sh --fast          # no dramatic pauses
./scripts/reset.sh                # wipe demo data in 1 s
```

The attacker runs in its own container (`docker compose --profile demo run --rm attacker`), so its
traffic comes from a real, distinct IP that the block rule can target. It:

1. probes the console (`/robots.txt`, `/.env`, `/admin`, `/backup`, ...) and checks the real app works,
2. brute-forces the login, then gets in with `admin' OR 1=1--`,
3. browses the DB, reads the leaked SSH password in *Deployment settings*, exports `customers_backup.sql`,
4. SSHes in, runs discovery, `grep -ri aws .` (and Off The Map plants `~/.aws/credentials` for the next `ls`),
   tries `sudo`, `wget`, `history -c`,
5. "opens" the stolen dump elsewhere (does the DNS lookup a MySQL import would do), so the bait phones home,
6. keeps curling the real app until the defender clicks **Block**: then it gets `CONNECTION REFUSED`.

**From a second laptop** (the plan's two-laptop demo):
`pip install requests paramiko dnslib && TARGET=<defender-laptop-ip> ENGINE=http://<ip>:8000 DNS_HOST=<ip> python demo/attack.py`
(set `APP_PORT=8088`). Open a stolen file from a third device with
`python demo/open_bait.py loot/customers_backup.sql --dns <ip>:5353`.

## Architecture

```
attacker ──► gateway (only container with published ports, enforces nftables blocks)
               ├─ :8088 ─► realapp            (backend network, internal)
               ├─ :8080 ─► decoy-web          (trap network, internal: no route out)
               └─ :2222 ─► decoy-ssh          (trap network, PROXY protocol keeps the real IP)
decoys ──► engine /internal/event ─► SQLite (WAL) ─► rule tagger (ATT&CK) ─► WebSocket ─► dashboard
bait file opened anywhere ─► canary-dns :5353 ─► engine (linked to the session that stole it)
dashboard "Block" ─► engine block rule (+ safety checks) ─► gateway polls ─► nft rule ─► attacker refused
```

| Folder | What |
|---|---|
| `engine/` | FastAPI collector, `gemini.py` Gemini shell improviser + dossier, `store.py` SQLite event store, `intent.py` rule tagger + dossier (Claude optional), `response.py` block rules + safety checks, WebSocket fan-out, serves the dashboard |
| `decoys/` | `web.py` Acme Ops Console + DB browser, `ssh.py` asyncssh server with an emulated shell over `fakefs.py`, `bait.py` fake data, bait files and breadcrumbs |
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
  falls back to `gemini-2.5-flash` if that id is not available on the key).
- **Intent + ATT&CK.** A cheap-first rule table tags every event instantly and offline (~25 techniques).
  *Generate dossier* builds objective / skill / next likely move. With a key set, Claude (`claude-opus-5-5`)
  or Gemini enriches it through the same strict JSON schema (`DOSSIER_PROVIDER=auto|claude|gemini`), and a validator drops any technique whose cited event
  ids do not exist in the session. Each evidence link jumps the replay to that event. The LLM is never on the
  hot path; the dossier is cached per session.
- **One-click block.** The rule comes with safety checks (allowlist, protected ranges, loopback, NAT/bridge
  warning), a blast-radius line, a 24 h TTL, and the same rule as nftables, iptables, AWS Network ACL and
  Cloudflare. Applying it adds a real nftables rule in the gateway; the attacker's next connection to the real
  app is reset, and refused packets are counted on the dashboard.

## Notes and limits

- The gateway needs `NET_ADMIN` (for its own nftables only). Without it, it falls back to refusing
  blocked IPs in the proxy and says so (`enforced by gateway-proxy`).
- If you attack through `localhost`, Docker's userland proxy makes every request come from the bridge
  address (e.g. `172.x.0.1`). The safety check warns about that. Use the attacker container or a second laptop.
- Set `OTM_ALLOWLIST` to your own laptop/VPN ranges before the demo.
- Canary tokens only receive a DNS lookup or HTTP ping. Nothing ever runs on the attacker's machine.

## Dev loop

```bash
cd dashboard && npm install && npm run dev     # http://localhost:5173, proxies /api and /ws to :8000
docker compose up --build engine decoy-web     # rebuild one service after a change
```
