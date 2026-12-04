# Security

Off The Map is a deception system: parts of it are meant to look vulnerable. This file explains
what is deliberately fake, how the real parts are protected, and how to report a problem.

## Deliberately fake (bait)

Everything an attacker can find inside a decoy is fake and planted on purpose:

- The passwords on the decoy "Deployment settings" page (`decoys/templates/settings.html`),
  the `svc_payroll_admin` honeytoken, the bait `.env`, `credentials` and `.sql` files, and the
  `AKIA...` AWS keys minted per download. None of them work anywhere. Using one raises an alert.
- The weak logins accepted by the decoy web console and SSH server.
- The SQL-injectable query box, which runs against generated rows, never a real database.

Secret scanners will flag some of these strings. They are intentional and are not secrets.

## Real secrets

- No real key is committed. `.env` is git-ignored; `.env.example` holds placeholders only.
- `GEMINI_API_KEY` and `ANTHROPIC_API_KEY` are read from the environment and only the engine sees
  them. Decoys have no internet route (`trap` network is `internal: true`).
- `OTM_INTERNAL_KEY` authenticates decoy -> engine calls and is compared in constant time.
  Change it from the default for anything beyond a local demo; the engine logs a warning otherwise.

## How the real parts are protected

| Area | Control |
|------|---------|
| Containment | Decoys sit on internal Docker networks with no route out or to the real app; only the gateway is published. Decoy containers run with `no-new-privileges`, `cap_drop: ALL`, read-only root FS, CPU, memory and PID limits (see `docker-compose.yml`). |
| Dashboard API | Optional `OTM_DASHBOARD_TOKEN` (Bearer header or HttpOnly SameSite=Strict cookie) on `/api/*` and the WebSocket. |
| Engine API | Pydantic validation on every body and path parameter (IP addresses parsed, lengths and patterns bounded, `limit` clamped), 1 MiB body cap, per-IP rate limits on `/api/*` and the public canary endpoints. |
| HTTP headers | CSP, `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, COOP on the dashboard and API. The fake AWS endpoint and canary beacon stay header-free so they look real. |
| Blocking | Every block passes safety checks first (allowlist, protected infrastructure, private ranges, TTL) so the system cannot lock out its own admins. Cloud pushes are dry runs. |
| Dependencies | Every Python and npm dependency is pinned to an exact version. |
| LLM output | Model output is only ever shown to the attacker inside the sealed decoy or rendered as text on the dashboard; dossier claims must cite real event IDs or they are dropped. |

## Reporting

Please open a private security advisory on the repository or contact the team directly rather
than filing a public issue.
