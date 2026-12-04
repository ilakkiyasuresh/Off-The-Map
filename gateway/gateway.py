"""Off The Map gateway: the only container with published ports.

* Forwards the real app and the decoys, passing the attacker's true IP (X-Forwarded-For for HTTP,
  PROXY protocol v1 for SSH) so decoys can sit on an internal network with no route out.
* Enforces block rules from the engine with real nftables rules in its own network namespace
  (needs NET_ADMIN). Without NET_ADMIN it falls back to refusing connections in the proxy.
"""
import asyncio
import contextlib
import json
import logging
import os
import subprocess

import aiohttp
from aiohttp import web

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("otm.gateway")

ENGINE = os.environ.get("OTM_ENGINE_URL", "http://engine:8000")
KEY = os.environ.get("OTM_INTERNAL_KEY", "change-me")
ROUTES = os.environ.get("GATEWAY_ROUTES", "80=http:realapp:8000,8080=http:decoy-web:8080,2222=tcp:decoy-ssh:2222,445=tcp:decoy-smb:4445")
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers",
       "transfer-encoding", "upgrade", "host", "content-length"}

blocked: dict = {}        # ip -> block id
refused_count: dict = {}  # ip -> refused connections (proxy mode)
MODE = "proxy"


def nft(*args, check=True, json_out=False):
    cmd = ["nft"] + (["-j"] if json_out else []) + list(args)
    r = subprocess.run(cmd, capture_output=True, text=True)  # noqa: S603 - fixed binary, args built from validated IPs
    if check and r.returncode != 0:
        raise RuntimeError(r.stderr.strip())
    return r.stdout


def nft_init() -> bool:
    try:
        nft("delete", "table", "inet", "otm", check=False)
        nft("add", "table", "inet", "otm")
        nft("add", "chain", "inet", "otm", "input", "{ type filter hook input priority -10 ; policy accept ; }")
        return True
    except Exception as exc:
        log.warning("nftables unavailable (%s); falling back to proxy-level blocking", exc)
        return False


def nft_rules() -> dict:
    """comment -> {handle, packets}"""
    out = {}
    data = json.loads(nft("list", "chain", "inet", "otm", "input", json_out=True))
    for item in data.get("nftables", []):
        rule = item.get("rule")
        if not rule:
            continue
        pkts = 0
        for e in rule.get("expr", []):
            if "counter" in e:
                pkts = e["counter"].get("packets", 0)
        out[rule.get("comment", "")] = {"handle": rule["handle"], "packets": pkts}
    return out


async def engine(session, method, path, body=None):
    try:
        async with session.request(method, ENGINE + path, json=body, headers={"X-OTM-Key": KEY},
                                   timeout=aiohttp.ClientTimeout(total=3)) as r:
            return await r.json()
    except Exception as exc:
        log.debug("engine: %s", exc)
        return None


async def sync_blocks():
    """Every second: make the firewall match the engine's active block list."""
    async with aiohttp.ClientSession() as s:
        last_reported: dict = {}
        while True:
            want = await engine(s, "GET", "/internal/blocks")
            if want is not None:
                want_map = {b["ip"]: b["id"] for b in want}
                if MODE == "nftables":
                    try:
                        have = nft_rules()
                        for ip, bid in want_map.items():
                            c = f"otm-{bid}"
                            if c not in have:
                                fam = "ip6" if ":" in ip else "ip"
                                nft("add", "rule", "inet", "otm", "input", fam, "saddr", ip, "meta", "l4proto", "tcp",
                                    "counter", "reject", "with", "tcp", "reset", "comment", f'"{c}"')
                                log.info("BLOCK %s (nftables rule %s)", ip, c)
                                await engine(s, "POST", f"/internal/blocks/{bid}/ack", {"method": "nftables"})
                        for c, r in have.items():
                            bid = c.replace("otm-", "")
                            ip = next((i for i, b in want_map.items() if str(b) == bid), None)
                            if ip is None:
                                nft("delete", "rule", "inet", "otm", "input", "handle", str(r["handle"]))
                                log.info("UNBLOCK rule %s", c)
                            elif r["packets"] and r["packets"] != last_reported.get(ip):
                                last_reported[ip] = r["packets"]
                                await engine(s, "POST", "/internal/refused", {"ip": ip, "count": r["packets"]})
                    except Exception as exc:
                        log.warning("nft sync failed: %s", exc)
                else:
                    for ip, bid in want_map.items():
                        if ip not in blocked:
                            log.info("BLOCK %s (proxy mode)", ip)
                            await engine(s, "POST", f"/internal/blocks/{bid}/ack", {"method": "gateway-proxy"})
                    blocked.clear()
                    blocked.update(want_map)
                    for ip, n in refused_count.items():
                        if n != last_reported.get(ip) and ip in blocked:
                            last_reported[ip] = n
                            await engine(s, "POST", "/internal/refused", {"ip": ip, "count": n})
            await asyncio.sleep(1)


def refuse(ip) -> bool:
    if MODE == "proxy" and ip in blocked:
        refused_count[ip] = refused_count.get(ip, 0) + 1
        return True
    return False


# ------------------------------------------------------------------ HTTP proxy
def http_app(upstream: str):
    client: aiohttp.ClientSession = None

    async def handler(request: web.Request):
        nonlocal client
        ip = request.remote
        if refuse(ip):
            request.transport.abort()
            raise web.HTTPForbidden()
        if client is None:
            client = aiohttp.ClientSession(auto_decompress=False, cookie_jar=aiohttp.DummyCookieJar())
        headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
        headers["X-Forwarded-For"] = ip
        headers["X-Forwarded-Proto"] = "http"
        headers["X-Forwarded-Host"] = request.host
        body = await request.read()
        try:
            async with client.request(request.method, f"http://{upstream}{request.rel_url}", headers=headers,
                                      data=body or None, allow_redirects=False,
                                      timeout=aiohttp.ClientTimeout(total=30)) as up:
                data = await up.read()
                resp = web.Response(status=up.status, body=data)
                for k, v in up.headers.items():
                    if k.lower() not in HOP:
                        resp.headers.add(k, v)
                return resp
        except Exception as exc:
            log.warning("upstream %s: %s", upstream, exc)
            return web.Response(status=502, text="502 Bad Gateway\n")

    app = web.Application(client_max_size=10 * 1024 * 1024)
    app.router.add_route("*", "/{tail:.*}", handler)
    return app


# ------------------------------------------------------------------ TCP proxy (SSH) with PROXY v1
async def pipe(r, w):
    try:
        while data := await r.read(65536):
            w.write(data)
            await w.drain()
    except Exception:
        pass
    finally:
        with contextlib.suppress(Exception):
            w.close()


def tcp_handler(upstream: str, listen_port: int):
    host, port = upstream.split(":")

    async def handle(cr, cw):
        peer = cw.get_extra_info("peername") or ("0.0.0.0", 0)
        if refuse(peer[0]):
            cw.transport.abort()
            return
        try:
            ur, uw = await asyncio.open_connection(host, int(port))
        except Exception as exc:
            log.warning("upstream %s: %s", upstream, exc)
            cw.close()
            return
        uw.write(f"PROXY TCP4 {peer[0]} 0.0.0.0 {peer[1]} {listen_port}\r\n".encode())
        await asyncio.gather(pipe(cr, uw), pipe(ur, cw))

    return handle


async def main():
    global MODE
    MODE = "nftables" if nft_init() else "proxy"
    log.info("block enforcement mode: %s", MODE)
    runners = []
    for spec in ROUTES.split(","):
        listen, target = spec.split("=")
        kind, upstream = target.split(":", 1)
        if kind == "http":
            runner = web.AppRunner(http_app(upstream), access_log=None)
            await runner.setup()
            await web.TCPSite(runner, "0.0.0.0", int(listen)).start()
            runners.append(runner)
        else:
            await asyncio.start_server(tcp_handler(upstream, int(listen)), "0.0.0.0", int(listen))
        log.info("listening :%s -> %s (%s)", listen, upstream, kind)
    await sync_blocks()


if __name__ == "__main__":
    asyncio.run(main())
