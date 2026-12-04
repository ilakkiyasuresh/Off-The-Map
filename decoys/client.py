"""Tiny client the decoys use to report to the engine. Fire-and-forget; a dead engine never breaks a decoy."""
import asyncio
import logging
import os

import httpx

ENGINE = os.environ.get("OTM_ENGINE_URL", "http://engine:8000")
KEY = os.environ.get("OTM_INTERNAL_KEY", "change-me")
log = logging.getLogger("otm.client")
_client = None
_tasks = set()


def client() -> httpx.AsyncClient:
    global _client
    if _client is None:
        _client = httpx.AsyncClient(base_url=ENGINE, headers={"X-OTM-Key": KEY}, timeout=5)
    return _client


async def _post(path, body):
    try:
        r = await client().post(path, json=body)
        return r.json()
    except Exception as exc:
        log.warning("engine unreachable: %s", exc)
        return None


def emit(decoy: str, src_ip: str, kind: str, payload: dict, fingerprint: str = None):
    t = asyncio.get_running_loop().create_task(
        _post("/internal/event", {"decoy": decoy, "src_ip": src_ip, "kind": kind, "payload": payload, "fingerprint": fingerprint}))
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)


async def emit_wait(decoy, src_ip, kind, payload, fingerprint=None):
    return await _post("/internal/event", {"decoy": decoy, "src_ip": src_ip, "kind": kind, "payload": payload, "fingerprint": fingerprint})


async def mint_token(src_ip: str, kind: str, filename: str, with_cred=False) -> dict:
    r = await _post("/internal/token", {"src_ip": src_ip, "kind": kind, "filename": filename, "with_cred": with_cred})
    if not r:  # engine down: still hand out a believable file
        import secrets
        tok = secrets.token_hex(5)
        r = {"token": tok, "hostname": f"{tok}.cnry.offthemap.lan", "beacon_url": f"http://localhost:8000/t/{tok}.gif",
             "cred_user": "svc_backup_" + tok[:4], "cred_pass": "Bk!" + tok}
    return r


async def improvise(cmd: str, user: str, cwd: str, session: str = "", history=None):
    """Ask the engine (which may ask Gemini) for realistic output of a command we don't emulate.
    `history` is this session's earlier (command, output) pairs, so replies stay consistent."""
    try:
        r = await client().post("/internal/improvise", json={"cmd": cmd, "user": user, "cwd": cwd, "session": session,
                                                             "history": [list(h) for h in (history or [])]}, timeout=20)
        return r.json()
    except Exception as exc:
        log.warning("improvise unavailable: %s", exc)
        return None
