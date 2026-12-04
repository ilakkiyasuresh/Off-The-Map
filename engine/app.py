"""Off The Map engine: collector + event store + intent engine + response + dashboard API."""
import asyncio
import base64
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import time
from pathlib import Path
from typing import Any, Dict, List, Literal, Optional

from fastapi import FastAPI, Header, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi import Path as PathParam
from fastapi.responses import JSONResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

import fingerprint as fp_mod
import gemini
import intent
import response as resp
import security
from persona import PERSONA
from store import Store

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(levelname)s %(message)s")
log = logging.getLogger("otm.engine")

DB_PATH = os.environ.get("OTM_DB", "/data/otm.db")
INTERNAL_KEY = os.environ.get("OTM_INTERNAL_KEY", "change-me")
CANARY_DOMAIN = os.environ.get("OTM_CANARY_DOMAIN", "cnry.offthemap.lan")
BEACON_BASE = os.environ.get("OTM_BEACON_BASE", "http://localhost:8000")
STATIC_DIR = os.environ.get("OTM_STATIC", str(Path(__file__).parent / "static"))

if INTERNAL_KEY in ("change-me", "otm-dev-key-change-me"):
    log.warning("OTM_INTERNAL_KEY is the default value. Set your own in .env before exposing this host.")

Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
store = Store(DB_PATH)
app = FastAPI(title="Off The Map engine", docs_url=None, redoc_url=None)
app.middleware("http")(security.security_middleware)

# Shared validators for path and body fields.
SessionId = PathParam(..., pattern=r"^S-[0-9A-F]{4,16}$", description="session id, e.g. S-0DB128")
SHORT = 64     # decoy / kind / method names
MAX_TEXT = 4096

# ------------------------------------------------------------------ live fan-out
clients: set = set()


async def broadcast(msg: dict) -> None:
    """Send one JSON message to every connected dashboard; drop sockets that fail."""
    data = json.dumps(msg)
    dead = []
    for ws in list(clients):
        try:
            await ws.send_text(data)
        except Exception:
            dead.append(ws)
    for ws in dead:
        clients.discard(ws)


@app.websocket("/ws")
async def ws_endpoint(ws: WebSocket) -> None:
    """Live feed for the dashboard. Needs the dashboard token when OTM_DASHBOARD_TOKEN is set."""
    if not security.token_ok(security.request_token(ws.headers, ws.cookies, ws.query_params)):
        await ws.close(code=1008)
        return
    await ws.accept()
    clients.add(ws)
    try:
        await ws.send_text(json.dumps({"type": "hello", "stats": store.stats()}))
        while True:
            await ws.receive_text()  # keepalive pings from the dashboard
    except WebSocketDisconnect:
        pass
    finally:
        clients.discard(ws)


def check_key(key: Optional[str]) -> None:
    """Reject internal calls that do not carry the shared decoy-to-engine key (constant-time compare)."""
    if not key or not hmac.compare_digest(key.encode(), INTERNAL_KEY.encode()):
        raise HTTPException(401, "bad internal key")


def valid_ip(v: str) -> str:
    """Pydantic helper: accept only a literal IPv4/IPv6 address."""
    try:
        return str(ipaddress.ip_address(v.strip()))
    except ValueError as exc:
        raise ValueError("not an IP address") from exc


# ------------------------------------------------------------------ core recording
_recent_canary: dict = {}
_profiles: dict = {}  # session id -> behavioural fingerprint (see fingerprint.py)


def profile(sid: str) -> dict:
    """Behavioural fingerprint for a session, rebuilt from the event store if needed."""
    if sid not in _profiles:  # rebuild after an engine restart
        prof = fp_mod.new_profile()
        for e in store.events(sid, limit=5000):
            fp_mod.update(prof, e)
        _profiles[sid] = prof
    return _profiles[sid]


async def check_returning(sid: str) -> None:
    """Link a session from a new IP to an earlier attacker with the same fingerprint."""
    s = store.get_session(sid)
    if not s or s.get("returning_of"):
        return
    mine = profile(sid)
    best = None
    for o in store.list_sessions(200):
        if o["id"] == sid or o["src_ip"] == s["src_ip"] or o["first_seen"] > s["first_seen"] or o.get("returning_of") == sid:
            continue
        sc, why = fp_mod.score(mine, profile(o["id"]))
        rank = (sc, o["status"] == "blocked", o["last_seen"])
        if sc >= fp_mod.MIN_SCORE and (best is None or rank > best[0]):
            best = (rank, o, why)
    if not best:
        return
    _, o, why = best
    store.update_session(sid, returning_of=o["id"], returning_ip=o["src_ip"])
    await record("engine", s["src_ip"], "returning_attacker",
                 {"old_ip": o["src_ip"], "old_session": o["id"], "old_status": o["status"], "score": best[0][0],
                  "matched": why}, session_id=sid)


async def record(decoy: str, src_ip: str, kind: str, payload: dict, fingerprint: Optional[str] = None,
                 session_id: Optional[str] = None, ts: Optional[float] = None) -> dict:
    """Store one event, tag it (severity, summary, ATT&CK), push it live and update fingerprints."""
    ts = ts or time.time()
    if session_id is None:
        sess = store.session_for(src_ip, ts)
        session_id = sess["id"]
        if sess.get("allowlisted") is None:  # first event of the session: logged as usual, flagged, never blockable
            store.update_session(session_id, allowlisted=resp.allowlisted(src_ip) or "")
    sev, summary, techs = intent.tag(kind, decoy, payload)
    ev = store.add_event(ts=ts, session_id=session_id, src_ip=src_ip, decoy=decoy, kind=kind, severity=sev,
                         summary=summary, payload=payload, techniques=techs, fingerprint=fingerprint)
    await broadcast({"type": "event", "event": ev, "session": store.get_session(session_id), "stats": store.stats()})
    if kind != "returning_attacker" and decoy not in ("engine", "gateway", "canary"):
        fp_mod.update(profile(session_id), ev)
        await check_returning(session_id)
    return ev


async def fire_canary(token: str, via: str, opener_ip: str, extra: dict) -> Optional[dict]:
    """A bait file phoned home: mark the token fired and raise a canary event (deduplicated for 10 s)."""
    tok = store.get_token(token)
    if not tok:
        return None
    key = (token, via)
    now = time.time()
    if now - _recent_canary.get(key, 0) < 10:  # resolvers retry and ask for A + AAAA
        return None
    _recent_canary[key] = now
    tok = store.fire_token(token, opener_ip, via)
    payload = {"token": token, "filename": tok["filename"], "opener_ip": opener_ip,
               "seconds_after_download": now - tok["created"], "downloaded_by": tok["src_ip"], **extra}
    ev = await record("canary", opener_ip, via, payload, session_id=tok["session_id"])
    await broadcast({"type": "token", "token": tok})
    return ev


# ------------------------------------------------------------------ internal API (decoys, DNS, gateway)
class IngestEvent(BaseModel):
    """One observation from a decoy, the canary DNS server or the gateway."""
    decoy: str = Field(..., min_length=1, max_length=SHORT, pattern=r"^[a-z_-]+$")
    src_ip: str = Field(..., max_length=64)
    kind: str = Field(..., min_length=1, max_length=SHORT, pattern=r"^[a-z0-9_]+$")
    payload: Dict[str, Any] = Field(default_factory=dict)
    fingerprint: Optional[str] = Field(None, max_length=512)

    _ip = field_validator("src_ip")(valid_ip)


@app.post("/internal/event")
async def ingest(ev: IngestEvent, x_otm_key: Optional[str] = Header(None)) -> dict:
    """Record an event from a decoy. Canary hits and reused bait credentials fire their token."""
    check_key(x_otm_key)
    if ev.kind in ("canary_dns", "canary_http"):
        out = await fire_canary(ev.payload.get("token", ""), ev.kind, ev.src_ip, ev.payload)
        return {"ok": out is not None}
    out = await record(ev.decoy, ev.src_ip, ev.kind, ev.payload, ev.fingerprint)
    # Credential reuse: a username minted inside a bait file showing up at any login is a canary.
    if ev.kind in ("auth_fail", "auth_success"):
        tok = store.token_by_cred(ev.payload.get("username", ""))
        if tok:
            await fire_canary(tok["token"], "canary_cred", ev.src_ip, {"where": ev.decoy})
    return {"ok": True, "event_id": out["id"], "session_id": out["session_id"]}


class TokenReq(BaseModel):
    """A decoy is about to hand out a bait file and needs a fresh canary token for it."""
    src_ip: str = Field(..., max_length=64)
    kind: str = Field(..., min_length=1, max_length=SHORT, pattern=r"^[a-z0-9_]+$")
    filename: str = Field(..., min_length=1, max_length=512)
    with_cred: bool = False

    _ip = field_validator("src_ip")(valid_ip)


@app.get("/internal/persona")
async def internal_persona(x_otm_key: Optional[str] = Header(None)):
    check_key(x_otm_key)
    return PERSONA


@app.get("/api/persona")
async def api_persona():
    return PERSONA


@app.post("/internal/token")
async def mint_token(req: TokenReq, x_otm_key: Optional[str] = Header(None)):
    check_key(x_otm_key)
    sess = store.session_for(req.src_ip, time.time())
    cred_user = cred_pass = None
    if req.with_cred:
        cred_user = "svc_backup_" + secrets.token_hex(2)
        cred_pass = "Bk!" + secrets.token_urlsafe(9)
    aws_key = aws_secret = None
    if req.with_cred:  # every credential-bearing bait also carries AWS keys that alert when used
        import string
        aws_key = "AKIA" + "".join(secrets.choice(string.ascii_uppercase + string.digits) for _ in range(16))
        aws_secret = "".join(secrets.choice(string.ascii_letters + string.digits + "/+") for _ in range(40))
    tok = store.add_token(kind=req.kind, filename=req.filename, session_id=sess["id"], src_ip=req.src_ip,
                          cred_user=cred_user, cred_pass=cred_pass, aws_key_id=aws_key, aws_secret=aws_secret)
    await broadcast({"type": "token", "token": tok})
    return {**tok, "hostname": f"{tok['token']}.{CANARY_DOMAIN}", "beacon_url": f"{BEACON_BASE}/t/{tok['token']}.gif",
            "aws_endpoint": f"{BEACON_BASE}/aws"}


class ImproviseReq(BaseModel):
    """An SSH command the decoy does not emulate, plus recent shell context for the model."""
    cmd: str = Field(..., max_length=MAX_TEXT)
    user: str = Field("deploy", max_length=SHORT)
    cwd: str = Field("/home/deploy", max_length=1024)
    session: str = Field("", max_length=SHORT)
    history: List[Any] = Field(default_factory=list, max_length=200)  # [[cmd, output], ...] earlier in this shell


@app.post("/internal/improvise")
async def improvise(req: ImproviseReq, x_otm_key: Optional[str] = Header(None)):
    """The SSH decoy asks here (it has no internet) when the attacker types a command it doesn't emulate."""
    check_key(x_otm_key)
    out = await asyncio.to_thread(gemini.improvise, req.cmd[:500], req.user, req.cwd, req.session[:80], req.history[-10:])
    return {"output": out, "source": "gemini" if out is not None else None}


@app.get("/api/config")
async def api_config():
    return {"dossier_provider": intent.provider(), "gemini": gemini.available(),
            "gemini_model": gemini.MODEL if gemini.available() else None, "gemini_stats": gemini.stats}


@app.get("/internal/blocks")
async def internal_blocks(x_otm_key: Optional[str] = Header(None)):
    check_key(x_otm_key)
    return [{"id": b["id"], "ip": b["ip"], "expires": b["expires"], "session_id": b["session_id"]}
            for b in store.list_blocks(active_only=True)]


class Ack(BaseModel):
    """Gateway confirms it enforced a block, and how (nftables or proxy)."""
    method: str = Field(..., max_length=SHORT)


@app.post("/internal/blocks/{bid}/ack")
async def block_ack(bid: int, ack: Ack, x_otm_key: Optional[str] = Header(None)):
    check_key(x_otm_key)
    b = store.get_block(bid)
    if not b or b["status"] == "enforced":
        return {"ok": True}
    store.update_block(bid, status="enforced", method=ack.method, enforced_at=time.time())
    await record("gateway", b["ip"], "block_enforced", {"ip": b["ip"], "method": ack.method, "block_id": bid},
                 session_id=b["session_id"])
    await broadcast({"type": "block", "block": store.get_block(bid)})
    return {"ok": True}


class Refused(BaseModel):
    """Gateway reports how many connections from a blocked IP it has refused so far."""
    ip: str = Field(..., max_length=64)
    count: int = Field(..., ge=0, le=10_000_000)

    _ip = field_validator("ip")(valid_ip)


@app.post("/internal/refused")
async def refused(r: Refused, x_otm_key: Optional[str] = Header(None)):
    check_key(x_otm_key)
    blocks = [b for b in store.list_blocks(active_only=True) if b["ip"] == r.ip]
    if not blocks:
        return {"ok": False}
    sid = blocks[-1]["session_id"]
    s = store.get_session(sid)
    if s and r.count > s["refused_attempts"]:
        store.update_session(sid, refused_attempts=r.count)
        await record("gateway", r.ip, "refused", {"ip": r.ip, "count": r.count}, session_id=sid)
    return {"ok": True}


# ------------------------------------------------------------------ canary HTTP beacon (public)
GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")


@app.get("/t/{token}.gif")
async def beacon(token: str, request: Request):
    ip = request.headers.get("x-forwarded-for", request.client.host).split(",")[0].strip()
    await fire_canary(token, "canary_http", ip, {"user_agent": request.headers.get("user-agent", "")})
    return Response(GIF, media_type="image/gif", headers={"Cache-Control": "no-store"})


# ------------------------------------------------------------------ fake AWS endpoint (public)
AWS_KEY_RX = re.compile(r"(AKIA[A-Z0-9]{16})")


@app.api_route("/aws/{path:path}", methods=["GET", "POST", "PUT", "HEAD", "DELETE"])
@app.api_route("/aws", methods=["GET", "POST", "PUT", "HEAD", "DELETE"])
async def fake_aws(request: Request, path: str = ""):
    """Bait credentials point their endpoint_url here. Any call signed with a planted key is an alert."""
    auth = request.headers.get("authorization", "") + " " + request.query_params.get("X-Amz-Credential", "")
    m = AWS_KEY_RX.search(auth)
    body = (await request.body())[:2000].decode(errors="replace")
    target = request.headers.get("x-amz-target", "")
    action = (target.split(".")[-1] if target else "") or request.query_params.get("Action", "") or \
        (re.search(r"Action=(\w+)", body).group(1) if re.search(r"Action=(\w+)", body) else "")
    svc = re.search(r"Credential=[^/]+/\d+/([\w-]+)/([\w-]+)/", auth)
    service = svc.group(2) if svc else ("s3" if not action else "")
    if not action:
        action = f"{request.method} /{path}" if service == "s3" else request.method
    ip = request.headers.get("x-forwarded-for", request.client.host).split(",")[0].strip()
    tok = store.token_by_aws_key(m.group(1)) if m else None
    if tok:
        await fire_canary(tok["token"], "canary_aws", ip, {"aws_key_id": m.group(1), "service": service, "action": action,
                                                           "region": svc.group(1) if svc else "",
                                                           "user_agent": request.headers.get("user-agent", "")})
    rid = secrets.token_hex(8).upper()
    xml = ('<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>AccessDenied</Code><Message>Access Denied</Message>'
           f"<RequestId>{rid}</RequestId><HostId>{secrets.token_urlsafe(48)}</HostId></Error>")
    return Response(xml, status_code=403, media_type="application/xml", headers={"x-amz-request-id": rid, "Server": "AmazonS3"})


# ------------------------------------------------------------------ dashboard API
@app.get("/api/stats")
async def api_stats():
    return store.stats()


@app.get("/api/sessions")
async def api_sessions():
    return store.list_sessions()


@app.get("/api/sessions/{sid}")
async def api_session(sid: str = SessionId):
    s = store.get_session(sid)
    if not s:
        raise HTTPException(404)
    return {**s, "fingerprint": fp_mod.summary(profile(sid))}


@app.get("/api/events")
async def api_events(session_id: Optional[str] = Query(None, pattern=r"^S-[0-9A-F]{4,16}$"),
                     limit: int = Query(300, ge=1, le=5000), after_id: int = Query(0, ge=0)):
    """Recorded events, newest first, optionally for one session."""
    return store.events(session_id, limit=limit, after_id=after_id)


@app.get("/api/sessions/{sid}/cast")
async def api_cast(sid: str = SessionId):
    """The SSH part of a session as an asciicast v2 file (plays in asciinema)."""
    evs = [e for e in store.events(sid, limit=5000) if e["decoy"] == "ssh" and e["kind"] == "command"]
    if not evs:
        raise HTTPException(404, "no terminal activity")
    t0 = evs[0]["ts"] - 0.5
    lines = [json.dumps({"version": 2, "width": 120, "height": 32, "timestamp": int(t0), "title": f"Off The Map {sid}"})]
    for e in evs:
        p = e["payload"]
        t = e["ts"] - t0
        lines.append(json.dumps([round(t - 0.3, 3), "o", p.get("prompt", "$ ")]))
        lines.append(json.dumps([round(t - 0.2, 3), "o", p.get("cmd", "") + "\r\n"]))
        if p.get("output"):
            lines.append(json.dumps([round(t, 3), "o", p["output"].replace("\n", "\r\n")]))
    return PlainTextResponse("\n".join(lines) + "\n", media_type="application/x-asciicast",
                             headers={"Content-Disposition": f'attachment; filename="{sid}.cast"'})


@app.get("/api/tokens")
async def api_tokens():
    return store.list_tokens()


@app.get("/api/blocks")
async def api_blocks():
    return store.list_blocks()


@app.get("/api/attack")
async def api_attack():
    return {"tactics": intent.TACTICS,
            "techniques": [{"id": k, "name": v[0], "tactic": v[1]} for k, v in intent.TECHNIQUES.items()]}


@app.post("/api/sessions/{sid}/block/preview")
async def block_preview(sid: str = SessionId):
    """Build the firewall rule and run the safety checks without applying anything."""
    s = store.get_session(sid)
    if not s:
        raise HTTPException(404)
    return resp.build_rule(s["src_ip"], sid)


@app.post("/api/sessions/{sid}/block")
async def block_apply(sid: str = SessionId):
    """Apply a block for this session's IP (refused with 409 if a safety check fails)."""
    s = store.get_session(sid)
    if not s:
        raise HTTPException(404)
    rule = resp.build_rule(s["src_ip"], sid)
    if not rule["allowed"]:
        return JSONResponse({"error": "safety check failed", "rule": rule}, status_code=409)
    existing = [b for b in store.list_blocks(active_only=True) if b["ip"] == s["src_ip"]]
    if existing:
        return {"block": existing[0], "already": True}
    b = store.add_block(session_id=sid, ip=s["src_ip"], ttl_s=rule["ttl_s"], rule=rule)
    now = time.time()
    store.update_session(sid, status="blocked", blocked_at=now)
    await record("engine", s["src_ip"], "block_applied",
                 {"ip": s["src_ip"], "ttl_h": rule["ttl_s"] // 3600, "block_id": b["id"],
                  "time_to_block_s": round(now - s["first_seen"], 1)}, session_id=sid)
    await broadcast({"type": "block", "block": b})
    return {"block": b}


@app.post("/api/sessions/{sid}/push/{provider}")
async def push_dry_run(provider: Literal["cloudflare", "aws"], sid: str = SessionId):
    """'Push to Cloudflare / AWS': returns the exact request that would be sent. Never calls a real API."""
    s = store.get_session(sid)
    if not s:
        raise HTTPException(404)
    if provider not in ("cloudflare", "aws"):
        raise HTTPException(400, "provider must be cloudflare or aws")
    rule = resp.build_rule(s["src_ip"], sid)
    if not rule["allowed"]:
        return JSONResponse({"error": "safety check failed", "rule": rule}, status_code=409)
    req = resp.cloud_push_request(provider, s["src_ip"], sid)
    await record("engine", s["src_ip"], "cloud_push_dry_run",
                 {"provider": req["provider"], "method": req["method"], "url": req["url"], "ip": s["src_ip"]}, session_id=sid)
    return req


@app.delete("/api/blocks/{bid}")
async def block_remove(bid: int = PathParam(..., ge=1)):
    b = store.get_block(bid)
    if not b:
        raise HTTPException(404)
    store.update_block(bid, status="removed")
    if b["session_id"]:
        store.update_session(b["session_id"], status="active")
    await broadcast({"type": "block", "block": store.get_block(bid)})
    return {"ok": True}


_dossier_jobs: dict = {}


async def _llm_job(sid: str):
    s = store.get_session(sid)
    evs = store.events(sid, limit=5000)
    res = await asyncio.to_thread(intent.llm_dossier, s, evs)
    if res:
        src, d = res
        d, dropped = intent.validate(d, evs)
        d["dropped_claims"] = dropped
        store.save_dossier(sid, src, len(evs), d)
        await broadcast({"type": "dossier", "session_id": sid, "dossier": store.get_dossier(sid)})
    else:
        await broadcast({"type": "dossier_llm_unavailable", "session_id": sid})
    _dossier_jobs.pop(sid, None)


@app.post("/api/sessions/{sid}/dossier")
async def dossier_make(sid: str = SessionId):
    """Rules dossier now; an LLM dossier follows over the WebSocket when a provider is configured."""
    s = store.get_session(sid)
    if not s:
        raise HTTPException(404)
    evs = store.events(sid, limit=5000)
    cached = store.get_dossier(sid)
    if cached and cached["source"] in ("claude", "gemini") and cached["event_count"] == len(evs):
        return {**cached, "llm_pending": False}  # cached demo output: no second call
    d = intent.rule_dossier(s, evs)
    d, _ = intent.validate(d, evs)
    store.save_dossier(sid, "rules", len(evs), d)
    pending = False
    if sid not in _dossier_jobs and intent.provider():
        _dossier_jobs[sid] = asyncio.create_task(_llm_job(sid))
        pending = True
    return {**store.get_dossier(sid), "llm_pending": pending}


@app.get("/api/sessions/{sid}/dossier")
async def dossier_get(sid: str = SessionId):
    d = store.get_dossier(sid)
    if not d:
        return None
    return {**d, "llm_pending": sid in _dossier_jobs}


@app.post("/api/reset")
async def api_reset():
    store.reset()
    _recent_canary.clear()
    _profiles.clear()
    await broadcast({"type": "reset"})
    return {"ok": True}


@app.get("/healthz")
async def healthz():
    return {"ok": True}


if Path(STATIC_DIR).is_dir():
    app.mount("/", StaticFiles(directory=STATIC_DIR, html=True), name="dashboard")
