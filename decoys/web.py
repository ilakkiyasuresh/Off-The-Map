"""Decoy #1 and #2: the "Acme Ops Console" admin login and its database browser.

Nothing here touches a real database. Every query is answered from generated fake data, every
request is reported to the engine, and every download is a freshly tokenised bait file.
"""
import re
import secrets
from pathlib import Path

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.templating import Jinja2Templates

import bait
import persona
from client import emit, mint_token

DECOY = "web"
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))
templates.env.globals["host"] = persona.HOST
SESSIONS: dict = {}

WEAK = {"admin": {"admin", "admin123", "password", "Acme@123"}, "ops": {"ops", "ops123"}}
SQLI = re.compile(r"('|\")\s*(or|and)\s+[^=]*(=|like)|'\s*--|--\s*$|#\s*$|/\*|union\s+select|'\s*or\s+1", re.I)


def ip(req: Request) -> str:
    return req.client.host if req.client else "0.0.0.0"


def fp(req: Request) -> str:
    return "ua:" + req.headers.get("user-agent", "-")[:120]


def user(req: Request):
    return SESSIONS.get(req.cookies.get("acme_sess", ""))


NGINX_404 = ("<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n"
             "<hr><center>" + persona.WEB_BANNER + "</center>\r\n</body>\r\n</html>\r\n")
NGINX_403 = NGINX_404.replace("404 Not Found", "403 Forbidden")


@app.middleware("http")
async def telemetry(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["Server"] = persona.WEB_BANNER
    resp.headers["X-Powered-By"] = "PHP/7.4.3"
    if not request.url.path.startswith(("/static", "/healthz")):
        emit(DECOY, ip(request), "http_request",
             {"method": request.method, "path": request.url.path + (("?" + request.url.query) if request.url.query else ""),
              "status": resp.status_code, "user_agent": request.headers.get("user-agent", "")}, fp(request))
    return resp


@app.exception_handler(404)
async def not_found(request, exc):
    return HTMLResponse(NGINX_404, status_code=404)


@app.get("/")
async def root():
    return RedirectResponse("/login", 302)


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots():
    return "User-agent: *\nDisallow: /admin\nDisallow: /db\nDisallow: /backup\nDisallow: /.env\n"


@app.get("/backup")
@app.get("/backup/")
async def backup_dir():
    return HTMLResponse(NGINX_403, status_code=403)


@app.get("/.env", response_class=PlainTextResponse)
async def dotenv(request: Request):
    tok = await mint_token(ip(request), "env", ".env", with_cred=True)
    emit(DECOY, ip(request), "bait_access", {"what": "/.env (DB + AWS secrets)", "token": tok["token"]}, fp(request))
    return bait.env_file(tok)


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, err: str = ""):
    return templates.TemplateResponse(request, "login.html", {"err": err})


@app.post("/login")
async def login(request: Request, username: str = Form(""), password: str = Form("")):
    src = ip(request)
    method = None
    if SQLI.search(username) or SQLI.search(password):
        emit(DECOY, src, "sqli", {"field": "username" if SQLI.search(username) else "password",
                                  "payload": username if SQLI.search(username) else password}, fp(request))
        method, username = "sql injection", "admin"
    elif password in WEAK.get(username, ()):
        method = "weak password"
    if not method:
        emit(DECOY, src, "auth_fail", {"username": username, "password": password}, fp(request))
        return templates.TemplateResponse(request, "login.html", {"err": "Invalid username or password."}, status_code=401)
    emit(DECOY, src, "auth_success", {"username": username, "password": password, "method": method}, fp(request))
    sid = secrets.token_hex(16)
    SESSIONS[sid] = username
    r = RedirectResponse("/admin", 302)
    r.set_cookie("acme_sess", sid, httponly=True)
    return r


@app.get("/logout")
async def logout():
    r = RedirectResponse("/login", 302)
    r.delete_cookie("acme_sess")
    return r


def need_login(request: Request):
    return None if user(request) else RedirectResponse("/login", 302)


@app.get("/admin", response_class=HTMLResponse)
async def admin(request: Request):
    if (r := need_login(request)):
        return r
    return templates.TemplateResponse(request, "admin.html", {"user": user(request), "page": "home"})


@app.get("/admin/settings", response_class=HTMLResponse)
async def settings(request: Request):
    if (r := need_login(request)):
        return r
    emit(DECOY, ip(request), "bait_access", {"what": "deployment settings (SSH deploy credentials)"}, fp(request))
    return templates.TemplateResponse(request, "settings.html", {"user": user(request), "page": "settings"})


@app.get("/phpmyadmin")
@app.get("/phpmyadmin/")
async def pma():
    return RedirectResponse("/db", 302)


@app.get("/db", response_class=HTMLResponse)
async def db_home(request: Request):
    if (r := need_login(request)):
        return r
    tables = [{"name": n, "rows": bait.ROW_COUNTS[n]} for n in bait.TABLES]
    return templates.TemplateResponse(request, "db.html", {"user": user(request), "page": "db", "tables": tables})


@app.get("/db/table/{name}", response_class=HTMLResponse)
async def db_table(request: Request, name: str):
    if (r := need_login(request)):
        return r
    if name not in bait.TABLES:
        return HTMLResponse(NGINX_404, 404)
    rows = bait.TABLES[name]()[:15]
    emit(DECOY, ip(request), "db_browse", {"table": name, "rows": bait.ROW_COUNTS[name]}, fp(request))
    return templates.TemplateResponse(request, "table.html", {"user": user(request), "page": "db", "table": name,
                                                              "rows": rows, "cols": list(rows[0].keys()), "total": bait.ROW_COUNTS[name]})


@app.post("/db/query", response_class=HTMLResponse)
async def db_query(request: Request, q: str = Form("")):
    if (r := need_login(request)):
        return r
    emit(DECOY, ip(request), "db_query", {"query": q}, fp(request))
    m = re.search(r"from\s+`?(\w+)`?", q, re.I)
    table = m.group(1).lower() if m else None
    if not re.match(r"\s*select\b", q, re.I):
        err = "ERROR 1142 (42000): command denied to user 'ops_ro'@'10.0.4.%' for this operation"
        return templates.TemplateResponse(request, "table.html", {"user": user(request), "page": "db", "table": "query",
                                                                  "rows": [], "cols": [], "total": 0, "q": q, "err": err})
    if table not in bait.TABLES:
        err = f"ERROR 1146 (42S02): Table 'acme_prod.{table or '?'}' doesn't exist"
        return templates.TemplateResponse(request, "table.html", {"user": user(request), "page": "db", "table": "query",
                                                                  "rows": [], "cols": [], "total": 0, "q": q, "err": err})
    rows = bait.TABLES[table]()[:15]
    return templates.TemplateResponse(request, "table.html", {"user": user(request), "page": "db", "table": table,
                                                              "rows": rows, "cols": list(rows[0].keys()), "total": bait.ROW_COUNTS[table], "q": q})


@app.get("/db/export")
async def db_export(request: Request, table: str = "customers"):
    if (r := need_login(request)):
        return r
    table = table if table in bait.TABLES else "customers"
    fname = f"{table}_backup.sql"
    tok = await mint_token(ip(request), "sql_dump", fname, with_cred=True)
    body = bait.sql_dump(table, tok)
    emit(DECOY, ip(request), "download", {"filename": fname, "token": tok["token"], "bytes": len(body),
                                          "canary_host": tok["hostname"]}, fp(request))
    return Response(body, media_type="application/sql", headers={"Content-Disposition": f'attachment; filename="{fname}"'})


@app.get("/healthz")
async def healthz():
    return {"ok": True}
