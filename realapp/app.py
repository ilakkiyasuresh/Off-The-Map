"""The protected 'real' app. Stands in for production behind the gateway, so a block can be shown live.

It also carries one honeytoken: a planted admin account (OTM_HONEYTOKEN_USER, default svc_payroll_admin)
whose credentials are left in places only an intruder would read. Nobody legitimate ever uses it, so any
login attempt with it always fails and raises a CRITICAL event in the engine.
"""
import html
import json
import os
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

ENGINE = os.environ.get("OTM_ENGINE_URL", "http://engine:8000")
KEY = os.environ.get("OTM_INTERNAL_KEY", "change-me")
HONEY_USER = os.environ.get("OTM_HONEYTOKEN_USER", "svc_payroll_admin")

STYLE = ("<style>body{font:15px system-ui;background:#f8fafc;margin:0}.c{display:block;max-width:560px;margin:80px auto;background:#fff;"
         "border:1px solid #e2e8f0;border-radius:8px;padding:28px}label{display:block;margin:12px 0 4px;color:#475569}"
         "input{width:100%;padding:8px;border:1px solid #cbd5e1;border-radius:6px;box-sizing:border-box}"
         "button{margin-top:16px;padding:9px 18px;background:#0f172a;color:#fff;border:0;border-radius:6px}"
         ".err{color:#b91c1c;margin-top:12px}h1{font-size:1.5em}"
         "a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid #2563eb;outline-offset:2px}</style>")

PAGE = ("<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">"
        "<title>Acme Payroll</title>" + STYLE + "</head><body><main class=c>"
        "<h1>Acme Payroll &middot; production</h1><p>This is the real application Off The Map protects.\n"
        "If you can read this, your address is not blocked.</p><p><a href=/login>Staff sign in</a></p></main></body></html>").encode()


def login_page(error: str = "") -> bytes:
    err = f"<div class=err role=alert>{html.escape(error)}</div>" if error else ""
    return ("<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\">"
            "<title>Sign in &middot; Acme Payroll</title>" + STYLE + "</head><body>"
            "<main class=c><h1>Acme Payroll &middot; sign in</h1><form method=post action=/login>"
            "<label for=username>Username</label><input id=username name=username autocomplete=username required>"
            "<label for=password>Password</label><input id=password name=password type=password autocomplete=current-password required>"
            f"<button type=submit>Sign in</button>{err}</form></main></body></html>").encode()


def report_honeytoken(src_ip: str, username: str, password: str, user_agent: str):
    body = json.dumps({"decoy": "realapp", "src_ip": src_ip, "kind": "honeytoken_used",
                       "payload": {"username": username, "password": password, "path": "/login",
                                   "user_agent": user_agent},
                       "fingerprint": "ua:" + (user_agent or "-")[:120]}).encode()
    req = urllib.request.Request(ENGINE + "/internal/event", data=body, method="POST",
                                 headers={"Content-Type": "application/json", "X-OTM-Key": KEY})
    try:
        urllib.request.urlopen(req, timeout=5).read()
    except Exception as exc:  # the real app must never break because the engine is down
        print("realapp: engine unreachable:", exc, flush=True)


class H(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def client_ip(self) -> str:
        return (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()

    def send(self, code: int, body: bytes, ctype="text/html; charset=utf-8"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/api/health"):
            self.send(200, json.dumps({"ok": True, "app": "acme-payroll"}).encode(), "application/json")
        elif self.path.startswith("/login"):
            self.send(200, login_page())
        else:
            self.send(200, PAGE)

    def do_POST(self):
        if not self.path.startswith("/login"):
            self.send(404, b"not found\n", "text/plain")
            return
        n = min(int(self.headers.get("Content-Length") or 0), 8192)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        user = (form.get("username") or [""])[0].strip()
        pw = (form.get("password") or [""])[0]
        if user.lower() == HONEY_USER.lower():
            threading.Thread(target=report_honeytoken, daemon=True,
                             args=(self.client_ip(), user, pw, self.headers.get("User-Agent", ""))).start()
        # No account can sign in here in the demo; the planted admin never can.
        self.send(401, login_page("Invalid username or password."))

    def log_message(self, fmt, *args):
        print("realapp", self.client_ip(), fmt % args, flush=True)


ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
