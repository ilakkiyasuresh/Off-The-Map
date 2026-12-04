"""The protected 'real' app. Stands in for production behind the gateway, so a block can be shown live."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json

PAGE = b"""<!doctype html><html><head><meta charset=utf-8><title>Acme Payroll</title>
<style>body{font:15px system-ui;background:#f8fafc;margin:0}div{max-width:560px;margin:80px auto;background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:28px}</style>
</head><body><div><h2>Acme Payroll &middot; production</h2><p>This is the real application Off The Map protects.
If you can read this, your address is not blocked.</p></div></body></html>"""


class H(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

    def do_GET(self):
        if self.path.startswith("/api/health"):
            body, ctype = json.dumps({"ok": True, "app": "acme-payroll"}).encode(), "application/json"
        else:
            body, ctype = PAGE, "text/html; charset=utf-8"
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        print("realapp", self.headers.get("X-Forwarded-For", self.client_address[0]), fmt % args, flush=True)


ThreadingHTTPServer(("0.0.0.0", 8000), H).serve_forever()
