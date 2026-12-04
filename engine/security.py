"""HTTP hardening for the engine: security headers, optional dashboard token, rate limits, body size cap.

Everything here is opt-out-free and cheap: one middleware, in-memory counters, no new dependencies.

* Security headers (CSP, nosniff, frame-ancestors, referrer policy) on every response, except the
  fake AWS endpoint and the canary beacon, which must look like the real services they imitate.
* ``OTM_DASHBOARD_TOKEN``: when set, the dashboard API and WebSocket need that token. Open the
  dashboard once as ``http://host:8000/?token=<token>``; an HttpOnly, SameSite=Strict cookie is set
  and the page works as usual. Scripts can send ``Authorization: Bearer <token>`` instead.
* Per-IP sliding-window rate limits on the dashboard API and on the public canary endpoints.
  Internal decoy-to-engine calls are authenticated with the internal key and are not limited.
* Request bodies larger than ``OTM_MAX_BODY`` bytes (default 1 MiB) are refused with 413.
"""
from __future__ import annotations

import hmac
import os
import time
from collections import defaultdict, deque
from typing import Awaitable, Callable, Deque, Dict, Optional, Tuple

from fastapi import Request
from fastapi.responses import JSONResponse, Response

DASHBOARD_TOKEN: str = os.environ.get("OTM_DASHBOARD_TOKEN", "").strip()
TOKEN_COOKIE = "otm_token"
MAX_BODY: int = int(os.environ.get("OTM_MAX_BODY", str(1024 * 1024)))

# (requests, window seconds) per client IP and route group
RATE_LIMITS: Dict[str, Tuple[int, float]] = {
    "api": (int(os.environ.get("OTM_RATE_API", "600")), 60.0),
    "public": (int(os.environ.get("OTM_RATE_PUBLIC", "120")), 60.0),
}

CSP = ("default-src 'self'; script-src 'self'; "
       "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data:; "
       "connect-src 'self' ws: wss:; object-src 'none'; base-uri 'self'; "
       "form-action 'self'; frame-ancestors 'none'")

SECURITY_HEADERS: Dict[str, str] = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Content-Security-Policy": CSP,
}

# Paths that impersonate third-party services: no extra headers, so they stay convincing.
DISGUISED_PREFIXES = ("/aws", "/t/")


def route_group(path: str) -> Optional[str]:
    """Which rate-limit bucket a path belongs to, or None when it is not limited."""
    if path.startswith("/api/"):
        return "api"
    if path.startswith(DISGUISED_PREFIXES):
        return "public"
    return None


class RateLimiter:
    """Sliding-window counter per (client, group). Memory is bounded by pruning idle clients."""

    def __init__(self, limits: Dict[str, Tuple[int, float]]) -> None:
        self.limits = limits
        self.hits: Dict[Tuple[str, str], Deque[float]] = defaultdict(deque)
        self._last_prune = time.monotonic()

    def allow(self, client: str, group: str, now: Optional[float] = None) -> Tuple[bool, int]:
        """Record one request. Returns (allowed, seconds until the client may retry)."""
        now = time.monotonic() if now is None else now
        limit, window = self.limits[group]
        q = self.hits[(client, group)]
        while q and now - q[0] >= window:
            q.popleft()
        if len(q) >= limit:
            return False, max(1, int(window - (now - q[0])) + 1)
        q.append(now)
        if now - self._last_prune > 300:
            self._prune(now)
        return True, 0

    def _prune(self, now: float) -> None:
        longest = max(w for _, w in self.limits.values())
        for key in [k for k, q in self.hits.items() if not q or now - q[-1] > longest]:
            del self.hits[key]
        self._last_prune = now


limiter = RateLimiter(RATE_LIMITS)


def token_ok(supplied: Optional[str]) -> bool:
    """Constant-time comparison with the dashboard token. Always true when no token is configured."""
    if not DASHBOARD_TOKEN:
        return True
    return bool(supplied) and hmac.compare_digest(supplied.encode(), DASHBOARD_TOKEN.encode())


def request_token(headers, cookies, query) -> Optional[str]:
    """The dashboard token from an Authorization header, the session cookie or ?token=."""
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    return cookies.get(TOKEN_COOKIE) or query.get("token")


def client_ip(request: Request) -> str:
    """Peer address of the HTTP client (the engine is not behind a trusted proxy for the dashboard)."""
    return request.client.host if request.client else "unknown"


def needs_token(path: str) -> bool:
    """Dashboard API paths that require the token when one is configured."""
    return path.startswith("/api/")


async def security_middleware(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
    """Apply body cap, token check, rate limit and security headers to one HTTP request."""
    path = request.url.path

    length = request.headers.get("content-length")
    if length and length.isdigit() and int(length) > MAX_BODY:
        return JSONResponse({"detail": "request body too large"}, status_code=413)

    supplied = request_token(request.headers, request.cookies, request.query_params)
    if DASHBOARD_TOKEN and needs_token(path) and not token_ok(supplied):
        return JSONResponse({"detail": "dashboard token required"}, status_code=401,
                            headers={"WWW-Authenticate": "Bearer"})

    group = route_group(path)
    if group:
        allowed, retry = limiter.allow(client_ip(request), group)
        if not allowed:
            return JSONResponse({"detail": "too many requests"}, status_code=429, headers={"Retry-After": str(retry)})

    response = await call_next(request)

    # First visit with ?token=...: remember it in an HttpOnly cookie so the page's own requests carry it.
    if DASHBOARD_TOKEN and request.query_params.get("token") and token_ok(request.query_params.get("token")):
        response.set_cookie(TOKEN_COOKIE, DASHBOARD_TOKEN, httponly=True, samesite="strict",
                            secure=request.url.scheme == "https")

    if not path.startswith(DISGUISED_PREFIXES):
        for k, v in SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)
        if path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
    return response
