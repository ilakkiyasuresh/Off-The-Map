"""The decoy identity (hostname + banners) chosen by the engine at startup, shared by every decoy so the web
bait, the SSH prompt and the AI shell all describe the same machine. Falls back to the built-in names."""
import json
import os
import time
import urllib.request

ENGINE = os.environ.get("OTM_ENGINE_URL", "http://engine:8000")
KEY = os.environ.get("OTM_INTERNAL_KEY", "change-me")
DEFAULT = {"hostname": "ops-db-01", "ssh_banner": "OpenSSH_8.2p1 Ubuntu-4ubuntu0.5", "web_banner": "nginx/1.18.0 (Ubuntu)"}
BASE_HOST = "ops-db-01"  # the name written into the bait text; replaced with the live persona


def _fetch() -> dict:
    for _ in range(15):
        try:
            req = urllib.request.Request(ENGINE + "/internal/persona", headers={"X-OTM-Key": KEY})
            return {**DEFAULT, **json.loads(urllib.request.urlopen(req, timeout=3).read())}
        except Exception:
            time.sleep(2)
    print("persona: engine unreachable, using defaults", flush=True)
    return DEFAULT


P = _fetch()
HOST = P["hostname"]
SSH_BANNER = P["ssh_banner"]
WEB_BANNER = P["web_banner"]


def fix(text: str) -> str:
    return text.replace(BASE_HOST, HOST) if isinstance(text, str) and HOST != BASE_HOST else text
