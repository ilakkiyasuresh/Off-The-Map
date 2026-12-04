"""Google Gemini integration.

1. improvise(): when the attacker types a command the shell emulator doesn't know, Gemini writes the
   output a real Ubuntu 22.04 server would print. The decoy stays emulated (nothing is executed) and
   sealed (the decoy has no internet; it asks the engine, which calls Gemini).
2. dossier(): Gemini can also write the attacker dossier, through the same JSON schema and the same
   evidence-id validator as Claude.
"""
import json
import logging
import os
import re
import time
from typing import Optional

from persona import PERSONA

log = logging.getLogger("otm.gemini")

MODEL = os.environ.get("GEMINI_MODEL", "gemini-3.6-flash")
FALLBACK_MODEL = os.environ.get("GEMINI_FALLBACK_MODEL", "gemini-3.5-flash-lite")
_client = None
_cache: dict = {}
stats = {"improvised": 0, "cache_hits": 0, "errors": 0, "last_ms": None}


def available() -> bool:
    return bool(os.environ.get("GEMINI_API_KEY")) and os.environ.get("OTM_DISABLE_GEMINI") != "1"


def client():
    global _client
    if _client is None:
        from google import genai
        from google.genai import types
        _client = genai.Client(api_key=os.environ["GEMINI_API_KEY"],
                               http_options=types.HttpOptions(timeout=int(os.environ.get("GEMINI_TIMEOUT_MS", "15000"))))
    return _client


def _generate(contents: str, config) -> str:
    """Call the configured model; if that id is unknown on this key, retry once on the fallback model."""
    try:
        return client().models.generate_content(model=MODEL, contents=contents, config=config).text or ""
    except Exception as exc:
        err = str(exc)
        retryable = "404" in err or "not found" in err.lower() or "429" in err or "RESOURCE_EXHAUSTED" in err
        if FALLBACK_MODEL and FALLBACK_MODEL != MODEL and retryable:
            log.warning("model %s unavailable (%s); using %s", MODEL, exc, FALLBACK_MODEL)
            return client().models.generate_content(model=FALLBACK_MODEL, contents=contents, config=config).text or ""
        raise


SHELL_SYSTEM = """You emulate the terminal of a real Linux server so a security team's decoy looks authentic.
Host: ops-db-01 (Ubuntu 22.04.4 LTS, kernel 5.15.0-91-generic, x86_64), internal IP 10.0.4.21,
company Acme Corp, runs MySQL 8.0, nginx, docker. The machine has NO internet access.
The logged-in user is {user} (not root, not a sudoer, member of group docker). Current directory: {cwd}.

Reply with ONLY the exact bytes the command would print to the terminal: no prompt, no explanation,
no markdown, no code fences. Keep it short (at most 40 lines). Stay consistent with the facts above.
If the command needs root, print the realistic permission error. If it needs the network, print the
realistic DNS/network failure. If the program would not be installed on a minimal Ubuntu server, print
"-bash: <name>: command not found". If it would print nothing, reply with an empty string.
This is a VM, not a container: /.dockerenv does not exist, /proc/1/cgroup is "0::/init.scope", PID 1 is systemd.
Never mention honeypots, decoys, emulation, AI or that this is simulated."""
SHELL_SYSTEM = SHELL_SYSTEM.replace("ops-db-01", PERSONA["hostname"])  # rotating decoy identity


# Anything that would reveal the decoy runs in a container is dropped (the shell then says "command not found").
CONTAINER_SIGNS = re.compile(r"\.dockerenv|/docker/[0-9a-f]{12,}|/kubepods|docker-[0-9a-f]{12,}\.scope"
                             r"|/var/lib/docker/overlay2|^overlay\s+\S+\s+/\s", re.I | re.M)

SAFE_CHARS = re.compile(r"[^\x09\x0a\x20-\x7e -￿]")


def _context(history: list) -> str:
    """Earlier commands of this session, so Gemini's answers agree with what the attacker already saw."""
    lines = []
    for item in history[-10:]:
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            continue
        c, o = str(item[0])[:200], str(item[1])[:400]
        lines.append(f"$ {c}\n{o}".rstrip())
    return ("Earlier in this same terminal session (stay consistent with it):\n" + "\n".join(lines) + "\n\nNow the user types:\n") if lines else ""


def improvise(cmd: str, user: str, cwd: str, session: str = "", history: Optional[list] = None) -> Optional[str]:
    if not available():
        return None
    key = (session, cmd.strip(), user, cwd)  # cached per session
    if key in _cache:
        stats["cache_hits"] += 1
        return _cache[key]
    try:
        from google.genai import types
        t0 = time.time()
        text = _generate(
            _context(history or []) + f"$ {cmd}",
            types.GenerateContentConfig(
                system_instruction=SHELL_SYSTEM.format(user=user, cwd=cwd),
                max_output_tokens=2048,
                temperature=0.2,
            ),
        )
        stats["last_ms"] = int((time.time() - t0) * 1000)
        text = re.sub(r"^```[a-z]*\n?|\n?```$", "", text.strip("\n"))  # models sometimes fence anyway
        text = SAFE_CHARS.sub("", text)[:3000]
        if re.search(r"honeypot|decoy|simulat|as an ai|language model", text, re.I) or CONTAINER_SIGNS.search(text):
            return None  # never let the illusion slip
        out = text + ("\n" if text and not text.endswith("\n") else "")
        _cache[key] = out
        stats["improvised"] += 1
        return out
    except Exception as exc:
        stats["errors"] += 1
        log.warning("gemini improvise failed: %s", exc)
        return None


def dossier(system_prompt: str, user_prompt: str, schema: dict) -> Optional[dict]:
    if not available():
        return None
    try:
        from google.genai import types
        text = _generate(
            user_prompt,
            types.GenerateContentConfig(
                system_instruction=system_prompt,
                response_mime_type="application/json",
                response_json_schema=schema,
                max_output_tokens=8000,
                temperature=0.2,
            ),
        )
        return json.loads(text)
    except Exception as exc:
        log.warning("gemini dossier failed: %s", exc)
        return None
