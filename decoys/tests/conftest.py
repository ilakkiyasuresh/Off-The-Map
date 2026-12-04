"""Decoy tests run without the engine: a stub `persona` module stands in for the startup fetch."""
import sys
import types
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

_persona = types.ModuleType("persona")
_persona.HOST = "ops-db-01"
_persona.BASE_HOST = "ops-db-01"
_persona.SSH_BANNER = "OpenSSH_8.2p1 Ubuntu-4ubuntu0.5"
_persona.WEB_BANNER = "nginx/1.18.0 (Ubuntu)"
_persona.P = {"hostname": _persona.HOST, "ssh_banner": _persona.SSH_BANNER, "web_banner": _persona.WEB_BANNER}
_persona.fix = lambda text: text
sys.modules["persona"] = _persona
