"""Shared test setup: import the engine modules with a throwaway database and no static dashboard."""
import os
import sys
import tempfile
from pathlib import Path

ENGINE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ENGINE_DIR))

_tmp = tempfile.mkdtemp(prefix="otm-test-")
os.environ.setdefault("OTM_DB", os.path.join(_tmp, "otm.db"))
os.environ.setdefault("OTM_STATIC", os.path.join(_tmp, "no-static"))
os.environ.setdefault("OTM_INTERNAL_KEY", "test-internal-key")
os.environ.pop("GEMINI_API_KEY", None)
os.environ.pop("ANTHROPIC_API_KEY", None)
os.environ["DOSSIER_PROVIDER"] = "none"
