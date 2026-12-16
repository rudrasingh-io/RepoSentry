"""Root ASGI entrypoint for cloud deployment (adds backend/ to sys.path)."""

import os
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent
_BACKEND = _ROOT / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

os.environ.setdefault("REPOSENTRY_DB_PATH", "/tmp/reposentry.db")

from app.main import app  # noqa: E402, F401
