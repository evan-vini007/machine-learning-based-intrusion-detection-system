"""Vercel serverless entry point for the ML-IDS Flask application.

Vercel's filesystem is read-only except /tmp, so the SQLite database and logs
are redirected there. Data stored in /tmp is temporary and is lost when the
serverless instance is recycled.
"""

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

os.environ.setdefault("MLIDS_DB_PATH", "/tmp/mlids/mlids.db")
os.environ.setdefault("MLIDS_LOG_DIR", "/tmp/mlids/logs")

from backend.app import create_app  # noqa: E402

app = create_app()
