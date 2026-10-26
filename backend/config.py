"""Application configuration.

Values can be overridden with environment variables (see config/.env.example).
No secrets are stored in this file.
"""

import os
import secrets
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent


def _env_path(name, default):
    value = os.environ.get(name)
    return Path(value) if value else default


def _env_int(name, default):
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


class Config:
    PROJECT_ROOT = PROJECT_ROOT

    # --- Model --------------------------------------------------------------
    MODEL_MANIFEST = _env_path("MLIDS_MODEL_MANIFEST", PROJECT_ROOT / "models" / "model_manifest.json")
    EVALUATION_FILE = _env_path(
        "MLIDS_EVALUATION_FILE", PROJECT_ROOT / "results" / "evaluation" / "final_evaluation.json"
    )
    DEMO_SAMPLES_FILE = _env_path(
        "MLIDS_DEMO_SAMPLES", PROJECT_ROOT / "data" / "processed" / "splits_v2" / "demo_replay_samples.csv"
    )

    # --- Storage ------------------------------------------------------------
    DATABASE_PATH = _env_path("MLIDS_DB_PATH", PROJECT_ROOT / "database" / "mlids.db")
    LEGACY_HISTORY_FILE = _env_path(
        "MLIDS_LEGACY_HISTORY", PROJECT_ROOT / "data" / "processed" / "detection_history.json"
    )
    SEVERITY_RULES_FILE = _env_path(
        "MLIDS_SEVERITY_RULES", PROJECT_ROOT / "config" / "severity_rules.json"
    )

    # --- Limits -------------------------------------------------------------
    MAX_CONTENT_LENGTH = _env_int("MLIDS_MAX_UPLOAD_BYTES", 5 * 1024 * 1024)
    MAX_BATCH_ROWS = _env_int("MLIDS_MAX_BATCH_ROWS", 5000)
    MAX_PAGE_SIZE = 100
    MAX_EXPORT_ROWS = _env_int("MLIDS_MAX_EXPORT_ROWS", 50000)

    # --- Logging ------------------------------------------------------------
    LOG_DIR = _env_path("MLIDS_LOG_DIR", PROJECT_ROOT / "logs")

    # --- Flask --------------------------------------------------------------
    # No sessions or cookies are used; a random per-process key is sufficient
    # unless an explicit key is supplied.
    SECRET_KEY = os.environ.get("MLIDS_SECRET_KEY") or secrets.token_hex(32)
    DEBUG = os.environ.get("MLIDS_DEBUG", "0") == "1"
    HOST = os.environ.get("MLIDS_HOST", "127.0.0.1")
    PORT = _env_int("MLIDS_PORT", 5000)
    JSON_SORT_KEYS = False
    TESTING = False
