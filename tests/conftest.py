"""Shared pytest fixtures.

The tests use the REAL trained model artifact and REAL held-out CICIDS2017 test
samples (data/processed/splits_v2/demo_replay_samples.csv). Inputs that are
deliberately broken (missing features, NaN, strings, ...) are synthetic and are
labelled as such in each test. Passing tests are evidence that the software
works, not evidence of real-world detection performance.
"""

import json
import sys
from pathlib import Path

import pandas as pd
import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from backend.app import create_app  # noqa: E402

SAMPLES_FILE = ROOT / "data" / "processed" / "splits_v2" / "demo_replay_samples.csv"
MANIFEST = ROOT / "models" / "model_manifest.json"

requires_model = pytest.mark.skipif(not MANIFEST.exists(), reason="trained model not available")
requires_samples = pytest.mark.skipif(not SAMPLES_FILE.exists(), reason="replay samples not built")


def make_app(tmp_path, **overrides):
    cfg = {
        "TESTING": True,
        "DATABASE_PATH": tmp_path / "test.db",
        "LEGACY_HISTORY_FILE": None,
        "LOG_DIR": tmp_path / "logs",
    }
    cfg.update(overrides)
    return create_app(cfg)


@pytest.fixture()
def app(tmp_path):
    return make_app(tmp_path)


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture(scope="session")
def samples():
    df = pd.read_csv(SAMPLES_FILE)
    return df


def features_of(row):
    return {k: float(v) for k, v in row.items() if k not in ("Label", "sample_id")}


@pytest.fixture(scope="session")
def benign_flow(samples):
    return features_of(samples[samples.Label == "BENIGN"].iloc[0])


@pytest.fixture(scope="session")
def ddos_flow(samples):
    return features_of(samples[samples.Label == "DDoS"].iloc[0])


def post_json(client, url, payload, **headers):
    return client.post(url, data=json.dumps(payload), content_type="application/json",
                       headers=headers)
