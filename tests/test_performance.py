"""Performance checks with representative input sizes.

Bounds are deliberately generous (several times the latency measured on the
development laptop) so the tests catch regressions such as reloading the model
or re-reading datasets per request, without being flaky on slower machines.
"""

import time

import numpy as np

from conftest import features_of, make_app, post_json, requires_model, requires_samples

pytestmark = [requires_model, requires_samples]


def test_model_initialisation_time(tmp_path):
    t0 = time.perf_counter()
    app = make_app(tmp_path)
    elapsed = time.perf_counter() - t0
    assert app.extensions["mlids"]["model"].ready
    assert elapsed < 15, f"startup took {elapsed:.1f}s"


def test_single_prediction_latency(client, samples):
    flows = [features_of(r) for _, r in samples.head(60).iterrows()]
    times = []
    for f in flows:
        t0 = time.perf_counter()
        r = post_json(client, "/api/predict", {"features": f, "store": False})
        times.append((time.perf_counter() - t0) * 1000)
        assert r.status_code == 200
    times = times[5:]  # discard warm-up
    median, p95 = float(np.median(times)), float(np.percentile(times, 95))
    print(f"\n/api/predict single flow: median {median:.1f} ms, p95 {p95:.1f} ms (n={len(times)})")
    assert median < 100 and p95 < 250


def test_replay_detection_latency(client):
    times = []
    for _ in range(25):
        t0 = time.perf_counter()
        r = post_json(client, "/api/detect-real", {})
        times.append((time.perf_counter() - t0) * 1000)
        assert r.status_code == 200
    median = float(np.median(times[3:]))
    print(f"\n/api/detect-real (validate+predict+store): median {median:.1f} ms")
    assert median < 150


def test_batch_throughput(client, samples):
    flows = [features_of(r) for _, r in samples.head(1000).iterrows()]
    t0 = time.perf_counter()
    r = post_json(client, "/api/predict", {"flows": flows, "store": False})
    elapsed = time.perf_counter() - t0
    assert r.status_code == 200 and len(r.get_json()["results"]) == 1000
    print(f"\nbatch of 1000 flows: {elapsed:.2f}s ({1000 / elapsed:.0f} flows/s incl. validation + JSON)")
    assert elapsed < 10


def test_dashboard_queries_bounded_with_large_history(app):
    """Dashboard endpoints must stay fast with a large history (5,000 records)."""
    storage = app.extensions["mlids"]["storage"]
    recs = [{"source": "api", "prediction": "ATTACK" if i % 3 == 0 else "BENIGN",
             "attack_type": "DDoS" if i % 3 == 0 else None,
             "severity": "high" if i % 3 == 0 else "info", "confidence": 0.9}
            for i in range(5000)]
    storage.add_detections(recs, "critical")  # no incidents, keeps the test focused on queries
    c = app.test_client()
    for url in ("/api/overview", "/api/detections?page=50&page_size=50", "/api/detections?q=DDoS",
                "/api/reports/summary"):
        c.get(url)  # warm
        t0 = time.perf_counter()
        r = c.get(url)
        ms = (time.perf_counter() - t0) * 1000
        assert r.status_code == 200
        print(f"\n{url}: {ms:.1f} ms with 5,000 records")
        assert ms < 500, url
    assert len(c.get("/api/overview").get_json()["recent"]) == 8  # payload stays small
