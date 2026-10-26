"""API, workflow and regression tests for the ML-IDS Flask application."""

import csv
import io
import json
import math
import threading

import pytest

from conftest import (
    features_of, make_app, post_json, requires_model, requires_samples,
)

pytestmark = [requires_model, requires_samples]


# 1-3 ------------------------------------------------------------ startup / health / model
def test_application_starts(app):
    ext = app.extensions["mlids"]
    assert set(ext) >= {"storage", "model", "severity", "samples", "evaluation"}
    assert ext["startup_seconds"] < 30


def test_health_endpoint(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    body = r.get_json()
    assert body["status"] == "ok"
    assert body["components"]["model"]["ok"] is True
    assert body["components"]["database"]["ok"] is True
    # live monitoring must never be reported as running
    assert body["components"]["live_monitoring"]["available"] is False


def test_model_loaded_once_with_metadata(app, client):
    model = app.extensions["mlids"]["model"]
    assert model.ready
    first_bundle = model.bundle
    meta = client.get("/api/model").get_json()["model"]
    assert meta["loaded"] is True
    assert meta["n_features"] == len(meta["features"]) == 61
    assert "BENIGN" in meta["classes"] and len(meta["classes"]) == 12
    assert 0 < meta["attack_threshold"] < 1
    # predictions do not reload the artifact
    post_json(client, "/api/detect-real", {})
    assert model.bundle is first_bundle


# 4-5, 10 --------------------------------------------------------- valid inputs + schema
def test_valid_benign_input(client, samples):
    """Real held-out BENIGN flows: the model should classify (almost) all as benign."""
    flows = [features_of(r) for _, r in samples[samples.Label == "BENIGN"].head(50).iterrows()]
    r = post_json(client, "/api/predict", {"flows": flows, "store": False})
    assert r.status_code == 200
    preds = [x["prediction"] for x in r.get_json()["results"]]
    assert preds.count("BENIGN") >= 47


def test_valid_attack_input(client, samples):
    """Real held-out DDoS flows should be flagged as attacks."""
    flows = [features_of(r) for _, r in samples[samples.Label == "DDoS"].head(50).iterrows()]
    r = post_json(client, "/api/predict", {"flows": flows, "store": False})
    results = r.get_json()["results"]
    assert sum(x["prediction"] == "ATTACK" for x in results) >= 48
    assert sum(x["attack_type"] == "DDoS" for x in results) >= 47


def test_prediction_response_schema(client, ddos_flow):
    r = post_json(client, "/api/predict", {"features": ddos_flow})
    assert r.status_code == 200
    res = r.get_json()["results"][0]
    for key in ("id", "prediction", "attack_type", "confidence", "attack_score", "top_classes",
                "severity", "severity_reason", "model_version", "source"):
        assert key in res, key
    assert res["prediction"] in ("ATTACK", "BENIGN")
    assert 0.0 <= res["confidence"] <= 1.0
    assert len(res["top_classes"]) == 3
    assert "features" not in res  # raw features are not echoed back


# 6-9 ------------------------------------------------------------- invalid inputs (synthetic)
def test_missing_features_rejected(client, benign_flow):
    flow = dict(benign_flow)
    flow.pop("Destination Port")
    flow.pop("Flow Duration")
    r = post_json(client, "/api/predict", {"features": flow})
    assert r.status_code == 422
    err = r.get_json()["errors"]["0"]
    assert set(err["missing"]) == {"Destination Port", "Flow Duration"}


def test_unknown_feature_rejected(client, benign_flow):
    r = post_json(client, "/api/predict", {"features": {**benign_flow, "Src IP": 5}})
    assert r.status_code == 422
    assert r.get_json()["errors"]["0"]["unexpected"] == ["Src IP"]


@pytest.mark.parametrize("bad", ["abc", True, None, [1, 2], {"x": 1}, ""])
def test_invalid_types_rejected(client, benign_flow, bad):
    r = post_json(client, "/api/predict", {"features": {**benign_flow, "Flow Duration": bad}})
    assert r.status_code == 422
    assert "Flow Duration" in r.get_json()["errors"]["0"]["invalid_values"]


@pytest.mark.parametrize("bad", ["nan", "NaN", "inf", "-Infinity", "1e400"])
def test_nan_and_infinity_strings_rejected(client, benign_flow, bad):
    r = post_json(client, "/api/predict", {"features": {**benign_flow, "Flow Bytes/s": bad}})
    assert r.status_code == 422


def test_nan_json_literal_rejected(client, benign_flow):
    body = json.dumps({"features": {**benign_flow, "Flow Bytes/s": math.nan}})  # emits NaN
    assert "NaN" in body
    r = client.post("/api/predict", data=body, content_type="application/json")
    assert r.status_code == 422
    assert r.get_json()["errors"]["0"]["invalid_values"]["Flow Bytes/s"] == "is NaN"


def test_infinite_value_in_csv_rejected(client, samples):
    df = samples[samples.Label == "BENIGN"].head(2).drop(columns=["sample_id"]).copy()
    df["Flow Bytes/s"] = df["Flow Bytes/s"].astype(object)
    df.iloc[0, df.columns.get_loc("Flow Bytes/s")] = "Infinity"
    r = client.post("/api/upload", data={"file": (io.BytesIO(df.to_csv(index=False).encode()), "x.csv")},
                    headers={"X-Requested-With": "fetch"}, content_type="multipart/form-data")
    body = r.get_json()
    assert r.status_code == 200
    assert body["valid_rows"] == 1 and body["invalid_rows"] == 1
    assert "2" in body["errors"]  # CSV line 2 (first data row)


@pytest.mark.parametrize("payload", [None, {}, {"features": {}}, {"flows": []}, {"other": 1}])
def test_empty_requests_rejected(client, payload):
    if payload is None:
        r = client.post("/api/predict", data="", content_type="application/json")
    else:
        r = post_json(client, "/api/predict", payload)
    assert r.status_code in (400, 422)
    assert r.get_json()["success"] is False


def test_batch_size_limit(tmp_path, benign_flow):
    app = make_app(tmp_path, MAX_BATCH_ROWS=3)
    r = post_json(app.test_client(), "/api/predict", {"flows": [benign_flow] * 4})
    assert r.status_code == 413


# 11-12 ------------------------------------------------------------- alerts / persistence
def test_attack_creates_alert_and_incident(client, samples):
    r = post_json(client, "/api/detect-real", {"label": "Bot"})
    assert r.status_code == 200
    det = r.get_json()
    assert det["ground_truth"] == "Bot"
    if det["prediction"] == "ATTACK":
        assert det["severity"] in ("medium", "high", "critical")
        assert det["incident"] and det["incident"]["status"] == "new"
    benign = post_json(client, "/api/predict", {"features": features_of(
        samples[samples.Label == "BENIGN"].iloc[0])}).get_json()["results"][0]
    assert benign["severity"] == "info"
    assert client.get(f"/api/detections/{benign['id']}").get_json()["incident"] is None


def test_detection_persists_across_restart(tmp_path, ddos_flow):
    app1 = make_app(tmp_path)
    det_id = post_json(app1.test_client(), "/api/predict", {"features": ddos_flow}).get_json()["results"][0]["id"]
    app1.extensions["mlids"]["storage"].close()
    app2 = make_app(tmp_path)  # same database file
    r = app2.test_client().get(f"/api/detections/{det_id}")
    assert r.status_code == 200
    assert r.get_json()["prediction"] == "ATTACK"


def test_idempotency_key_prevents_duplicates(client):
    h = {"Idempotency-Key": "test-key-123"}
    a = post_json(client, "/api/detect-real", {}, **h).get_json()
    b = post_json(client, "/api/detect-real", {}, **h).get_json()
    assert a["id"] == b["id"]
    assert b.get("replayed") is True
    assert client.get("/api/detections").get_json()["total"] == 1


def test_get_on_detect_real_does_not_record(client):
    assert client.get("/api/detect-real").status_code == 405
    assert client.get("/api/detections").get_json()["total"] == 0


# 13 -------------------------------------------------------------- incident workflow
def _make_incident(client):
    for _ in range(10):
        det = post_json(client, "/api/detect-real", {"label": "DDoS"}).get_json()
        if det.get("incident"):
            return det["incident"]["id"]
    pytest.fail("no incident created from DDoS samples")


def test_incident_status_workflow_and_audit(client):
    inc_id = _make_incident(client)
    r = post_json(client, f"/api/incidents/{inc_id}/status",
                  {"status": "investigating", "analyst": "Alice", "note": "Looking"})
    assert r.status_code == 200 and r.get_json()["incident"]["status"] == "investigating"
    r = post_json(client, f"/api/incidents/{inc_id}/notes", {"note": "Confirmed flood", "analyst": "Alice"})
    assert r.status_code == 200
    r = post_json(client, f"/api/incidents/{inc_id}/status", {"status": "resolved", "analyst": "Bob"})
    inc = r.get_json()["incident"]
    assert inc["status"] == "resolved" and inc["resolved_at"]
    actions = [(e["action"], e.get("to_status"), e["analyst"]) for e in inc["events"]]
    assert actions[0][0] == "created"
    assert ("status_change", "investigating", "Alice") in actions
    assert ("note", None, "Alice") in actions
    assert ("status_change", "resolved", "Bob") in actions
    audit = client.get("/api/audit").get_json()["items"]
    assert sum(a["action"] == "incident_status_change" for a in audit) == 2


def test_invalid_incident_transitions(client):
    inc_id = _make_incident(client)
    post_json(client, f"/api/incidents/{inc_id}/status", {"status": "resolved"})
    r = post_json(client, f"/api/incidents/{inc_id}/status", {"status": "new"})
    assert r.status_code == 409
    r = post_json(client, f"/api/incidents/{inc_id}/status", {"status": "bogus"})
    assert r.status_code == 409
    assert client.get("/api/incidents/99999").status_code == 404
    r = post_json(client, f"/api/incidents/{inc_id}/notes", {"note": "   "})
    assert r.status_code == 400


def test_open_incident_filter(client):
    inc_id = _make_incident(client)
    assert client.get("/api/incidents?status=open").get_json()["total"] >= 1
    post_json(client, f"/api/incidents/{inc_id}/status", {"status": "resolved"})
    resolved = client.get("/api/incidents?status=resolved").get_json()
    assert any(i["id"] == inc_id for i in resolved["items"])
    assert client.get("/api/incidents?status=nope").status_code == 400


# 14-15 ------------------------------------------------------------ search / filters / paging
def _seed(client, samples, n_benign=7, n_ddos=5):
    flows = [features_of(r) for _, r in samples[samples.Label == "BENIGN"].head(n_benign).iterrows()]
    flows += [features_of(r) for _, r in samples[samples.Label == "DDoS"].head(n_ddos).iterrows()]
    return post_json(client, "/api/predict", {"flows": flows}).get_json()["results"]


def test_search_and_filters(client, samples):
    results = _seed(client, samples)
    n_attack = sum(r["prediction"] == "ATTACK" for r in results)
    j = client.get("/api/detections?prediction=ATTACK").get_json()
    assert j["total"] == n_attack
    assert all(i["prediction"] == "ATTACK" for i in j["items"])
    j = client.get("/api/detections?attack_type=DDoS").get_json()
    assert j["total"] >= 1 and all(i["attack_type"] == "DDoS" for i in j["items"])
    j = client.get("/api/detections?q=ddos").get_json()
    assert j["total"] >= 1
    j = client.get(f"/api/detections?q=%23{results[0]['id']}").get_json()
    assert any(i["id"] == results[0]["id"] for i in j["items"])
    j = client.get("/api/detections?severity=info").get_json()
    assert all(i["severity"] == "info" for i in j["items"])
    assert client.get("/api/detections?date_from=2000-01-01T00:00:00Z").get_json()["total"] == 12
    assert client.get("/api/detections?date_to=2000-01-01T00:00:00Z").get_json()["total"] == 0
    assert client.get("/api/detections?prediction=maybe").status_code == 400
    assert client.get("/api/detections?date_from=yesterday").status_code == 400


def test_pagination_and_sorting(client, samples):
    _seed(client, samples)
    p1 = client.get("/api/detections?page=1&page_size=5").get_json()
    p3 = client.get("/api/detections?page=3&page_size=5").get_json()
    assert p1["total"] == 12 and p1["pages"] == 3
    assert len(p1["items"]) == 5 and len(p3["items"]) == 2
    ids = [i["id"] for i in p1["items"]] + [i["id"] for i in p3["items"]]
    assert len(set(ids)) == 7
    big = client.get("/api/detections?page_size=100000").get_json()
    assert big["page_size"] == 100  # bounded
    asc = client.get("/api/detections?sort=confidence&order=asc&page_size=100").get_json()["items"]
    conf = [i["confidence"] for i in asc]
    assert conf == sorted(conf)
    # legacy history endpoint is bounded too
    assert len(client.get("/api/history?limit=5").get_json()) == 5


# 16 ---------------------------------------------------------------- export
def test_csv_and_json_export(client, samples):
    _seed(client, samples)
    r = client.get("/api/export/detections.csv?prediction=ATTACK")
    assert r.status_code == 200 and r.mimetype == "text/csv"
    assert "attachment" in r.headers["Content-Disposition"]
    rows = list(csv.DictReader(io.StringIO(r.get_data(as_text=True))))
    assert rows and all(row["prediction"] == "ATTACK" for row in rows)
    assert {"id", "created_at", "attack_type", "severity", "model_version"} <= set(rows[0])
    j = client.get("/api/export/detections.json").get_json()
    assert j["count"] == 12
    assert client.get("/api/export/detections.xml").status_code == 404


def test_csv_export_neutralises_formula_injection(client, benign_flow):
    post_json(client, "/api/predict", {"flows": [{**benign_flow, "ref": "=HYPERLINK(\"x\")"}]})
    text = client.get("/api/export/detections.csv").get_data(as_text=True)
    assert "'=HYPERLINK" in text


# 17 --------------------------------------------------------------- dashboard endpoints
def test_dashboard_endpoints(client, samples):
    _seed(client, samples)
    o = client.get("/api/overview").get_json()
    assert o["total"] == 12 and o["attacks"] + o["benign"] == 12
    assert o["model"]["ready"] is True
    assert o["monitoring"]["available"] is False
    assert o["model_metrics"]["macro_f1"] > 0.5
    assert len(o["recent"]) == 8
    assert o["trend"]["points"]
    s = client.get("/api/stats").get_json()
    assert s["total"] == 12
    a = client.get("/api/analytics").get_json()
    assert a["success"] and a["total_events"] == 12
    rs = client.get("/api/reports/summary?attack_type=DDoS").get_json()
    assert rs["total"] == rs["attacks"]
    assert client.get("/api/monitoring/status").get_json()["running"] is False


def test_pages_render(client):
    for path in ("/", "/detection", "/history", "/incidents", "/model", "/reports", "/reports/print"):
        r = client.get(path)
        assert r.status_code == 200, path
        assert b"ML-IDS" in r.data
        assert r.headers["Content-Security-Policy"].startswith("default-src 'self'")
    assert client.get("/analytics").status_code == 301
    assert client.get("/static/vendor/chart.umd.min.js").status_code == 200


def test_model_endpoint_contains_evaluation(client):
    m = client.get("/api/model").get_json()
    ev = m["evaluation"]
    assert ev["final_model"]["test"]["n_samples"] > 100000
    assert "binary" in ev["final_model"]["test"]
    assert ev["model_version"] == m["model"]["model_version"]


# explanations --------------------------------------------------------------------------
def test_explanation_is_consistent_with_prediction(client, ddos_flow):
    res = post_json(client, "/api/predict", {"features": ddos_flow}).get_json()["results"][0]
    exp = client.get(f"/api/detections/{res['id']}/explanation").get_json()
    assert exp["cached"] is False
    assert len(exp["contributions"]) == 8
    # Saabas decomposition: base + sum(all contributions) == predicted score
    assert exp["predicted_score"] == pytest.approx(res["attack_score"], abs=1e-6)
    again = client.get(f"/api/detections/{res['id']}/explanation").get_json()
    assert again["cached"] is True


def test_explanation_unavailable_for_legacy_records(tmp_path):
    legacy = tmp_path / "legacy.json"
    legacy.write_text(json.dumps([{"id": 1, "timestamp": "2026-08-26 19:26:12", "prediction": "ATTACK",
                                   "attack_type": "DDoS", "confidence": 1.0, "risk": "CRITICAL"}]))
    app = make_app(tmp_path, LEGACY_HISTORY_FILE=legacy)
    c = app.test_client()
    det = c.get("/api/detections").get_json()["items"][0]
    assert c.get(f"/api/detections/{det['id']}/explanation").status_code == 409


# 18, 20 ------------------------------------------------------------ unavailable components
def test_corrupted_model_artifact_refused(tmp_path):
    from conftest import MANIFEST
    manifest = json.loads(MANIFEST.read_text())
    manifest["sha256"] = "0" * 64
    bad = MANIFEST.parent / "test_bad_manifest.json"
    bad.write_text(json.dumps(manifest))
    try:
        app = make_app(tmp_path, MODEL_MANIFEST=bad)
        model = app.extensions["mlids"]["model"]
        assert not model.ready and "integrity" in model.error
        c = app.test_client()
        assert c.get("/api/health").status_code == 503
        r = post_json(c, "/api/predict", {"features": {"a": 1}})
        assert r.status_code == 503
        assert post_json(c, "/api/detect-real", {}).status_code == 503
        assert c.get("/").status_code == 200  # UI still loads, with a banner
        assert b"could not be loaded" in c.get("/").data
        assert c.get("/api/detections").status_code == 200  # history still works
    finally:
        bad.unlink()


def test_incompatible_artifact_refused(tmp_path):
    """A valid pickle that is not an ML-IDS bundle must be rejected even with a matching hash."""
    import joblib
    from backend.model_service import sha256_of
    from conftest import MANIFEST
    art = MANIFEST.parent / "test_not_a_bundle.joblib"
    joblib.dump({"hello": "world"}, art)
    man = MANIFEST.parent / "test_incompat_manifest.json"
    man.write_text(json.dumps({"artifact": art.name, "sha256": sha256_of(art)}))
    try:
        app = make_app(tmp_path, MODEL_MANIFEST=man)
        assert "not an ML-IDS model bundle" in app.extensions["mlids"]["model"].error
    finally:
        art.unlink()
        man.unlink()


def test_missing_manifest_and_samples(tmp_path):
    app = make_app(tmp_path, MODEL_MANIFEST=tmp_path / "none.json",
                   DEMO_SAMPLES_FILE=tmp_path / "none.csv")
    c = app.test_client()
    assert "not found" in app.extensions["mlids"]["model"].error
    assert c.get("/api/replay/labels").status_code == 503
    assert c.get("/api/schema").status_code == 503


def test_unhandled_error_hides_internals(client, monkeypatch, app):
    def boom(*a, **k):
        raise RuntimeError("secret internal path C:/x")
    monkeypatch.setattr(app.extensions["mlids"]["storage"], "summary", boom)
    r = client.get("/api/overview")
    assert r.status_code == 500
    assert "secret" not in r.get_data(as_text=True)
    assert "reference" in r.get_json()["error"]


# 19 ---------------------------------------------------------------- concurrency
def test_concurrent_storage_writes(app):
    storage = app.extensions["mlids"]["storage"]
    errors = []

    def worker(k):
        try:
            for i in range(25):
                storage.add_detections([{
                    "source": "api", "prediction": "ATTACK" if i % 2 else "BENIGN",
                    "attack_type": "DDoS" if i % 2 else None, "severity": "high" if i % 2 else "info",
                    "confidence": 0.9, "source_ref": f"t{k}-{i}"}], "medium")
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(k,)) for k in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    page = storage.list_detections({}, page=1, page_size=1)
    assert page["total"] == 200
    with storage.connect() as db:
        assert db.execute("SELECT COUNT(DISTINCT id) FROM detections").fetchone()[0] == 200
        assert db.execute("SELECT COUNT(*) FROM incidents").fetchone()[0] == 8 * 12  # odd i in range(25)


def test_concurrent_api_requests(app):
    errors, ids = [], []
    lock = threading.Lock()

    def worker():
        c = app.test_client()
        for _ in range(5):
            r = post_json(c, "/api/detect-real", {})
            if r.status_code != 200:
                errors.append(r.status_code)
            else:
                with lock:
                    ids.append(r.get_json()["id"])

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert len(ids) == len(set(ids)) == 30


# 21 ---------------------------------------------------------------- regression / security
def test_legacy_endpoints_still_work(client):
    assert client.get("/api/test").get_json()["success"] is True
    r = post_json(client, "/api/detect-real", {})
    body = r.get_json()
    for key in ("success", "id", "prediction", "attack_type", "confidence", "severity"):
        assert key in body


def test_legacy_json_history_imported_once(tmp_path):
    legacy = tmp_path / "detection_history.json"
    records = [
        {"id": 1, "timestamp": "2026-08-26 19:26:12", "sample_index": 5, "prediction": "ATTACK",
         "attack_type": "DoS Hulk", "confidence": 1.0, "risk": "CRITICAL", "status": "BLOCKED"},
        {"id": 2, "timestamp": "2026-08-26 19:27:00", "sample_index": 6, "prediction": "BENIGN",
         "attack_type": "None", "confidence": 0.98, "risk": "LOW", "status": "ALLOWED"},
        "garbage",
    ]
    legacy.write_text(json.dumps(records))
    before = legacy.read_bytes()
    app = make_app(tmp_path, LEGACY_HISTORY_FILE=legacy)
    items = app.test_client().get("/api/detections").get_json()["items"]
    assert len(items) == 2
    assert {i["source"] for i in items} == {"legacy_import"}
    assert {i["attack_type"] for i in items} == {"DoS Hulk", None}
    app.extensions["mlids"]["storage"].close()
    app2 = make_app(tmp_path, LEGACY_HISTORY_FILE=legacy)  # restart: no second import
    assert app2.test_client().get("/api/detections").get_json()["total"] == 2
    assert legacy.read_bytes() == before  # original file untouched


def test_cross_site_form_post_refused(client):
    r = client.post("/api/history/clear", data={"confirm": "DELETE"})
    assert r.status_code == 403
    r = client.post("/api/detect-real", json={}, headers={"Origin": "http://evil.example"})
    assert r.status_code == 403


def test_clear_history_requires_confirmation(client, benign_flow):
    post_json(client, "/api/predict", {"features": benign_flow})
    assert post_json(client, "/api/history/clear", {}).status_code == 400
    r = post_json(client, "/api/history/clear", {"confirm": "DELETE", "analyst": "admin"})
    assert r.get_json()["deleted"] == 1
    assert client.get("/api/detections").get_json()["total"] == 0
    assert client.get("/api/audit").get_json()["items"][0]["action"] == "history_cleared"


def test_upload_validation(client):
    h = {"X-Requested-With": "fetch"}
    r = client.post("/api/upload", data={}, headers=h, content_type="multipart/form-data")
    assert r.status_code == 400
    r = client.post("/api/upload", data={"file": (io.BytesIO(b"a,b\n1,2\n"), "x.txt")}, headers=h,
                    content_type="multipart/form-data")
    assert r.status_code == 400
    r = client.post("/api/upload", data={"file": (io.BytesIO(b""), "x.csv")}, headers=h,
                    content_type="multipart/form-data")
    assert r.status_code == 400
    r = client.post("/api/upload", data={"file": (io.BytesIO(b"\xff\xfe\x00bad"), "x.csv")}, headers=h,
                    content_type="multipart/form-data")
    assert r.status_code == 400
    r = client.post("/api/upload", data={"file": (io.BytesIO(b"a,b\n1,2\n"), "x.csv")}, headers=h,
                    content_type="multipart/form-data")
    assert r.status_code == 422  # wrong columns -> no valid rows


def test_upload_sample_file(client):
    from conftest import ROOT
    data = (ROOT / "frontend" / "samples" / "sample_flows.csv").read_bytes()
    r = client.post("/api/upload", data={"file": (io.BytesIO(data), "../../etc/sample flows.csv")},
                    headers={"X-Requested-With": "fetch"}, content_type="multipart/form-data")
    body = r.get_json()
    assert r.status_code == 200
    assert body["valid_rows"] == 20 and body["invalid_rows"] == 0
    assert body["file"] == "sample_flows.csv"
    assert all(x["ground_truth"] for x in body["results"])


def test_upload_size_limit(tmp_path):
    app = make_app(tmp_path, MAX_CONTENT_LENGTH=1000)
    r = app.test_client().post("/api/upload", data={"file": (io.BytesIO(b"a" * 5000), "x.csv")},
                               headers={"X-Requested-With": "fetch"}, content_type="multipart/form-data")
    assert r.status_code == 413
