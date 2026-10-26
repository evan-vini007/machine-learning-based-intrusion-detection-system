"""JSON API for the ML-IDS SOC application."""

import csv
import io
import json
import logging
import random
import re
import time
from collections import deque
from datetime import datetime

import numpy as np
import pandas as pd
from flask import Blueprint, Response, current_app, jsonify, request

from backend.model_service import ModelUnavailableError
from backend.storage import (
    INCIDENT_STATUSES, SEVERITY_ORDER, InvalidTransition, NotFound, utc_now,
)
from backend.validation import ValidationError

log = logging.getLogger("mlids.api")
api = Blueprint("api", __name__, url_prefix="/api")

_ANALYST_RE = re.compile(r"[^A-Za-z0-9 ._@-]")
_latencies = deque(maxlen=2000)  # per-flow model inference times (ms) in this worker


# ----------------------------------------------------------------- helpers
def svc():
    return current_app.extensions["mlids"]


def error(message, status=400, **details):
    body = {"success": False, "error": message}
    if details:
        body["details"] = details
    return jsonify(body), status


def int_arg(name, default, lo, hi):
    try:
        value = int(request.args.get(name, default))
    except (TypeError, ValueError):
        value = default
    return max(lo, min(hi, value))


def analyst_name(payload):
    name = str((payload or {}).get("analyst") or "analyst")
    name = _ANALYST_RE.sub("", name).strip()[:60]
    return name or "analyst"


def idempotency_key():
    key = request.headers.get("Idempotency-Key", "").strip()
    if not key:
        return None
    if len(key) > 100:
        raise ValidationError("Idempotency-Key header is too long (max 100 characters).")
    return key


def detection_filters():
    a = request.args
    f = {k: a.get(k, "").strip() for k in
         ("q", "prediction", "attack_type", "severity", "source", "date_from", "date_to")}
    f = {k: v[:100] for k, v in f.items() if v}
    if "prediction" in f and f["prediction"].upper() not in ("ATTACK", "BENIGN"):
        raise ValidationError("prediction must be ATTACK or BENIGN")
    if "severity" in f and f["severity"].lower() not in SEVERITY_ORDER:
        raise ValidationError("unknown severity")
    for key in ("date_from", "date_to"):
        if key in f:
            try:
                datetime.fromisoformat(f[key].replace("Z", "+00:00"))
            except ValueError:
                raise ValidationError(f"{key} must be an ISO-8601 date/time") from None
    return f


def run_predictions(rows, source, refs=None, truths=None, key=None, store=True):
    """Validate -> predict -> severity -> persist. Returns (results, errors)."""
    ctx = svc()
    model = ctx["model"]
    rules = ctx["severity"]
    X, good, errors = model.validate_rows(rows)
    results = []
    if len(good):
        t0 = time.perf_counter()
        preds = model.predict_matrix(X)
        per_row = (time.perf_counter() - t0) * 1000 / len(good)
        _latencies.extend([per_row] * min(len(good), 50))
        records = []
        for pos, (i, p) in enumerate(zip(good, preds)):
            severity, reason = rules.assess(p["prediction"], p["attack_type"], p["attack_score"])
            rec = {
                **p,
                "severity": severity,
                "severity_reason": reason,
                "source": source,
                "source_ref": refs[i] if refs else None,
                "ground_truth": truths[i] if truths else None,
                "features": {f: float(v) for f, v in zip(model.features, X[pos])},
                "idempotency_key": (f"{key}:{i}" if len(rows) > 1 else key) if key else None,
                "row": i,
            }
            records.append(rec)
        if store:
            ids = ctx["storage"].add_detections(records, rules.incident_min_severity)
            for rec, det_id in zip(records, ids):
                rec["id"] = det_id
        for rec in records:
            rec.pop("features", None)
            rec.pop("idempotency_key", None)
        results = records
    return results, errors


# ----------------------------------------------------------- health / meta
@api.get("/health")
def health():
    ctx = svc()
    db_ok = True
    try:
        ctx["storage"].ping()
    except Exception:
        db_ok = False
    model = ctx["model"]
    status = "ok" if (db_ok and model.ready) else "degraded"
    return jsonify({
        "status": status,
        "time": utc_now(),
        "components": {
            "model": {"ok": model.ready, "version": model.version, "error": model.error},
            "database": {"ok": db_ok},
            "replay_samples": {"ok": ctx["samples"].available},
            "live_monitoring": {"ok": False, "available": False,
                                "reason": "No live flow collector is installed (see docs)."},
        },
    }), (200 if status == "ok" else 503)


@api.get("/test")
def api_test():  # legacy endpoint kept for compatibility
    return jsonify({"success": True, "message": "ML-IDS backend is connected", "server": "Flask",
                    "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S")})


@api.get("/model")
def model_info():
    ctx = svc()
    audit = ctx["baseline_audit"]() or {}
    dataset = ctx["dataset_report"]() or {}
    hist = audit.get("reproduced_multiclass_on_historical_test", {})
    return jsonify({
        "model": ctx["model"].metadata(),
        "evaluation": ctx["evaluation"](),
        "severity_rules": ctx["severity"].as_dict(),
        "runtime_latency": latency_stats(),
        "historical_audit": {
            "available": bool(audit),
            "generated_at": audit.get("generated_at"),
            "historical_test_rows": hist.get("n_samples"),
            "historical_accuracy": hist.get("accuracy"),
            "historical_macro_f1": hist.get("macro_f1"),
            "historical_binary_accuracy":
                audit.get("reproduced_binary_on_its_own_test", {}).get("accuracy"),
            "test_rows_duplicated_in_train":
                audit.get("multiclass_split_leakage", {}).get("fraction"),
            "demo_rows_seen_by_binary_model": audit.get("cross_model_leakage", {}).get("fraction"),
            "gate_attack_but_multiclass_benign":
                audit.get("two_stage_gate_attack_but_multiclass_benign"),
        },
        "dataset": {k: dataset.get(k) for k in (
            "raw_rows", "exact_duplicates_removed", "rows_after_dedup", "conflicting_label_rows",
            "rare_classes_excluded_from_training", "split_method", "train_caps")} | {
            "splits": {k: v.get("rows") for k, v in dataset.get("splits", {}).items()}},
    })


def latency_stats():
    if not _latencies:
        return {"count": 0}
    arr = np.fromiter(_latencies, float)
    return {"count": int(len(arr)), "median_ms": float(np.median(arr)),
            "p95_ms": float(np.percentile(arr, 95))}


@api.get("/schema")
def schema():
    model = svc()["model"]
    if not model.ready:
        return error("Model unavailable", 503)
    return jsonify({"required_features": model.features, "accepted_features": model.input_schema,
                    "max_batch_rows": current_app.config["MAX_BATCH_ROWS"]})


@api.get("/monitoring/status")
def monitoring_status():
    return jsonify({
        "available": False,
        "running": False,
        "mode": "offline",
        "reason": ("Live capture is not implemented: the model expects the 78 CICFlowMeter flow "
                   "features, and no validated CICFlowMeter-compatible collector is installed. "
                   "Detections come from dataset replay, CSV upload or the /api/predict API."),
    })


# --------------------------------------------------------------- detection
@api.post("/predict")
def predict():
    """Predict one flow ({"features": {...}}) or many ({"flows": [{...}, ...]})."""
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict) or not payload:
        return error("Request body must be a non-empty JSON object with 'features' or 'flows'.")
    if "flows" in payload:
        rows = payload["flows"]
        if not isinstance(rows, list) or not rows:
            return error("'flows' must be a non-empty list of objects.")
    elif "features" in payload:
        rows = [payload["features"]]
    else:
        return error("Provide 'features' (one flow) or 'flows' (a list of flows).")
    if len(rows) > current_app.config["MAX_BATCH_ROWS"]:
        return error(f"At most {current_app.config['MAX_BATCH_ROWS']} flows per request.", 413)
    store = payload.get("store", True) is not False
    key = idempotency_key()
    if key and store:
        existing = svc()["storage"].find_by_idempotency_key(key if len(rows) == 1 else f"{key}:0")
        if existing:
            return jsonify({"success": True, "replayed": True, "results": [existing], "errors": {}})
    refs = [str(r.get("ref"))[:120] if isinstance(r, dict) and r.get("ref") else None for r in rows]
    rows = [{k: v for k, v in r.items() if k != "ref"} if isinstance(r, dict) else r for r in rows]
    results, errors = run_predictions(rows, "api", refs=refs, key=key, store=store)
    if errors and not results:
        first = next(iter(errors.values()))
        return jsonify({"success": False, "error": first["error"], "errors": errors}), 422
    return jsonify({"success": True, "results": results, "errors": errors})


@api.route("/detect-real", methods=["GET", "POST"])
def detect_real():
    """Dataset replay: classify a flow from the held-out test split and record it."""
    if request.method == "GET":
        return error("Use POST: this endpoint records a detection, so it must not be triggered "
                     "by page loads or refreshes.", 405)
    payload = request.get_json(silent=True) or {}
    key = idempotency_key()
    storage = svc()["storage"]
    if key:
        existing = storage.find_by_idempotency_key(key)
        if existing:
            return jsonify({"success": True, "replayed": True, **existing})
    samples = svc()["samples"]
    label = payload.get("label") or None
    sample_id = payload.get("sample_id")
    try:
        sid, truth, features = samples.pick(
            label=str(label) if label else None,
            sample_id=int(sample_id) if sample_id is not None else None,
            rng=random.SystemRandom())
    except (KeyError, ValueError, TypeError) as exc:
        return error(str(exc).strip("'\""), 404)
    except OSError as exc:
        return error(f"Replay samples unavailable: {exc}", 503)
    t0 = time.perf_counter()
    results, errors = run_predictions([features], "dataset_replay", refs=[f"test-sample #{sid}"],
                                      truths=[truth], key=key)
    if errors:
        return error("Replay sample failed validation", 500, **errors[0])
    res = results[0]
    det = storage.get_detection(res["id"])
    det["elapsed_ms"] = (time.perf_counter() - t0) * 1000
    det["correct"] = (truth == (res["attack_type"] or "BENIGN"))
    return jsonify({"success": True, **det})


@api.get("/replay/labels")
def replay_labels():
    samples = svc()["samples"]
    if not samples.available:
        return error(samples.error or "Replay samples unavailable", 503)
    return jsonify({"labels": samples.labels()})


@api.get("/replay/sample")
def replay_sample():
    """Return a held-out sample's features WITHOUT predicting or recording it
    (used to pre-fill the manual input form)."""
    samples = svc()["samples"]
    try:
        sid, truth, features = samples.pick(label=request.args.get("label") or None,
                                            rng=random.SystemRandom())
    except KeyError as exc:
        return error(str(exc).strip("'\""), 404)
    except OSError as exc:
        return error(f"Replay samples unavailable: {exc}", 503)
    return jsonify({"sample_id": sid, "label": truth, "features": features})


@api.post("/upload")
def upload_csv():
    """Batch-classify a CSV of CICFlowMeter flow features."""
    file = request.files.get("file")
    if file is None or not file.filename:
        return error("Attach a CSV file in the 'file' field.")
    if not file.filename.lower().endswith(".csv"):
        return error("Only .csv files are accepted.")
    raw = file.read(current_app.config["MAX_CONTENT_LENGTH"] + 1)
    if not raw:
        return error("The uploaded file is empty.")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return error("The file must be UTF-8 encoded text.")
    max_rows = current_app.config["MAX_BATCH_ROWS"]
    try:
        df = pd.read_csv(io.StringIO(text), dtype=str, nrows=max_rows + 1,
                         keep_default_na=False, engine="python", on_bad_lines="error")
    except (pd.errors.ParserError, pd.errors.EmptyDataError, csv.Error) as exc:
        return error(f"Could not parse CSV: {str(exc)[:200]}")
    if df.empty:
        return error("The CSV contains a header but no rows.")
    if len(df) > max_rows:
        return error(f"At most {max_rows} rows per upload.", 413)
    df.columns = [" ".join(str(c).split()) for c in df.columns]
    truths = None
    if "Label" in df.columns:
        truths = [" ".join(str(v).replace("�", "-").split()) or None for v in df.pop("Label")]
    rows = df.to_dict(orient="records")
    # display label only (never used as a filesystem path): basename, safe characters
    base = re.split(r"[\\/]", file.filename)[-1]
    name = re.sub(r"[^A-Za-z0-9._-]", "_", base).lstrip(".")[:80] or "upload.csv"
    refs = [f"{name} row {i + 2}" for i in range(len(rows))]
    store = request.form.get("store", "true").lower() != "false"
    results, errors = run_predictions(rows, "csv_upload", refs=refs, truths=truths,
                                      key=idempotency_key(), store=store)
    attacks = sum(r["prediction"] == "ATTACK" for r in results)
    by_type = {}
    for r in results:
        if r["attack_type"]:
            by_type[r["attack_type"]] = by_type.get(r["attack_type"], 0) + 1
    svc()["storage"].audit("analyst", "csv_uploaded", name,
                           {"rows": len(rows), "valid": len(results), "invalid": len(errors)})
    return jsonify({
        "success": bool(results),
        "file": name,
        "rows": len(rows),
        "valid_rows": len(results),
        "invalid_rows": len(errors),
        "attacks": attacks,
        "benign": len(results) - attacks,
        "attack_types": by_type,
        "results": results[:200],
        "errors": {str(k + 2): v for k, v in list(errors.items())[:50]},
        "error": None if results else "No valid rows in the file.",
    }), (200 if results else 422)


# -------------------------------------------------------------- detections
@api.get("/detections")
def list_detections():
    cfg = current_app.config
    result = svc()["storage"].list_detections(
        detection_filters(),
        page=int_arg("page", 1, 1, 100000),
        page_size=int_arg("page_size", 25, 1, cfg["MAX_PAGE_SIZE"]),
        sort=request.args.get("sort", "time"),
        order=request.args.get("order", "desc"))
    return jsonify(result)


@api.get("/detections/facets")
def detection_facets():
    return jsonify(svc()["storage"].distinct_values())


@api.get("/detections/<int:det_id>")
def get_detection(det_id):
    return jsonify(svc()["storage"].get_detection(det_id, with_features=True))


@api.get("/detections/<int:det_id>/explanation")
def explain_detection(det_id):
    ctx = svc()
    det = ctx["storage"].get_detection(det_id, with_features=True)
    if det.get("explanation"):
        return jsonify({**det["explanation"], "cached": True})
    if not det.get("features"):
        return error("No stored feature values for this detection (imported legacy record), "
                     "so it cannot be explained.", 409)
    model = ctx["model"]
    model.require_ready()
    missing = [f for f in model.features if f not in det["features"]]
    if missing:
        return error("Stored features do not match the current model's feature set.", 409)
    x = np.array([det["features"][f] for f in model.features], np.float32)
    t0 = time.perf_counter()
    explanation = model.explain(x)
    explanation["compute_ms"] = (time.perf_counter() - t0) * 1000
    explanation["model_version"] = model.version
    if det.get("model_version") != model.version:
        explanation["note"] = (f"Detection was made by model {det.get('model_version')}; "
                               f"explanation computed with current model {model.version}.")
    ctx["storage"].save_explanation(det_id, explanation)
    return jsonify({**explanation, "cached": False})


# ------------------------------------------------------- legacy endpoints
@api.get("/history")
def legacy_history():
    limit = int_arg("limit", 100, 1, 1000)
    page = svc()["storage"].list_detections({}, page=1, page_size=limit)
    return jsonify(page["items"])


@api.get("/stats")
def legacy_stats():
    s = svc()["storage"].summary(recent=10)
    sev = s["severity_distribution"]
    return jsonify({"total": s["total"], "attacks": s["attacks"], "benign": s["benign"],
                    "high": sev.get("high", 0) + sev.get("critical", 0),
                    "medium": sev.get("medium", 0), "low": sev.get("low", 0),
                    "attack_types": s["attack_distribution"], "recent": s["recent"]})


@api.get("/analytics")
def legacy_analytics():
    s = svc()["storage"].summary(recent=10)
    return jsonify({"success": True, "total_events": s["total"], "total": s["total"],
                    "attacks": s["attacks"], "benign": s["benign"],
                    "severity_distribution": s["severity_distribution"],
                    "attack_distribution": [{"attack_type": k, "count": v}
                                            for k, v in s["attack_distribution"].items()],
                    "trend": s["trend"], "recent_detections": s["recent"]})


@api.post("/history/clear")
def clear_history():
    payload = request.get_json(silent=True) or {}
    if payload.get("confirm") != "DELETE":
        return error('Send {"confirm": "DELETE"} to permanently delete all detections and incidents.')
    n = svc()["storage"].clear_detections(analyst_name(payload))
    return jsonify({"success": True, "deleted": n})


# --------------------------------------------------------------- overview
@api.get("/overview")
def overview():
    ctx = svc()
    s = ctx["storage"].summary(recent=8)
    ev = ctx["evaluation"]()
    headline = None
    if ev:
        t = ev.get("final_model", {}).get("test", {})
        headline = {
            "model_version": ev.get("model_version"),
            "evaluated_at": ev.get("generated_at"),
            "test_rows": t.get("n_samples"),
            "macro_f1": t.get("macro_f1"),
            "accuracy": t.get("accuracy"),
            "attack_recall": t.get("binary", {}).get("attack_recall"),
            "false_positive_rate": t.get("binary", {}).get("false_positive_rate"),
            "stale": ev.get("model_version") != ctx["model"].version,
        }
    return jsonify({**s, "model": {"ready": ctx["model"].ready, "version": ctx["model"].version,
                                    "error": ctx["model"].error},
                    "model_metrics": headline,
                    "monitoring": {"available": False, "mode": "offline"}})


# --------------------------------------------------------------- incidents
@api.get("/incidents")
def list_incidents():
    a = request.args
    filters = {"status": a.get("status", "").strip(), "severity": a.get("severity", "").strip(),
               "q": a.get("q", "").strip()[:100]}
    if filters["status"] and filters["status"] not in INCIDENT_STATUSES + ["open"]:
        return error("unknown status")
    page = int_arg("page", 1, 1, 100000)
    size = int_arg("page_size", 25, 1, current_app.config["MAX_PAGE_SIZE"])
    return jsonify(svc()["storage"].list_incidents(filters, page=page, page_size=size))


@api.get("/incidents/<int:inc_id>")
def get_incident(inc_id):
    return jsonify(svc()["storage"].get_incident(inc_id))


@api.post("/incidents/<int:inc_id>/status")
def set_incident_status(inc_id):
    payload = request.get_json(silent=True) or {}
    status = str(payload.get("status", "")).lower()
    note = str(payload.get("note") or "").strip()[:2000] or None
    inc = svc()["storage"].change_incident_status(inc_id, status, analyst_name(payload), note)
    return jsonify({"success": True, "incident": inc})


@api.post("/incidents/<int:inc_id>/notes")
def add_note(inc_id):
    payload = request.get_json(silent=True) or {}
    note = str(payload.get("note") or "").strip()
    if not note:
        return error("Note text is required.")
    inc = svc()["storage"].add_incident_note(inc_id, analyst_name(payload), note[:2000])
    return jsonify({"success": True, "incident": inc})


# ----------------------------------------------------------------- reports
@api.get("/reports/summary")
def report_summary():
    return jsonify(svc()["storage"].summary(detection_filters(), recent=0))


@api.get("/audit")
def audit_log():
    return jsonify(svc()["storage"].list_audit(
        page=int_arg("page", 1, 1, 100000), page_size=int_arg("page_size", 50, 1, 100),
        date_from=request.args.get("date_from") or None,
        date_to=request.args.get("date_to") or None))


EXPORT_FIELDS = ["id", "created_at", "source", "source_ref", "prediction", "attack_type",
                 "confidence", "attack_score", "severity", "severity_reason", "model_version",
                 "ground_truth"]


def _csv_safe(value):
    """Neutralise spreadsheet formula injection in exported cells."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


@api.get("/export/detections.<fmt>")
def export_detections(fmt):
    if fmt not in ("csv", "json"):
        return error("Format must be csv or json", 404)
    limit = current_app.config["MAX_EXPORT_ROWS"]
    rows = svc()["storage"].iter_detections_for_export(detection_filters(), limit)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    svc()["storage"].audit("analyst", "detections_exported", fmt, {"rows": len(rows)})
    if fmt == "json":
        body = json.dumps({"exported_at": utc_now(), "count": len(rows), "detections": rows},
                          indent=2)
        return Response(body, mimetype="application/json", headers={
            "Content-Disposition": f"attachment; filename=mlids_detections_{stamp}.json"})
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(EXPORT_FIELDS)
    for r in rows:
        writer.writerow([_csv_safe(r.get(f)) for f in EXPORT_FIELDS])
    return Response(buf.getvalue(), mimetype="text/csv", headers={
        "Content-Disposition": f"attachment; filename=mlids_detections_{stamp}.csv"})


# ------------------------------------------------------------------ errors
@api.errorhandler(ValidationError)
def _validation(exc):
    return error(exc.message, 400, **exc.details)


@api.errorhandler(NotFound)
def _not_found(exc):
    return error(str(exc), 404)


@api.errorhandler(InvalidTransition)
def _transition(exc):
    return error(str(exc), 409)


@api.errorhandler(ModelUnavailableError)
def _model_unavailable(exc):
    return error(f"Model unavailable: {exc}", 503)
