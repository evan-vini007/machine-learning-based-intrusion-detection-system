"""ML-IDS Security Operations Center - Flask application.

Run (from the project root):
    venv\\Scripts\\python -m backend.app
"""

import json
import logging
import time
import uuid
from pathlib import Path

from flask import Flask, g, jsonify, redirect, render_template, request, url_for
from werkzeug.exceptions import HTTPException

from backend.api import api
from backend.config import Config
from backend.logging_setup import configure_logging
from backend.model_service import ModelService
from backend.samples import SampleStore
from backend.severity import SeverityRules
from backend.storage import Storage

log = logging.getLogger("mlids.app")

NAV = [
    ("overview", "/", "Overview"),
    ("detection", "/detection", "Threat Detection"),
    ("history", "/history", "Detection Log"),
    ("incidents", "/incidents", "Incident Management"),
    ("model", "/model", "Model Intelligence"),
    ("reports", "/reports", "Reports & Audit"),
]


SUBTITLES = {
    "overview": "Security posture from recorded detections and the evaluated model",
    "detection": "Classify network flows from the test set, a CSV file or JSON input",
    "history": "Search, filter and export every recorded detection",
    "incidents": "Triage, investigate and resolve alerts with a full audit trail",
    "model": "How the detection model was trained, evaluated and how fast it runs",
    "reports": "Summaries, exports and the audit log for any time range",
}


def _evaluation_loader(path):
    """Cache results/evaluation/final_evaluation.json, reloading when it changes."""
    cache = {"mtime": None, "data": None}

    def load():
        p = Path(path)
        try:
            mtime = p.stat().st_mtime
        except OSError:
            return None
        if cache["mtime"] != mtime:
            try:
                with open(p, encoding="utf-8") as fh:
                    cache["data"] = json.load(fh)
                cache["mtime"] = mtime
            except (OSError, ValueError):
                return None
        return cache["data"]

    return load


def create_app(overrides=None):
    root = Path(__file__).resolve().parent.parent
    app = Flask(__name__, template_folder=str(root / "frontend" / "templates"),
                static_folder=str(root / "frontend"), static_url_path="/static")
    app.config.from_object(Config)
    if overrides:
        app.config.update(overrides)
    configure_logging(Path(app.config["LOG_DIR"]), app.config["DEBUG"])

    t0 = time.perf_counter()
    storage = Storage(app.config["DATABASE_PATH"])
    rules = SeverityRules(app.config["SEVERITY_RULES_FILE"])
    model = ModelService(app.config["MODEL_MANIFEST"]).load()   # loaded ONCE per worker
    samples = SampleStore(Path(app.config["DEMO_SAMPLES_FILE"]))
    imported = storage.import_legacy_json(app.config["LEGACY_HISTORY_FILE"]) \
        if app.config.get("LEGACY_HISTORY_FILE") else 0
    app.extensions["mlids"] = {
        "storage": storage, "severity": rules, "model": model, "samples": samples,
        "evaluation": _evaluation_loader(app.config["EVALUATION_FILE"]),
        "baseline_audit": _evaluation_loader(Path(app.config["EVALUATION_FILE"]).parent
                                             / "baseline_audit.json"),
        "dataset_report": _evaluation_loader(Path(app.config["EVALUATION_FILE"]).parent
                                             / "dataset_report.json"),
        "startup_seconds": time.perf_counter() - t0,
    }
    log.info("application started", extra={
        "event": "startup", "model_ready": model.ready, "model_version": model.version,
        "legacy_imported": imported, "seconds": round(time.perf_counter() - t0, 3)})

    app.register_blueprint(api)
    _register_pages(app)
    _register_hooks(app)
    return app


def _register_pages(app):
    def page(template, active, title):
        model = app.extensions["mlids"]["model"]
        return render_template(template, nav=NAV, active=active, page_title=title,
                               page_sub=SUBTITLES.get(active, ""),
                               model_ready=model.ready, model_version=model.version)

    app.add_url_rule("/", "overview", lambda: page("dashboard.html", "overview", "Overview"))
    app.add_url_rule("/detection", "detection",
                     lambda: page("detection.html", "detection", "Threat Detection"))
    app.add_url_rule("/history", "history",
                     lambda: page("history.html", "history", "Detection Log"))
    app.add_url_rule("/incidents", "incidents",
                     lambda: page("incidents.html", "incidents", "Incident Management"))
    app.add_url_rule("/model", "model",
                     lambda: page("model.html", "model", "Model Intelligence"))
    app.add_url_rule("/reports", "reports",
                     lambda: page("reports.html", "reports", "Reports & Audit"))
    app.add_url_rule("/reports/print", "report_print",
                     lambda: page("report_print.html", "reports", "Printable Report"))
    app.add_url_rule("/favicon.ico", "favicon",
                     lambda: redirect(url_for("static", filename="favicon.svg"), 301))
    # old Analytics page: its content now lives in Reports & Audit
    app.add_url_rule("/analytics", "analytics", lambda: redirect(url_for("reports"), 301))


def _register_hooks(app):
    @app.before_request
    def _start():
        g.request_id = uuid.uuid4().hex[:12]
        g.t0 = time.perf_counter()
        # CSRF mitigation for this cookie-less JSON API: state-changing requests must be
        # JSON or carry X-Requested-With (neither can be sent cross-site without CORS,
        # which is not enabled), and a supplied Origin must match this host.
        if request.method in ("POST", "PUT", "PATCH", "DELETE") and request.path.startswith("/api/"):
            origin = request.headers.get("Origin")
            if origin and origin.rstrip("/") != request.host_url.rstrip("/"):
                return jsonify({"success": False, "error": "Cross-origin request refused"}), 403
            if not request.is_json and not request.headers.get("X-Requested-With"):
                return jsonify({"success": False,
                                "error": "Send JSON or the X-Requested-With header"}), 403
        return None

    @app.after_request
    def _finish(resp):
        elapsed = (time.perf_counter() - g.get("t0", time.perf_counter())) * 1000
        resp.headers["X-Request-ID"] = g.get("request_id", "")
        resp.headers["Server-Timing"] = f"app;dur={elapsed:.1f}"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "same-origin"
        resp.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; "
            "connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'")
        if request.path.startswith("/api/"):
            resp.headers["Cache-Control"] = "no-store"
            if elapsed > 500:
                log.warning("slow request", extra={"event": "slow_request", "path": request.path,
                                                   "ms": round(elapsed, 1)})
        return resp

    @app.teardown_appcontext
    def _teardown(exc):
        return None

    @app.errorhandler(HTTPException)
    def _http_error(exc):
        if request.path.startswith("/api/"):
            return jsonify({"success": False, "error": exc.description}), exc.code
        return exc

    @app.errorhandler(Exception)
    def _unhandled(exc):
        rid = g.get("request_id", "-")
        log.exception("unhandled error", extra={"event": "unhandled_error", "request_id": rid,
                                                "path": request.path})
        if request.path.startswith("/api/"):
            return jsonify({"success": False,
                            "error": f"Internal server error (reference {rid})"}), 500
        return f"Internal server error (reference {rid})", 500


if __name__ == "__main__":
    application = create_app()
    cfg = application.config
    ctx = application.extensions["mlids"]
    print("=" * 60)
    print("  ML-IDS SECURITY OPERATIONS CENTER")
    print("=" * 60)
    print(f"  Model   : {ctx['model'].version or 'UNAVAILABLE - ' + str(ctx['model'].error)}")
    print(f"  Startup : {ctx['startup_seconds']:.2f}s")
    print(f"  Open    : http://{cfg['HOST']}:{cfg['PORT']}")
    print("=" * 60)
    application.run(host=cfg["HOST"], port=cfg["PORT"], debug=cfg["DEBUG"], threaded=True,
                    use_reloader=False)
