# ML-IDS — Machine Learning Based Intrusion Detection System

Flask-based Security Operations Center (SOC) web application that classifies
CICIDS2017 network-flow features with a Random Forest, assigns rule-based
severity, opens incidents and supports investigation, explanation and reporting.

> **Scope, stated honestly.** Detections come from **offline analysis**: replay of
> held-out CICIDS2017 test flows, CSV upload of CICFlowMeter-format flows, or the
> JSON prediction API. **Live packet capture is not installed** (see
> [docs/LIVE_MONITORING.md](docs/LIVE_MONITORING.md)). Nothing is blocked; the
> system detects and records.

---

## 1. Quick start (Windows, from the project folder)

```powershell
cd "D:\Mini Project\ml-ids"
venv\Scripts\python -m backend.app
```

Open http://127.0.0.1:5000. On first start the app creates `database/mlids.db`
and imports the old `data/processed/detection_history.json` once (the JSON file
is never modified).

Run the tests:

```powershell
venv\Scripts\python -m pytest            # 85 tests, ~35 s
venv\Scripts\python -m pytest -s tests\test_performance.py   # prints latency figures
```

Optional configuration: copy `config/.env.example` values into environment
variables (e.g. `$env:MLIDS_PORT = "8080"`). No secrets are required.

## 2. Pages

| Page | URL | What it does |
|---|---|---|
| Overview | `/` | KPIs, detection trend, attack distribution, severity mix, model test metrics, honest monitoring status, recent detections |
| Threat Detection | `/detection` | Dataset replay (held-out test flows, with ground truth), CSV upload, manual JSON; result, top class scores, local explanation |
| Detection Log | `/history` | Server-side search, filters, sorting, pagination, detail drawer, CSV/JSON export |
| Incidents | `/incidents` | Queue (New / Investigating / Resolved), acknowledge, resolve, re-open, analyst notes, audit trail, documented severity rules |
| Model Intelligence | `/model` | Model card, binary + multiclass test metrics, comparison with the original project, per-class table, confusion matrix, feature importance, threshold trade-off, leakage audit, latency, unseen-attack check, limitations |
| Reports & Audit | `/reports` | Time-range / category / source filters, summary charts, exports, printable report (`/reports/print` → browser “Save as PDF”), audit log |

The old `/analytics` URL redirects to `/reports`.

## 3. Architecture

```
backend/
  app.py            Flask app factory, pages, security headers, CSRF guard, error handling
  api.py            JSON API (prediction, replay, upload, detections, incidents, reports, export)
  model_service.py  Loads the model bundle ONCE per worker, SHA-256 check, validation, prediction, explanations
  validation.py     Strict feature validation (missing / unknown / non-numeric / NaN / inf rejected)
  severity.py       Rule-based severity (config/severity_rules.json)
  storage.py        SQLite (WAL) persistence: detections, incidents, incident events, audit log; legacy import
  samples.py        Held-out replay samples (loaded lazily, once)
  logging_setup.py  JSON-lines application log (logs/app.log, rotating)
frontend/
  templates/        Jinja templates (base layout + one per page)
  css/style.css     Single stylesheet: white + light-pink theme, all colours as CSS variables in :root
  js/               core.js (API/format helpers), charts.js (in-place chart updates), one script per page
  vendor/           Chart.js 4.4.7 (served locally; no CDN needed)
training/           Reproducible ML pipeline (see §4)
models/             mlids_rf_v2.joblib + model_manifest.json (active); original .pkl files kept
results/evaluation/ JSON reports produced by the pipeline (read by the Model page)
tests/              pytest suite
```

Prediction flow: input → validation → model (61 features, Random Forest) →
P(attack)=1−P(BENIGN) vs. tuned threshold → attack category → rule-based severity →
SQLite record (+ incident if severity ≥ medium) → dashboard → investigation.

## 4. Machine-learning pipeline (reproducible)

```powershell
venv\Scripts\python preprocessing.py                 # raw CSVs -> data/processed/cicids2017_cleaned.csv (original script)
venv\Scripts\python -m training.audit_baseline       # reproduce + audit the ORIGINAL models
venv\Scripts\python -m training.build_dataset        # dedup + leakage-aware splits (~40 s)
venv\Scripts\python -m training.select_model         # candidates on validation only (~6 min)
venv\Scripts\python -m training.train_final          # final model, threshold, ONE test evaluation (~3 min)
venv\Scripts\python -m training.benchmark new        # web-app latency benchmark
```

Methodology (details in `results/evaluation/*.json` and on the Model page):

* 330,612 exact duplicate flows removed **before** splitting.
* Split by hash of feature values (group-aware, approximately stratified):
  65 % train (BENIGN capped at 300k, other classes at 100k), 15 % validation,
  20 % test. Validation and test keep the **natural** class mix (83 % benign),
  so false-positive rates are meaningful.
* 17 constant or exactly duplicated features dropped (78 → 61).
* Model selection and threshold tuning on validation only; the test split was used once.
* Infiltration, SQL injection and Heartbleed (< 100 rows) are excluded from
  training and used only as an unseen-attack check.
* CICIDS2017 MachineLearningCSV files have no IP/timestamp columns, so host- or
  time-grouped splits are not possible.

### Results (held-out test split, 499,489 flows)

| Metric | Value |
|---|---|
| Binary attack recall | 99.88 % (104 of 85,173 attacks missed) |
| Binary false-positive rate | 0.091 % (379 of 414,316 benign flows) |
| Multiclass accuracy | 99.87 % |
| Multiclass macro F1 | 0.901 |
| Weighted F1 | 0.999 |
| Calibration (ECE, top class) | 0.0009 |

Weak classes: Web Attack – XSS (F1 0.31; confused with Brute Force — the flow
statistics are nearly identical), Web Attack – Brute Force (0.74), Bot (0.79).
Unseen attack types: Heartbleed 0/11 and Infiltration 0/36 flagged; SQL injection 11/21.

The original project's **99.75 % / macro-F1 0.9315** was reproduced exactly, but on
a class-capped test set (23 % benign) in which 18.6 % of rows had exact copies in
training; those numbers are **not comparable** with the table above. Under the same
new protocol the original model configuration scores macro-F1 0.902 vs 0.901 for the
new model — i.e. **detection quality is equivalent, not improved**. See
`docs/ENGINEERING_REPORT.md`.

## 5. API summary

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Component status (model, DB, replay samples, live monitoring) |
| GET | `/api/model`, `/api/schema` | Model card + evaluation; required feature names |
| POST | `/api/predict` | `{"features": {...}}` or `{"flows": [...]}` (≤ 5,000); `"store": false` to skip recording |
| POST | `/api/detect-real` | Dataset replay (optional `label`, `sample_id`); GET returns 405 |
| GET | `/api/replay/labels`, `/api/replay/sample` | Replay classes; sample features without recording |
| POST | `/api/upload` | Multipart CSV (`file`), ≤ 5 MB / 5,000 rows |
| GET | `/api/detections[/<id>[/explanation]]`, `/api/detections/facets` | Paginated log, detail, explanation |
| GET/POST | `/api/incidents[/<id>]`, `/api/incidents/<id>/status`, `/api/incidents/<id>/notes` | Incident workflow |
| GET | `/api/overview`, `/api/reports/summary`, `/api/audit` | Dashboard / report aggregates, audit log |
| GET | `/api/export/detections.csv` / `.json` | Filtered export (≤ 50,000 rows) |
| GET | `/api/history`, `/api/stats`, `/api/analytics`, `/api/test` | Legacy endpoints (kept, bounded) |
| POST | `/api/history/clear` | Requires `{"confirm": "DELETE"}`; audited |

State-changing requests must be JSON or carry `X-Requested-With`; an optional
`Idempotency-Key` header prevents duplicate records on retries/refreshes.

## 6. Security notes

Debug mode off by default; generic 500 errors with a reference ID (details only in
`logs/app.log`); strict CSP (no inline scripts, no third-party origins); model
artifact SHA-256 verified before unpickling; upload size/row limits; CSV export
neutralises spreadsheet formulas; SQL is fully parameterised; no CORS. There is
**no user authentication** — the analyst name is self-declared. Run it on
localhost / a trusted network only.

## 7. Legacy scripts

`preprocessing.py`, `prepare_dataset.py`, `train_model.py`, `evaluate_model.py`,
`prepare_binary.py`, `binary_train.py`, `feature_analysis.py`, `predict.py` and the
original `models/*.pkl` are kept unchanged for reference. The web app no longer
uses them.
