# ML-IDS Upgrade — Engineering Report (2026-10-26)

All numbers below were produced by scripts in this repository on the development
laptop (12 logical CPUs, 15.6 GB RAM, Python 3.12.0, scikit-learn 1.9.0). Source
files: `results/evaluation/*.json`.

## 1. Original architecture (discovered)

* `backend/app.py` — Flask, 4 pages + `/api/test`, `/api/detect-real` (GET),
  `/api/history`, `/api/stats`, `/api/analytics`, `/api/history/clear`.
* `backend/predictor.py` — two-stage inference: binary RF → multiclass RF + label encoder.
* Training scripts at the project root; **the script that produced
  `X_train/X_test/label_encoder` was missing**.
* History: `data/processed/detection_history.json` (42 records), rewritten in full per detection.
* Frontend: 4 templates with large inline scripts/styles, Chart.js from an unpinned CDN.

## 2. Critical bugs and bottlenecks found

| # | Finding | Evidence |
|---|---|---|
| 1 | Binary model trained on its own random split → it had seen **83.8 %** of the `X_test` rows the web demo sampled | `baseline_audit.json › cross_model_leakage` |
| 2 | 18.6 % of the historical test rows had exact copies in training (CICIDS2017 duplicates) | `multiclass_split_leakage` |
| 3 | Historical test set class-capped (23 % benign) → FPR not representative | dataset counts |
| 4 | Missing / NaN features silently replaced by 0 at inference | old `predictor.py` |
| 5 | Gate said ATTACK but multiclass said BENIGN → UI showed “ATTACK / BENIGN” (27 such rows in X_test) | `two_stage_gate_attack_but_multiclass_benign` |
| 6 | `/api/detect-real` re-read the 30 MB `X_test.csv` on every click (~850 ms) | benchmark |
| 7 | JSON history: full read/write per request, no lock, `max(id)+1` IDs | old `app.py` |
| 8 | `debug=True`, raw exception text returned to the browser | old `app.py` |
| 9 | Hard-coded 99.91 % / 99.75 % in UI, fake “SYSTEM ONLINE / LIVE / BLOCKED” | old templates |
| 10 | Risk derived from confidence only | old `predictor.py` |
| 11 | Dashboard polled every 5 s and destroyed/re-created all charts; `js/dashboard.js` called a non-existent route | old templates |
| 12 | 17 constant / duplicated features (e.g. `Fwd Header Length.1`) | `model_selection.json › dropped_features` |
| 13 | Flask missing from `requirements.txt` | old file |

## 3. Files

**Created:** `backend/{config,api,model_service,validation,severity,storage,samples,logging_setup}.py`,
`training/{common,audit_baseline,build_dataset,select_model,train_final,benchmark}.py`,
`config/severity_rules.json`, `config/.env.example`, `frontend/templates/{base,incidents,model,reports,report_print}.html`,
`frontend/js/{core,explain,history,incidents,model,reports}.js`, `frontend/vendor/chart.umd.min.js`,
`frontend/samples/sample_flows.csv`, `frontend/favicon.svg`, `tests/*`, `pytest.ini`, `README.md`, `docs/*`,
`models/mlids_rf_v2.joblib`, `models/model_manifest.json`, `results/evaluation/*.json`,
`results/feature_importance_v2.csv`, `data/processed/splits_v2/*`, `.gitignore`.

**Rewritten:** `backend/app.py`, `frontend/templates/{dashboard,detection,history}.html`,
`frontend/css/style.css`, `frontend/js/{dashboard,detection,charts}.js`, `requirements.txt`.

**Removed:** `frontend/templates/analytics.html` (route now redirects to `/reports`).

**Kept unchanged:** all root training scripts, `backend/predictor.py`, original model `.pkl` files,
`detection_history.json`, datasets. Full pre-upgrade copy: `backups/pre_upgrade_20261026_202638/`
and git commit `706ba52`.

## 4. Baseline (original models, reproduced)

| Evaluation | Rows | Accuracy | Macro F1 | Attack recall | FPR |
|---|---|---|---|---|---|
| Multiclass, original test set | 87,907 | 99.75 % | 0.9315 | — | — |
| Multiclass, original test rows not duplicated in train | 71,546 | 99.70 % | 0.9308 | 99.93 % | 0.175 % |
| Binary, its own test split | 87,907 | 99.91 % | — | — | — |
| Two-stage pipeline, rows unseen by both models | 14,086 | 99.65 % | 0.9343 | 99.84 % | 0.078 % |

## 5. Final model (new protocol, held-out test, 499,489 flows)

Random Forest, 150 trees, `max_features=sqrt`, no class weights, 61 features,
alert threshold P(attack) ≥ 0.46 (highest validation recall with FPR ≤ 0.1 %).

| Model | Test rows | Accuracy | Macro F1 | Attack recall | FPR |
|---|---|---|---|---|---|
| Original config retrained (78 feat., balanced weights) | 499,489 | 99.87 % | 0.902 | 99.85 % | 0.085 % |
| **New model** | 499,489 | 99.87 % | **0.901** | **99.88 %** | 0.091 % |
| Original artifact, rows never in its training file | 439,218 | 99.86 % | 0.861 | 99.94 % | 0.137 % |
| New model, same rows | 439,218 | 99.90 % | 0.852 | 99.89 % | 0.088 % |

**Conclusion:** detection quality is statistically equivalent to the original
configuration; I do **not** claim an accuracy improvement. Real gains: a valid,
leakage-controlled evaluation with realistic FPR; a single consistent pipeline (no
contradictory two-stage outputs); 36 % fewer false alarms than the original
artifact on comparable rows (at slightly lower recall); 61 instead of 78 features;
11.7 MB artifact instead of 103 MB; calibrated scores (ECE 0.0009).

Validation-only model selection (`model_selection.json`): ExtraTrees (0.902),
HistGradientBoosting (0.899) and other RF variants (0.908–0.913) were not better.

Limitations: XSS F1 0.31; unseen attacks largely missed (Heartbleed 0/11,
Infiltration 0/36, SQLi 11/21); Destination Port is a top feature (possible shortcut);
results are CICIDS2017-specific.

## 6. Performance (same machine, `training/benchmark.py`, median / p95 ms)

| Operation | Original | Upgraded |
|---|---|---|
| Replay detection | 844 / 899 | **8.6 / 11.7** |
| Replay detection, 5k-record history | 894 / 954 | **8.5 / 11.2** |
| Dashboard API, 5k history | 19.9 / 22.8 | **4.4 / 5.4** |
| History API, 5k history | 18.2 (all rows) | **0.5** (25-row page) |
| App initialisation | 0.52 s | 0.82 s (adds SHA-256 check, DB setup) |
| Single-flow model latency (offline) | — | 6.7 / 10.9 |
| Batch throughput (model only) | — | ~60,000 flows/s |

## 7. Tests

`venv\Scripts\python -m pytest` → **85 passed** (API, workflow, validation, severity,
persistence/restart, concurrency, artifact corruption/incompatibility, degraded mode,
CSV/JSON export, CSRF guard, legacy endpoints, performance). Interactive UI flows were
also exercised in headless Edge via the DevTools protocol (no JS errors other than an
expected 422 for deliberately invalid input).

## 8. Not implemented / limitations

* Live network capture (see `docs/LIVE_MONITORING.md`).
* Authentication / user accounts (analyst name is self-declared).
* Production WSGI server (Flask's threaded dev server is used; adequate for a demo).
* The older `logs/detection_history.csv` (23 records without IDs or attack data) was not imported.
