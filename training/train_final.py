"""Train the selected model, tune the alert threshold on validation, and evaluate
ONCE on the untouched test split.

    venv\\Scripts\\python -m training.train_final

Outputs
  models/mlids_rf_v2.joblib          model bundle used by the web app
  models/model_manifest.json         artifact name + SHA-256 (verified at load time)
  results/evaluation/final_evaluation.json
  results/feature_importance_v2.csv
"""

import hashlib
import json
import pickle
import time

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.inspection import permutation_importance

from training.common import (
    DATA_DIR, EVAL_DIR, MODEL_DIR, RESULTS_DIR, binary_metrics,
    expected_calibration_error, multiclass_metrics, now_iso, row_hashes, save_json,
)
from training.select_model import load_split, reduced_feature_indices, single_row_latency_ms

# Chosen from results/evaluation/model_selection.json (validation split only):
SELECTED = {
    "name": "rf_reduced_no_class_weight",
    "algorithm": "RandomForestClassifier",
    "params": dict(n_estimators=150, max_features="sqrt", min_samples_leaf=1,
                   class_weight=None, random_state=42, n_jobs=-1),
}
BASELINE = {
    "name": "historical_config_retrained",
    "params": dict(n_estimators=150, max_features="sqrt", class_weight="balanced_subsample",
                   random_state=42, n_jobs=-1),
}
FPR_BUDGET = 0.001          # at most 1 false alert per 1,000 benign flows (validation)
THRESHOLDS = np.round(np.arange(0.05, 0.951, 0.01), 2)
ARTIFACT = "mlids_rf_v2.joblib"
BENIGN = "BENIGN"


def attack_decisions(proba, classes, threshold):
    benign_idx = classes.index(BENIGN)
    attack_score = 1.0 - proba[:, benign_idx]
    masked = proba.copy()
    masked[:, benign_idx] = -1
    attack_type = np.array(classes)[masked.argmax(axis=1)]
    return np.where(attack_score >= threshold, attack_type, BENIGN), attack_score


def tune_threshold(proba, y, classes):
    benign_idx = classes.index(BENIGN)
    score = 1.0 - proba[:, benign_idx]
    is_attack = y != BENIGN
    table = []
    for t in THRESHOLDS:
        m = binary_metrics(is_attack, score >= t)
        table.append({"threshold": float(t), "attack_recall": m["attack_recall"],
                      "false_positive_rate": m["false_positive_rate"],
                      "attack_precision": m["attack_precision"]})
    within = [r for r in table if r["false_positive_rate"] <= FPR_BUDGET]
    if within:
        best = max(within, key=lambda r: (r["attack_recall"], r["threshold"]))
    else:
        best = next(r for r in table if r["threshold"] == 0.5)
    return best["threshold"], table


def evaluate(model, X, y, classes, threshold):
    proba = model.predict_proba(X)
    pred, score = attack_decisions(proba, classes, threshold)
    m = multiclass_metrics(y, pred, classes)
    m["binary"] = m.pop("binary_from_multiclass")
    top_conf = proba.max(axis=1)
    top_pred = np.array(classes)[proba.argmax(axis=1)]
    ece, _ = expected_calibration_error(top_conf, top_pred == y)
    ece_bin, bins = expected_calibration_error(
        np.where(score >= 0.5, score, 1 - score), (score >= 0.5) == (y != BENIGN))
    m["calibration"] = {"top_class_ece": ece, "binary_ece": ece_bin, "binary_reliability": bins}
    return m, proba


def main():
    t_start = time.perf_counter()
    X_tr, y_tr, input_features = load_split("train")
    X_va, y_va, _ = load_split("val")
    X_te, y_te, _ = load_split("test")
    X_rare, y_rare, _ = load_split("rare")
    classes = sorted(set(y_tr.tolist()))
    keep, dropped = reduced_feature_indices(X_tr, input_features)
    features = [input_features[j] for j in keep]

    # ------------------------------------------------------------ final model
    print(f"Training {SELECTED['name']} on {len(y_tr):,} rows, {len(features)} features ...")
    model = RandomForestClassifier(**SELECTED["params"])
    t0 = time.perf_counter()
    model.fit(X_tr[:, keep], y_tr)
    fit_seconds = time.perf_counter() - t0
    assert list(model.classes_) == classes

    proba_va = model.predict_proba(X_va[:, keep])
    threshold, threshold_table = tune_threshold(proba_va, y_va, classes)
    val_metrics, _ = evaluate(model, X_va[:, keep], y_va, classes, threshold)
    print(f"Selected attack threshold {threshold} (validation FPR budget {FPR_BUDGET})")

    # ------------------------------------------------- baseline (same protocol)
    print("Training retrained historical configuration for comparison ...")
    base = RandomForestClassifier(**BASELINE["params"])
    base.fit(X_tr, y_tr)

    # ------------------------------------------------ ONE evaluation on test
    print("Evaluating on held-out test split ...")
    t0 = time.perf_counter()
    test_metrics, proba_te = evaluate(model, X_te[:, keep], y_te, classes, threshold)
    test_batch_seconds = time.perf_counter() - t0
    test_default, _ = evaluate(model, X_te[:, keep], y_te, classes, 0.5)
    base_test, _ = evaluate(base, X_te, y_te, classes, 0.5)

    # Rare attack classes never seen in training: are they at least flagged as attacks?
    rare_pred, _ = attack_decisions(model.predict_proba(X_rare[:, keep]), classes, threshold)
    rare = {lbl: {"rows": int((y_rare == lbl).sum()),
                  "flagged_as_attack": int(((y_rare == lbl) & (rare_pred != BENIGN)).sum())}
            for lbl in sorted(set(y_rare.tolist()))}

    # --------------------------- historical artifact on leakage-free test rows
    hist = {}
    try:
        old = joblib.load(MODEL_DIR / "random_forest_ids.pkl")
        enc = joblib.load(DATA_DIR / "label_encoder.pkl")
        old_train = pd.read_csv(DATA_DIR / "X_train.csv", dtype=np.float32)
        seen = set(row_hashes(old_train).tolist())
        del old_train
        te_hash = row_hashes(pd.DataFrame(X_te, columns=input_features))
        unseen = np.fromiter((h not in seen for h in te_hash), bool, len(te_hash))
        old_pred = enc.inverse_transform(old.predict(X_te[unseen]))
        hm = multiclass_metrics(y_te[unseen], old_pred, classes)
        hm["binary"] = hm.pop("binary_from_multiclass")
        new_pred_unseen, _ = attack_decisions(proba_te[unseen], classes, threshold)
        nm = multiclass_metrics(y_te[unseen], new_pred_unseen, classes)
        nm["binary"] = nm.pop("binary_from_multiclass")
        hist = {
            "description": ("Historical multiclass artifact (models/random_forest_ids.pkl) and the "
                            "new model, both scored on test rows that never appeared in the "
                            "historical training file X_train.csv."),
            "rows": int(unseen.sum()),
            "historical_artifact": hm,
            "new_model": nm,
        }
        del old
    except Exception as exc:  # artifact missing or incompatible
        hist = {"error": str(exc)}

    # --------------------------------------------------------- importances
    mdi = pd.Series(model.feature_importances_, index=features).sort_values(ascending=False)
    rng = np.random.default_rng(0)
    sub = rng.choice(len(y_va), size=min(20000, len(y_va)), replace=False)
    t0 = time.perf_counter()
    perm = permutation_importance(model, X_va[sub][:, keep], y_va[sub], scoring="f1_macro",
                                  n_repeats=3, random_state=0, n_jobs=1)
    perm_seconds = time.perf_counter() - t0
    imp = pd.DataFrame({"feature": features, "mdi_importance": model.feature_importances_,
                        "permutation_importance_macro_f1": perm.importances_mean,
                        "permutation_std": perm.importances_std})
    imp = imp.sort_values("mdi_importance", ascending=False)
    imp.to_csv(RESULTS_DIR / "feature_importance_v2.csv", index=False)

    # ------------------------------------------------------------ latency
    med, p95 = single_row_latency_ms(model, X_te[:, keep], n=300)

    # -------------------------------------------------------------- bundle
    trained_at = now_iso()
    version = "rf-v2-" + time.strftime("%Y%m%d")
    bundle = {
        "format": "mlids-model-bundle",
        "format_version": 2,
        "model": model,
        "model_version": version,
        "algorithm": f"{SELECTED['algorithm']} ({SELECTED['name']})",
        "params": {k: v for k, v in SELECTED["params"].items()},
        "features": features,
        "input_schema": input_features,
        "dropped_features": dropped,
        "classes": classes,
        "benign_label": BENIGN,
        "attack_threshold": float(threshold),
        "trained_at": trained_at,
        "training_rows": int(len(y_tr)),
        "sklearn_version": sklearn.__version__,
    }
    model.set_params(n_jobs=1)
    MODEL_DIR.mkdir(exist_ok=True)
    path = MODEL_DIR / ARTIFACT
    joblib.dump(bundle, path, compress=3)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    manifest = {"artifact": ARTIFACT, "sha256": digest, "model_version": version,
                "created_at": trained_at, "evaluation": "results/evaluation/final_evaluation.json"}
    with open(MODEL_DIR / "model_manifest.json", "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, indent=2)
    t0 = time.perf_counter()
    joblib.load(path)
    load_seconds = time.perf_counter() - t0

    def strip(m):
        return {k: v for k, v in m.items() if k != "classification_report"}

    report = {
        "generated_at": trained_at,
        "model_version": version,
        "artifact": ARTIFACT,
        "sha256": digest,
        "methodology": {
            "dataset": "CICIDS2017 MachineLearningCSV (8 files), cleaned by preprocessing.py",
            "deduplication": "Exact duplicate flows (features + label) removed before splitting",
            "split": ("Group-aware split by hash of feature values: 65% train (large classes "
                      "capped: BENIGN 300k, others 100k), 15% validation, 20% test; validation "
                      "and test keep the natural class distribution."),
            "model_selection": ("Candidates compared on the validation split only "
                                "(results/evaluation/model_selection.json)."),
            "threshold": (f"Attack alert threshold on P(attack)=1-P(BENIGN) chosen on validation: "
                          f"highest attack recall with false-positive rate <= {FPR_BUDGET:.1%}."),
            "test_usage": "The test split was used once, after all choices were fixed.",
            "rare_classes": "Infiltration, SQL injection and Heartbleed (<100 rows) excluded from "
                            "training; reported only as an unseen-attack detection check.",
            "limitations": [
                "Results describe CICIDS2017 traffic only; real networks differ (dataset shift).",
                "Web Attack - Brute Force and XSS have near-identical flow statistics and are "
                "frequently confused with each other.",
                "No IP / time metadata is available, so host-grouped or chronological splits "
                "are impossible with these files.",
            ],
        },
        "final_model": {
            "name": SELECTED["name"],
            "params": SELECTED["params"],
            "n_features": len(features),
            "dropped_features": dropped,
            "attack_threshold": float(threshold),
            "fit_seconds": fit_seconds,
            "validation": strip(val_metrics),
            "test": strip(test_metrics),
            "test_classification_report": test_metrics["classification_report"],
            "test_at_default_threshold_0_5": strip(test_default),
            "rare_unseen_attacks": rare,
            "threshold_table_validation": threshold_table,
        },
        "baseline_same_protocol": {
            "name": BASELINE["name"],
            "params": BASELINE["params"],
            "n_features": len(input_features),
            "test": strip(base_test),
        },
        "historical_artifact_comparison": hist,
        "performance": {
            "artifact_size_mb": path.stat().st_size / 1e6,
            "in_memory_pickle_mb": len(pickle.dumps(model)) / 1e6,
            "artifact_load_seconds": load_seconds,
            "single_flow_latency_ms_median": med,
            "single_flow_latency_ms_p95": p95,
            "test_batch_seconds": test_batch_seconds,
            "test_batch_throughput_flows_per_s": len(y_te) / test_batch_seconds,
            "permutation_importance_seconds": perm_seconds,
        },
        "feature_importance": imp.head(25).to_dict(orient="records"),
        "total_seconds": time.perf_counter() - t_start,
    }
    save_json(report, EVAL_DIR / "final_evaluation.json")
    b = test_metrics["binary"]
    print(f"TEST: accuracy {test_metrics['accuracy']:.4f} macro F1 {test_metrics['macro_f1']:.4f} "
          f"attack recall {b['attack_recall']:.4f} FPR {b['false_positive_rate']:.5f}")
    bb = base_test["binary"]
    print(f"BASELINE TEST: macro F1 {base_test['macro_f1']:.4f} recall {bb['attack_recall']:.4f} "
          f"FPR {bb['false_positive_rate']:.5f}")
    print(f"Saved {path} ({path.stat().st_size / 1e6:.1f} MB), version {version}")


if __name__ == "__main__":
    main()
