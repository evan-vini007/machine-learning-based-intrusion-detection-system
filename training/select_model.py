"""Model selection on the VALIDATION split (the test split is not touched here).

    venv\\Scripts\\python -m training.select_model [--quick]

Writes results/evaluation/model_selection.json
"""

import argparse
import pickle
import time

import numpy as np
from sklearn.ensemble import (
    ExtraTreesClassifier, HistGradientBoostingClassifier, RandomForestClassifier,
)

from training.common import (
    EVAL_DIR, SPLIT_DIR, multiclass_metrics, now_iso, save_json,
)


def load_split(name):
    data = np.load(SPLIT_DIR / f"{name}.npz", allow_pickle=False)
    return data["X"], data["y"], [str(f) for f in data["features"]]


def reduced_feature_indices(X, features):
    """Drop features that are constant or exact copies of an earlier feature (train data only)."""
    keep, dropped = [], {}
    for j, name in enumerate(features):
        col = X[:, j]
        if np.all(col == col[0]):
            dropped[name] = "constant in training data"
            continue
        twin = next((features[k] for k in keep if np.array_equal(X[:, k], col)), None)
        if twin is not None:
            dropped[name] = f"identical to '{twin}'"
            continue
        keep.append(j)
    return keep, dropped


def single_row_latency_ms(model, X, n=200):
    """Median / p95 latency of predict_proba on ONE row, as the web API does it."""
    if hasattr(model, "n_jobs"):
        model.set_params(n_jobs=1)
    rows = X[np.random.default_rng(0).choice(len(X), n, replace=False)]
    times = []
    for r in rows:
        t0 = time.perf_counter()
        model.predict_proba(r.reshape(1, -1))
        times.append((time.perf_counter() - t0) * 1000)
    return float(np.median(times)), float(np.percentile(times, 95))


CANDIDATES = {
    # Historical configuration (train_model.py), all 78 features
    "B0_historical_rf_all_features": dict(
        features="all",
        make=lambda: RandomForestClassifier(n_estimators=150, max_features="sqrt",
                                            class_weight="balanced_subsample",
                                            random_state=42, n_jobs=-1)),
    "C1_rf_reduced_features": dict(
        features="reduced",
        make=lambda: RandomForestClassifier(n_estimators=150, max_features="sqrt",
                                            class_weight="balanced_subsample",
                                            random_state=42, n_jobs=-1)),
    "C2_rf_reduced_no_class_weight": dict(
        features="reduced",
        make=lambda: RandomForestClassifier(n_estimators=150, max_features="sqrt",
                                            random_state=42, n_jobs=-1)),
    "C3_rf_reduced_leaf2_100trees": dict(
        features="reduced",
        make=lambda: RandomForestClassifier(n_estimators=100, max_features="sqrt",
                                            min_samples_leaf=2,
                                            class_weight="balanced_subsample",
                                            random_state=42, n_jobs=-1)),
    "C4_rf_reduced_log2_200trees": dict(
        features="reduced",
        make=lambda: RandomForestClassifier(n_estimators=200, max_features="log2",
                                            class_weight="balanced_subsample",
                                            random_state=42, n_jobs=-1)),
    "C5_extra_trees_reduced": dict(
        features="reduced",
        make=lambda: ExtraTreesClassifier(n_estimators=150, max_features="sqrt",
                                          class_weight="balanced_subsample",
                                          random_state=42, n_jobs=-1)),
    "C6_hist_gradient_boosting_reduced": dict(
        features="reduced",
        make=lambda: HistGradientBoostingClassifier(max_iter=300, learning_rate=0.1,
                                                    class_weight="balanced",
                                                    early_stopping=True,
                                                    validation_fraction=0.1,
                                                    random_state=42)),
}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", nargs="*", help="candidate names to run")
    args = ap.parse_args()

    X_tr, y_tr, features = load_split("train")
    X_va, y_va, _ = load_split("val")
    classes = sorted(set(y_tr.tolist()))
    keep, dropped = reduced_feature_indices(X_tr, features)
    print(f"Reduced features: {len(keep)} kept, {len(dropped)} dropped")

    out_path = EVAL_DIR / "model_selection.json"
    results = {"generated_at": now_iso(), "protocol": "fit on train split, score on validation split",
               "train_rows": int(len(y_tr)), "val_rows": int(len(y_va)),
               "reduced_features": [features[j] for j in keep], "dropped_features": dropped,
               "candidates": {}}

    for name, spec in CANDIDATES.items():
        if args.only and name not in args.only:
            continue
        idx = list(range(len(features))) if spec["features"] == "all" else keep
        model = spec["make"]()
        print(f"\n=== {name} ({len(idx)} features)")
        t0 = time.perf_counter()
        model.fit(X_tr[:, idx], y_tr)
        fit_s = time.perf_counter() - t0
        t0 = time.perf_counter()
        proba = model.predict_proba(X_va[:, idx])
        batch_s = time.perf_counter() - t0
        pred = model.classes_[proba.argmax(axis=1)]
        m = multiclass_metrics(y_va, pred, classes)
        med, p95 = single_row_latency_ms(model, X_va[:, idx])
        size_mb = len(pickle.dumps(model, protocol=pickle.HIGHEST_PROTOCOL)) / 1e6
        b = m["binary_from_multiclass"]
        results["candidates"][name] = {
            "n_features": len(idx),
            "params": {k: v for k, v in model.get_params().items()
                       if isinstance(v, (int, float, str, type(None)))},
            "fit_seconds": fit_s,
            "val_batch_predict_seconds": batch_s,
            "val_throughput_rows_per_s": len(y_va) / batch_s,
            "single_row_latency_ms_median": med,
            "single_row_latency_ms_p95": p95,
            "model_size_mb": size_mb,
            "val_accuracy": m["accuracy"],
            "val_macro_f1": m["macro_f1"],
            "val_weighted_f1": m["weighted_f1"],
            "val_attack_recall": b["attack_recall"],
            "val_false_positive_rate": b["false_positive_rate"],
            "val_false_negative_rate": b["false_negative_rate"],
            "val_per_class_f1": {c: v["f1"] for c, v in m["per_class"].items()},
        }
        print(f"fit {fit_s:.1f}s | acc {m['accuracy']:.4f} macroF1 {m['macro_f1']:.4f} | "
              f"attack recall {b['attack_recall']:.4f} FPR {b['false_positive_rate']:.5f} | "
              f"1-row {med:.1f}ms p95 {p95:.1f}ms | {size_mb:.0f} MB")
        save_json(results, out_path)  # save progressively
        del model

    print(f"\nSaved {out_path}")


if __name__ == "__main__":
    main()
