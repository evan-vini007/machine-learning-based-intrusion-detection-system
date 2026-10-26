"""Reproduce the historical (pre-upgrade) model results and audit them for leakage.

Run from the project root:
    venv\\Scripts\\python -m training.audit_baseline

Outputs results/evaluation/baseline_audit.json
"""

import time

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split

from training.common import (
    DATA_DIR, EVAL_DIR, MODEL_DIR, binary_metrics, multiclass_metrics,
    now_iso, read_float32_csv, row_hashes, save_json,
)


def main():
    report = {"generated_at": now_iso(), "notes": []}

    label_encoder = joblib.load(DATA_DIR / "label_encoder.pkl")
    classes = list(label_encoder.classes_)

    t0 = time.perf_counter()
    multi = joblib.load(MODEL_DIR / "random_forest_ids.pkl")
    binary = joblib.load(MODEL_DIR / "binary_random_forest_ids.pkl")
    report["old_model_load_seconds"] = time.perf_counter() - t0
    report["old_models"] = {
        "multiclass": {"n_estimators": multi.n_estimators, "n_features": int(multi.n_features_in_),
                        "classes": [str(c) for c in multi.classes_]},
        "binary": {"n_estimators": binary.n_estimators, "n_features": int(binary.n_features_in_),
                    "classes": [str(c) for c in binary.classes_]},
    }

    print("Loading historical multiclass split ...")
    X_train = read_float32_csv(DATA_DIR / "X_train.csv")
    X_test = read_float32_csv(DATA_DIR / "X_test.csv")
    y_train = pd.read_csv(DATA_DIR / "y_train.csv").squeeze().to_numpy()
    y_test = pd.read_csv(DATA_DIR / "y_test.csv").squeeze().to_numpy()
    features = list(X_train.columns)
    y_test_names = label_encoder.inverse_transform(y_test)

    # ------------------------------------------------------------------
    # 1. Reproduce historical multiclass result on the historical test set
    # ------------------------------------------------------------------
    t0 = time.perf_counter()
    pred_multi = multi.predict(X_test)
    report["old_multiclass_batch_predict_seconds"] = time.perf_counter() - t0
    pred_multi_names = label_encoder.inverse_transform(pred_multi)
    m = multiclass_metrics(y_test_names, pred_multi_names, classes)
    report["reproduced_multiclass_on_historical_test"] = m
    print(f"Historical multiclass accuracy reproduced: {m['accuracy']:.4f}  macro F1 {m['macro_f1']:.4f}")

    # ------------------------------------------------------------------
    # 2. Duplicate leakage between historical train and test
    # ------------------------------------------------------------------
    h_train = row_hashes(X_train)
    h_test = row_hashes(X_test)
    train_set = set(h_train.tolist())
    test_in_train = np.fromiter((h in train_set for h in h_test), bool, len(h_test))
    report["multiclass_split_leakage"] = {
        "train_rows": int(len(h_train)),
        "test_rows": int(len(h_test)),
        "duplicate_rows_within_train": int(len(h_train) - len(train_set)),
        "test_rows_whose_features_appear_in_train": int(test_in_train.sum()),
        "fraction": float(test_in_train.mean()),
        "per_class_fraction": {
            c: float(test_in_train[y_test_names == c].mean()) for c in classes
        },
    }
    print(f"Test rows with exact feature copy in train: {test_in_train.mean():.2%}")

    unseen = ~test_in_train
    m_unseen = multiclass_metrics(y_test_names[unseen], pred_multi_names[unseen], classes)
    report["old_multiclass_on_dedup_aware_historical_test"] = m_unseen
    print(f"Old multiclass on test rows NOT duplicated in train: acc {m_unseen['accuracy']:.4f} "
          f"macro F1 {m_unseen['macro_f1']:.4f}")

    # ------------------------------------------------------------------
    # 3. Reconstruct the binary model's split (binary_train.py is deterministic)
    # ------------------------------------------------------------------
    print("Reconstructing binary split ...")
    bdf = read_float32_csv(DATA_DIR / "binary_dataset.csv")
    yb = bdf.pop("Binary_Label").astype(int).to_numpy()
    if list(bdf.columns) != features:
        report["notes"].append("Binary dataset feature order differs from multiclass features.")
        bdf = bdf[features]
    Xb_train, Xb_test, yb_train, yb_test = train_test_split(
        bdf, yb, test_size=0.20, random_state=42, stratify=yb
    )
    pred_b = binary.predict(Xb_test)
    report["reproduced_binary_on_its_own_test"] = binary_metrics(yb_test == 1, pred_b == 1)
    print(f"Binary accuracy reproduced: {report['reproduced_binary_on_its_own_test']['accuracy']:.4f}")

    hb_train = set(row_hashes(Xb_train).tolist())
    hb_test = row_hashes(Xb_test)
    b_test_in_train = np.fromiter((h in hb_train for h in hb_test), bool, len(hb_test))
    bin_unseen = ~b_test_in_train
    report["binary_split_leakage"] = {
        "test_rows_whose_features_appear_in_train": int(b_test_in_train.sum()),
        "fraction": float(b_test_in_train.mean()),
    }
    report["old_binary_on_dedup_aware_test"] = binary_metrics(
        yb_test[bin_unseen] == 1, pred_b[bin_unseen] == 1
    )

    # How much of the multiclass test set (sampled by the web demo) did the binary model train on?
    mc_test_in_binary_train = np.fromiter((h in hb_train for h in h_test), bool, len(h_test))
    report["cross_model_leakage"] = {
        "description": "Fraction of historical X_test rows (sampled by /api/detect-real) whose "
                       "exact features were in the binary model's training split.",
        "fraction": float(mc_test_in_binary_train.mean()),
        "rows": int(mc_test_in_binary_train.sum()),
    }
    print(f"X_test rows seen by binary model during training: {mc_test_in_binary_train.mean():.2%}")

    # ------------------------------------------------------------------
    # 4. Deployed two-stage pipeline (binary gate -> multiclass) on X_test
    # ------------------------------------------------------------------
    pred_gate = binary.predict(X_test)
    two_stage = np.where(pred_gate == 0, "BENIGN", pred_multi_names)
    # if the multiclass model says BENIGN after the gate flagged an attack, the old code
    # still reported prediction=ATTACK with attack_type=BENIGN
    report["two_stage_gate_attack_but_multiclass_benign"] = int(
        np.sum((pred_gate == 1) & (pred_multi_names == "BENIGN"))
    )
    report["old_two_stage_on_historical_test"] = multiclass_metrics(y_test_names, two_stage, classes)
    clean = unseen & ~mc_test_in_binary_train
    report["old_two_stage_on_rows_unseen_by_both_models"] = multiclass_metrics(
        y_test_names[clean], two_stage[clean], classes
    )
    print(f"Two-stage on rows unseen by both models: n={clean.sum()} "
          f"macro F1 {report['old_two_stage_on_rows_unseen_by_both_models']['macro_f1']:.4f}")

    # ------------------------------------------------------------------
    # 5. Feature sanity
    # ------------------------------------------------------------------
    constant = [c for c in features if X_train[c].nunique() <= 1]
    identical_pairs = []
    for i, a in enumerate(features):
        for b in features[i + 1:]:
            if X_train[a].equals(X_train[b]):
                identical_pairs.append([a, b])
    report["feature_audit"] = {
        "n_features": len(features),
        "constant_features_in_train": constant,
        "identical_feature_pairs": identical_pairs,
    }
    print(f"Constant features: {len(constant)}; identical pairs: {identical_pairs}")

    save_json(report, EVAL_DIR / "baseline_audit.json")
    print(f"Saved {EVAL_DIR / 'baseline_audit.json'}")


if __name__ == "__main__":
    main()
