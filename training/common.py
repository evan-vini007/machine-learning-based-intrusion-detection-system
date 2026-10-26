"""Shared helpers for the ML-IDS training / evaluation pipeline.

All scripts in this package are run from the project root, e.g.
    venv\\Scripts\\python -m training.audit_baseline
"""

import json
import time
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_recall_fscore_support,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = PROJECT_ROOT / "data" / "processed"
SPLIT_DIR = DATA_DIR / "splits_v2"
MODEL_DIR = PROJECT_ROOT / "models"
RESULTS_DIR = PROJECT_ROOT / "results"
EVAL_DIR = RESULTS_DIR / "evaluation"

BENIGN_LABEL = "BENIGN"
LABEL_COLUMN = "Label"


def now_iso():
    return time.strftime("%Y-%m-%dT%H:%M:%S")


def row_hashes(features: pd.DataFrame) -> np.ndarray:
    """Stable 64-bit hash of each row's feature values (column order matters)."""
    return pd.util.hash_pandas_object(features, index=False).to_numpy()


def read_float32_csv(path, usecols=None, nrows=None):
    """Read a numeric CSV as float32 to halve memory use."""
    header = pd.read_csv(path, nrows=0).columns
    cols = usecols if usecols is not None else list(header)
    dtypes = {c: np.float32 for c in cols if c != LABEL_COLUMN}
    return pd.read_csv(path, usecols=cols, dtype=dtypes, nrows=nrows)


def multiclass_metrics(y_true, y_pred, class_names):
    """Multiclass metrics plus attack-vs-benign metrics derived from them.

    y_true / y_pred are string class labels.
    """
    y_true = np.asarray(y_true)
    y_pred = np.asarray(y_pred)
    labels = list(class_names)

    precision, recall, f1, support = precision_recall_fscore_support(
        y_true, y_pred, labels=labels, zero_division=0
    )
    per_class = {
        label: {
            "precision": float(precision[i]),
            "recall": float(recall[i]),
            "f1": float(f1[i]),
            "support": int(support[i]),
        }
        for i, label in enumerate(labels)
    }

    out = {
        "n_samples": int(len(y_true)),
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "macro_f1": float(f1_score(y_true, y_pred, labels=labels, average="macro", zero_division=0)),
        "weighted_f1": float(f1_score(y_true, y_pred, labels=labels, average="weighted", zero_division=0)),
        "per_class": per_class,
        "confusion_matrix": {
            "labels": labels,
            "matrix": confusion_matrix(y_true, y_pred, labels=labels).tolist(),
        },
        "classification_report": classification_report(
            y_true, y_pred, labels=labels, digits=4, zero_division=0
        ),
    }
    out["binary_from_multiclass"] = binary_metrics(
        y_true != BENIGN_LABEL, y_pred != BENIGN_LABEL
    )
    return out


def binary_metrics(is_attack_true, is_attack_pred):
    t = np.asarray(is_attack_true, dtype=bool)
    p = np.asarray(is_attack_pred, dtype=bool)
    tp = int(np.sum(t & p))
    tn = int(np.sum(~t & ~p))
    fp = int(np.sum(~t & p))
    fn = int(np.sum(t & ~p))
    n = tp + tn + fp + fn
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "n_samples": n,
        "accuracy": (tp + tn) / n if n else 0.0,
        "attack_precision": precision,
        "attack_recall": recall,
        "attack_f1": (2 * precision * recall / (precision + recall)) if precision + recall else 0.0,
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "false_negative_rate": fn / (fn + tp) if fn + tp else 0.0,
        "confusion": {"tn": tn, "fp": fp, "fn": fn, "tp": tp},
    }


def expected_calibration_error(confidence, correct, n_bins=15):
    """ECE of the top-class confidence (equal-width bins)."""
    confidence = np.asarray(confidence, dtype=float)
    correct = np.asarray(correct, dtype=float)
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    table = []
    for lo, hi in zip(bins[:-1], bins[1:]):
        mask = (confidence > lo) & (confidence <= hi)
        if not mask.any():
            continue
        acc = correct[mask].mean()
        conf = confidence[mask].mean()
        ece += mask.mean() * abs(acc - conf)
        table.append({"bin": [float(lo), float(hi)], "count": int(mask.sum()),
                      "accuracy": float(acc), "mean_confidence": float(conf)})
    return float(ece), table


def save_json(obj, path):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, default=_json_default)


def _json_default(value):
    if isinstance(value, (np.integer,)):
        return int(value)
    if isinstance(value, (np.floating,)):
        return float(value)
    if isinstance(value, np.ndarray):
        return value.tolist()
    raise TypeError(f"Not JSON serialisable: {type(value)}")
