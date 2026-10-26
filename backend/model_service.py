"""Loads the trained model bundle once per worker and serves predictions.

The bundle is produced by training/train_final.py. Before it is unpickled its
SHA-256 digest is checked against models/model_manifest.json, so a corrupted,
truncated or swapped artifact is refused instead of being loaded. (joblib /
pickle files can execute code when loaded, so only artifacts produced by this
project's training script and listed in the manifest are accepted.)
"""

import hashlib
import json
import logging
import threading
import time
from pathlib import Path

import joblib
import numpy as np

from backend.validation import ValidationError, validate_feature_row

log = logging.getLogger("mlids.model")

BUNDLE_FORMAT = "mlids-model-bundle"
SUPPORTED_FORMAT_VERSIONS = {2}


class ModelUnavailableError(RuntimeError):
    """The model could not be loaded; predictions are disabled."""


def sha256_of(path, chunk=1024 * 1024):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            digest.update(block)
    return digest.hexdigest()


class ModelService:
    def __init__(self, manifest_path):
        self.manifest_path = Path(manifest_path)
        self.bundle = None
        self.error = None
        self.load_seconds = None
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ loading
    def load(self):
        t0 = time.perf_counter()
        try:
            self.bundle = self._load_bundle()
            self.error = None
            self.load_seconds = time.perf_counter() - t0
            log.info("model loaded", extra={"event": "model_loaded",
                                            "model_version": self.version,
                                            "seconds": round(self.load_seconds, 3)})
        except Exception as exc:  # keep the app running in a degraded state
            self.bundle = None
            self.error = str(exc)
            log.error("model unavailable", extra={"event": "model_load_failed", "error": str(exc)})
        return self

    def _load_bundle(self):
        if not self.manifest_path.exists():
            raise ModelUnavailableError(
                f"Model manifest not found ({self.manifest_path.name}). "
                "Run: python -m training.train_final")
        with open(self.manifest_path, encoding="utf-8") as fh:
            manifest = json.load(fh)
        artifact = (self.manifest_path.parent / manifest["artifact"]).resolve()
        if artifact.parent != self.manifest_path.parent.resolve():
            raise ModelUnavailableError("Model artifact must live in the models directory.")
        if not artifact.exists():
            raise ModelUnavailableError(f"Model artifact '{artifact.name}' not found.")
        actual = sha256_of(artifact)
        if actual != manifest.get("sha256"):
            raise ModelUnavailableError(
                f"Model artifact '{artifact.name}' failed integrity check (SHA-256 mismatch).")

        bundle = joblib.load(artifact)
        if not isinstance(bundle, dict) or bundle.get("format") != BUNDLE_FORMAT:
            raise ModelUnavailableError("Model artifact is not an ML-IDS model bundle.")
        if bundle.get("format_version") not in SUPPORTED_FORMAT_VERSIONS:
            raise ModelUnavailableError(
                f"Unsupported model bundle version {bundle.get('format_version')}.")
        model = bundle["model"]
        features = list(bundle["features"])
        classes = [str(c) for c in model.classes_]
        if getattr(model, "n_features_in_", len(features)) != len(features):
            raise ModelUnavailableError("Model feature count does not match the bundle feature list.")
        if classes != list(bundle["classes"]):
            raise ModelUnavailableError("Model classes do not match the bundle class mapping.")
        if bundle["benign_label"] not in classes:
            raise ModelUnavailableError("Benign class missing from model classes.")
        if hasattr(model, "n_jobs"):
            # single-row web requests are faster without spawning worker threads
            model.set_params(n_jobs=1)
        bundle["sha256"] = actual
        bundle["artifact_name"] = artifact.name
        bundle["_benign_index"] = classes.index(bundle["benign_label"])
        bundle["_accepted"] = list(dict.fromkeys(list(bundle["input_schema"]) + features))
        return bundle

    # --------------------------------------------------------------- properties
    @property
    def ready(self):
        return self.bundle is not None

    @property
    def version(self):
        return self.bundle["model_version"] if self.bundle else None

    @property
    def features(self):
        return list(self.bundle["features"]) if self.bundle else []

    @property
    def input_schema(self):
        return list(self.bundle["input_schema"]) if self.bundle else []

    def require_ready(self):
        if not self.ready:
            raise ModelUnavailableError(self.error or "Model is not loaded.")

    def metadata(self):
        if not self.ready:
            return {"loaded": False, "error": self.error}
        b = self.bundle
        return {
            "loaded": True,
            "model_version": b["model_version"],
            "algorithm": b["algorithm"],
            "artifact": b["artifact_name"],
            "sha256": b["sha256"],
            "trained_at": b["trained_at"],
            "sklearn_version": b.get("sklearn_version"),
            "n_features": len(b["features"]),
            "features": b["features"],
            "classes": b["classes"],
            "attack_threshold": b["attack_threshold"],
            "params": b.get("params", {}),
            "training_rows": b.get("training_rows"),
            "load_seconds": self.load_seconds,
        }

    # ---------------------------------------------------------------- inference
    def validate_rows(self, rows):
        """Validate a list of dicts -> (matrix, errors_by_index)."""
        self.require_ready()
        required = self.bundle["features"]
        accepted = self.bundle["_accepted"]
        good, matrix, errors = [], [], {}
        for i, row in enumerate(rows):
            try:
                matrix.append(validate_feature_row(row, required, accepted))
                good.append(i)
            except ValidationError as exc:
                errors[i] = {"error": exc.message, **exc.details}
        X = np.vstack(matrix) if matrix else np.empty((0, len(required)), np.float32)
        return X, good, errors

    def predict_matrix(self, X):
        """Predict a validated float32 matrix. Returns a list of result dicts."""
        self.require_ready()
        b = self.bundle
        model = b["model"]
        classes = b["classes"]
        benign_idx = b["_benign_index"]
        threshold = b["attack_threshold"]
        proba = model.predict_proba(X)
        results = []
        for p in proba:
            attack_score = float(1.0 - p[benign_idx])
            is_attack = attack_score >= threshold
            attack_p = p.copy()
            attack_p[benign_idx] = -1.0
            top_attack = int(np.argmax(attack_p))
            order = np.argsort(p)[::-1][:3]
            results.append({
                "prediction": "ATTACK" if is_attack else "BENIGN",
                "attack_type": classes[top_attack] if is_attack else None,
                "attack_score": attack_score,
                # score of the reported outcome: P(attack) for attacks, P(benign) otherwise
                "confidence": attack_score if is_attack else float(p[benign_idx]),
                "class_score": float(p[top_attack]) if is_attack else float(p[benign_idx]),
                "top_classes": [{"label": classes[j], "score": float(p[j])} for j in order],
                "model_version": b["model_version"],
            })
        return results

    def predict_one(self, row):
        X, good, errors = self.validate_rows([row])
        if errors:
            err = errors[0]
            raise ValidationError(err.pop("error"), err)
        return self.predict_matrix(X)[0], X[0]

    # ------------------------------------------------------------- explanations
    def explain(self, x, top_k=8):
        """Local explanation by decision-path contributions (Saabas method).

        For each tree the change in class score at every split on the path is
        credited to the split feature; contributions are averaged over trees.
        Sum(contributions) + bias equals the model's predicted score for the class.
        """
        self.require_ready()
        b = self.bundle
        model = b["model"]
        if not hasattr(model, "estimators_"):
            raise ModelUnavailableError("Local explanations are only available for tree ensembles.")
        x = np.asarray(x, dtype=np.float32).reshape(1, -1)
        n_classes = len(b["classes"])
        contrib = np.zeros((len(b["features"]), n_classes))
        bias = np.zeros(n_classes)
        for est in model.estimators_:
            tree = est.tree_
            values = tree.value[:, 0, :]
            values = values / np.maximum(values.sum(axis=1, keepdims=True), 1e-12)
            path = est.decision_path(x).indices
            bias += values[path[0]]
            for parent, child in zip(path[:-1], path[1:]):
                contrib[tree.feature[parent]] += values[child] - values[parent]
        n = len(model.estimators_)
        contrib /= n
        bias /= n

        proba = bias + contrib.sum(axis=0)
        benign_idx = b["_benign_index"]
        attack_score = 1.0 - proba[benign_idx]
        is_attack = attack_score >= b["attack_threshold"]
        if is_attack:
            # contribution towards "attack" = negative contribution towards BENIGN
            target_label = "ATTACK (any class)"
            column = -contrib[:, benign_idx]
            base = 1.0 - bias[benign_idx]
            score = attack_score
        else:
            target_label = "BENIGN"
            column = contrib[:, benign_idx]
            base = bias[benign_idx]
            score = proba[benign_idx]
        order = np.argsort(-np.abs(column))[:top_k]
        return {
            "method": "Decision-path contributions (Saabas) averaged over all trees",
            "target": target_label,
            "base_score": float(base),
            "predicted_score": float(score),
            "contributions": [
                {"feature": b["features"][j], "value": float(x[0, j]),
                 "contribution": float(column[j])}
                for j in order
            ],
            "caveat": ("Contributions describe how this model's trees responded to the "
                       "feature values. They show correlation learned from CICIDS2017, "
                       "not causation, and are an investigation aid, not proof of intent."),
        }
