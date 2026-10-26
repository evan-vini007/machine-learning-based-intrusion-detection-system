"""Input validation for network-flow feature payloads.

Inputs never have missing values silently replaced: a payload that lacks a
feature the model needs, contains a non-numeric value, NaN or infinity is
rejected with a precise error message.
"""

import math

import numpy as np


class ValidationError(ValueError):
    """Raised when an input payload cannot be used for a prediction."""

    def __init__(self, message, details=None):
        super().__init__(message)
        self.message = message
        self.details = details or {}


def _normalise_name(name):
    return " ".join(str(name).split())


def coerce_number(value):
    """Return a finite float or raise ValueError with a short reason."""
    if isinstance(value, bool) or value is None:
        raise ValueError("must be a number")
    if isinstance(value, (int, float, np.integer, np.floating)):
        number = float(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("is empty")
        try:
            number = float(text)
        except ValueError:
            raise ValueError("is not numeric") from None
    else:
        raise ValueError("must be a number")
    if math.isnan(number):
        raise ValueError("is NaN")
    if math.isinf(number):
        raise ValueError("is infinite")
    if abs(number) > 3.4e38:  # float32 range used by the model
        raise ValueError("is out of range")
    return number


def validate_feature_row(row, required, accepted):
    """Validate one flow (dict) and return a numpy row ordered like `required`.

    required: features the model uses, in model order.
    accepted: every column name the API accepts (model features + other
              CICFlowMeter columns the model ignores).
    """
    if not isinstance(row, dict):
        raise ValidationError("Each flow must be a JSON object mapping feature names to numbers.")
    if not row:
        raise ValidationError("The flow contains no features.")

    normalised = {}
    for key, value in row.items():
        name = _normalise_name(key)
        if name in normalised:
            raise ValidationError(f"Feature '{name}' is supplied more than once.")
        normalised[name] = value

    accepted_set = set(accepted)
    unexpected = sorted(k for k in normalised if k not in accepted_set)
    missing = [f for f in required if f not in normalised]
    if unexpected or missing:
        parts = []
        if missing:
            parts.append(f"{len(missing)} required feature(s) missing")
        if unexpected:
            parts.append(f"{len(unexpected)} unknown feature name(s)")
        raise ValidationError(
            "Invalid feature set: " + "; ".join(parts) + ".",
            {"missing": missing[:25], "unexpected": unexpected[:25],
             "missing_count": len(missing), "unexpected_count": len(unexpected)},
        )

    values = np.empty(len(required), dtype=np.float64)
    bad = {}
    for i, name in enumerate(required):
        try:
            values[i] = coerce_number(normalised[name])
        except ValueError as exc:
            bad[name] = str(exc)
    # Also validate accepted-but-unused columns so garbage is not silently ignored
    for name, value in normalised.items():
        if name not in bad and name not in required:
            try:
                coerce_number(value)
            except ValueError as exc:
                bad[name] = str(exc)
    if bad:
        raise ValidationError(
            f"{len(bad)} feature value(s) are invalid.",
            {"invalid_values": dict(list(bad.items())[:25]), "invalid_count": len(bad)},
        )
    return values.astype(np.float32)
