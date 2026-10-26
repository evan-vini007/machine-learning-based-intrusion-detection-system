"""Unit tests for validation and severity rules (synthetic inputs, no model needed)."""

import json

import numpy as np
import pytest

from backend.severity import SeverityRules
from backend.validation import ValidationError, coerce_number, validate_feature_row
from conftest import ROOT

REQUIRED = ["a", "b", "c"]
ACCEPTED = ["a", "b", "c", "ignored"]


def test_valid_row_ordered_and_float32():
    x = validate_feature_row({"c": 3, "a": "1.5", " b ": 2}, REQUIRED, ACCEPTED)
    assert x.dtype == np.float32
    assert x.tolist() == [1.5, 2.0, 3.0]


def test_accepted_unused_column_is_still_validated():
    validate_feature_row({"a": 1, "b": 2, "c": 3, "ignored": 9}, REQUIRED, ACCEPTED)
    with pytest.raises(ValidationError) as exc:
        validate_feature_row({"a": 1, "b": 2, "c": 3, "ignored": "x"}, REQUIRED, ACCEPTED)
    assert "ignored" in exc.value.details["invalid_values"]


@pytest.mark.parametrize("row,key", [
    ({"a": 1, "b": 2}, "missing"),
    ({"a": 1, "b": 2, "c": 3, "zzz": 1}, "unexpected"),
])
def test_missing_and_unexpected(row, key):
    with pytest.raises(ValidationError) as exc:
        validate_feature_row(row, REQUIRED, ACCEPTED)
    assert exc.value.details[key]


def test_duplicate_names_after_normalisation():
    with pytest.raises(ValidationError):
        validate_feature_row({"a": 1, " a": 1, "b": 2, "c": 3}, REQUIRED, ACCEPTED)


@pytest.mark.parametrize("value", [None, True, "", "x", float("nan"), float("inf"), "-inf", 1e39, [1]])
def test_coerce_number_rejects(value):
    with pytest.raises(ValueError):
        coerce_number(value)


@pytest.mark.parametrize("value,expected", [(0, 0.0), ("  7 ", 7.0), (np.int64(3), 3.0), (-2.5, -2.5)])
def test_coerce_number_accepts(value, expected):
    assert coerce_number(value) == expected


def test_not_a_dict_or_empty():
    with pytest.raises(ValidationError):
        validate_feature_row([1, 2, 3], REQUIRED, ACCEPTED)
    with pytest.raises(ValidationError):
        validate_feature_row({}, REQUIRED, ACCEPTED)


# ------------------------------------------------------------------ severity
@pytest.fixture(scope="module")
def rules():
    return SeverityRules(ROOT / "config" / "severity_rules.json")


def test_benign_is_info(rules):
    assert rules.assess("BENIGN", None, 0.01)[0] == "info"


def test_category_base_severity_not_confidence(rules):
    assert rules.assess("ATTACK", "Bot", 0.99)[0] == "critical"
    assert rules.assess("ATTACK", "PortScan", 0.99)[0] == "medium"
    assert rules.assess("ATTACK", "DDoS", 0.99)[0] == "high"


def test_low_confidence_downgrades_one_level(rules):
    sev, reason = rules.assess("ATTACK", "DDoS", 0.5)
    assert sev == "medium" and "review" in reason
    assert rules.assess("ATTACK", "PortScan", 0.3)[0] == "low"


def test_unknown_category_uses_default(rules):
    assert rules.assess("ATTACK", "Something New", 0.9)[0] == rules.default


def test_invalid_rules_file_rejected(tmp_path):
    bad = json.loads((ROOT / "config" / "severity_rules.json").read_text())
    bad["category_severity"]["Bot"]["severity"] = "apocalyptic"
    p = tmp_path / "rules.json"
    p.write_text(json.dumps(bad))
    with pytest.raises(ValueError):
        SeverityRules(p)
