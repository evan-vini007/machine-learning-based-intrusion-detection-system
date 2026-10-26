"""Rule-based severity assignment (rules live in config/severity_rules.json)."""

import json
from pathlib import Path

LEVELS = ["info", "low", "medium", "high", "critical"]


class SeverityRules:
    def __init__(self, path):
        self.path = Path(path)
        with open(self.path, encoding="utf-8") as fh:
            rules = json.load(fh)
        self.levels = rules.get("levels", LEVELS)
        if self.levels != LEVELS:
            raise ValueError("severity 'levels' must be " + ", ".join(LEVELS))
        self.default = rules["default_attack_severity"]
        self.low_confidence = float(rules["low_confidence_threshold"])
        self.incident_min_severity = rules["incident_min_severity"]
        self.categories = rules["category_severity"]
        for name, level in [("default_attack_severity", self.default),
                            ("incident_min_severity", self.incident_min_severity),
                            *[(k, v["severity"]) for k, v in self.categories.items()]]:
            if level not in LEVELS:
                raise ValueError(f"Invalid severity '{level}' for {name}")

    def assess(self, prediction, attack_type, attack_score):
        """Return (severity, human-readable reason)."""
        if prediction != "ATTACK":
            return "info", "Benign prediction"
        rule = self.categories.get(attack_type)
        base = rule["severity"] if rule else self.default
        reason = (f"Base '{base}' for {attack_type}: {rule['rationale'].rstrip('.')}" if rule
                  else f"Default '{base}' for unrecognised category {attack_type}")
        if attack_score is not None and attack_score < self.low_confidence:
            lowered = LEVELS[max(1, LEVELS.index(base) - 1)]
            reason += (f". Lowered to '{lowered}' because attack score {attack_score:.2f} is below "
                       f"{self.low_confidence:.2f}; analyst review required")
            base = lowered
        return base, reason

    def as_dict(self):
        return {
            "levels": LEVELS,
            "default_attack_severity": self.default,
            "low_confidence_threshold": self.low_confidence,
            "incident_min_severity": self.incident_min_severity,
            "category_severity": self.categories,
        }
