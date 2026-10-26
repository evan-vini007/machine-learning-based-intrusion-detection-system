import pandas as pd
import joblib

from pathlib import Path
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    classification_report,
    confusion_matrix
)

DATA_DIR = Path("data/processed")
MODEL_DIR = Path("models")
RESULTS_DIR = Path("results")

RESULTS_DIR.mkdir(parents=True, exist_ok=True)

MODEL_FILE = MODEL_DIR / "random_forest_ids.pkl"
ENCODER_FILE = DATA_DIR / "label_encoder.pkl"

print("=" * 70)
print("ML-IDS MODEL EVALUATION")
print("=" * 70)

# ---------------------------------------------------------
# Load model
# ---------------------------------------------------------

print("\nLoading model...")

model = joblib.load(MODEL_FILE)
label_encoder = joblib.load(ENCODER_FILE)

# ---------------------------------------------------------
# Load test data
# ---------------------------------------------------------

print("Loading test data...")

X_test = pd.read_csv(
    DATA_DIR / "X_test.csv",
    low_memory=False
)

y_test = pd.read_csv(
    DATA_DIR / "y_test.csv"
).squeeze()

print(f"Test samples: {len(X_test):,}")
print(f"Features: {X_test.shape[1]}")

# ---------------------------------------------------------
# Prediction
# ---------------------------------------------------------

print("\nGenerating predictions...")

y_pred = model.predict(X_test)

# ---------------------------------------------------------
# Metrics
# ---------------------------------------------------------

accuracy = accuracy_score(y_test, y_pred)

precision = precision_score(
    y_test,
    y_pred,
    average="macro",
    zero_division=0
)

recall = recall_score(
    y_test,
    y_pred,
    average="macro",
    zero_division=0
)

f1 = f1_score(
    y_test,
    y_pred,
    average="macro",
    zero_division=0
)

print("\n" + "=" * 70)
print("OVERALL PERFORMANCE")
print("=" * 70)

print(f"\nAccuracy       : {accuracy:.4f}")
print(f"Macro Precision: {precision:.4f}")
print(f"Macro Recall   : {recall:.4f}")
print(f"Macro F1       : {f1:.4f}")

# ---------------------------------------------------------
# Classification report
# ---------------------------------------------------------

target_names = label_encoder.classes_

report = classification_report(
    y_test,
    y_pred,
    target_names=target_names,
    digits=4,
    zero_division=0
)

print("\n" + "=" * 70)
print("CLASSIFICATION REPORT")
print("=" * 70)

print(report)

# Save report
with open(
    RESULTS_DIR / "classification_report.txt",
    "w",
    encoding="utf-8"
) as f:
    f.write(report)

# ---------------------------------------------------------
# Confusion matrix
# ---------------------------------------------------------

cm = confusion_matrix(
    y_test,
    y_pred
)

cm_df = pd.DataFrame(
    cm,
    index=target_names,
    columns=target_names
)

cm_df.to_csv(
    RESULTS_DIR / "confusion_matrix.csv"
)

# ---------------------------------------------------------
# Save metrics
# ---------------------------------------------------------

metrics = pd.DataFrame({
    "Metric": [
        "Accuracy",
        "Macro Precision",
        "Macro Recall",
        "Macro F1"
    ],
    "Score": [
        accuracy,
        precision,
        recall,
        f1
    ]
})

metrics.to_csv(
    RESULTS_DIR / "metrics.csv",
    index=False
)

print("\nResults saved to:")
print("  results/classification_report.txt")
print("  results/confusion_matrix.csv")
print("  results/metrics.csv")

print("\n" + "=" * 70)
print("EVALUATION COMPLETE")
print("=" * 70)