import pandas as pd
import joblib

from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

DATA_DIR = Path("data/processed")
MODEL_DIR = Path("models")
RESULTS_DIR = Path("results")

MODEL_DIR.mkdir(parents=True, exist_ok=True)
RESULTS_DIR.mkdir(parents=True, exist_ok=True)

INPUT_FILE = DATA_DIR / "binary_dataset.csv"

print("=" * 70)
print("BINARY IDS TRAINING")
print("=" * 70)

# ---------------------------------------------------------
# 1. Load dataset
# ---------------------------------------------------------

print("\nLoading binary dataset...")

df = pd.read_csv(
    INPUT_FILE,
    low_memory=False
)

print(f"Dataset shape: {df.shape}")

# ---------------------------------------------------------
# 2. Separate features and target
# ---------------------------------------------------------

X = df.drop(columns=["Binary_Label"])
y = df["Binary_Label"]

print(f"Features: {X.shape[1]}")
print(f"Samples: {len(y):,}")

print("\nClass distribution:")
print(
    y.value_counts().rename({
        0: "BENIGN",
        1: "ATTACK"
    })
)

# ---------------------------------------------------------
# 3. Stratified split
# ---------------------------------------------------------

print("\nCreating 80/20 stratified split...")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.20,
    random_state=42,
    stratify=y
)

print(f"Training samples: {len(X_train):,}")
print(f"Testing samples:  {len(X_test):,}")

# ---------------------------------------------------------
# 4. Train Random Forest
# ---------------------------------------------------------

print("\nTraining binary Random Forest...")

model = RandomForestClassifier(
    n_estimators=150,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced_subsample",
    max_features="sqrt"
)

model.fit(
    X_train,
    y_train
)

print("Training completed.")

# ---------------------------------------------------------
# 5. Predictions
# ---------------------------------------------------------

print("\nGenerating predictions...")

y_pred = model.predict(X_test)

# ---------------------------------------------------------
# 6. Evaluation
# ---------------------------------------------------------

accuracy = accuracy_score(
    y_test,
    y_pred
)

print("\n" + "=" * 70)
print("BINARY IDS PERFORMANCE")
print("=" * 70)

print(f"\nAccuracy: {accuracy:.4f}")
print(f"Accuracy: {accuracy * 100:.2f}%")

print("\nClassification Report:")

print(
    classification_report(
        y_test,
        y_pred,
        target_names=["BENIGN", "ATTACK"],
        digits=4
    )
)

print("\nConfusion Matrix:")

print(
    confusion_matrix(
        y_test,
        y_pred
    )
)

# ---------------------------------------------------------
# 7. Save model
# ---------------------------------------------------------

MODEL_FILE = MODEL_DIR / "binary_random_forest_ids.pkl"

joblib.dump(
    model,
    MODEL_FILE
)

print("\nModel saved to:")
print(MODEL_FILE)

print("\n" + "=" * 70)
print("BINARY IDS TRAINING COMPLETE")
print("=" * 70)