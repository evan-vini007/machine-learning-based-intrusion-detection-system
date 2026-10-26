import pandas as pd
import joblib

from pathlib import Path
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)

DATA_DIR = Path("data/processed")
MODEL_DIR = Path("models")

MODEL_DIR.mkdir(parents=True, exist_ok=True)

print("=" * 70)
print("ML-IDS RANDOM FOREST TRAINING")
print("=" * 70)

# ---------------------------------------------------------
# 1. Load training and testing data
# ---------------------------------------------------------

print("\nLoading training data...")

X_train = pd.read_csv(
    DATA_DIR / "X_train.csv",
    low_memory=False
)

y_train = pd.read_csv(
    DATA_DIR / "y_train.csv"
).squeeze()

print(f"Training shape: {X_train.shape}")

print("\nLoading testing data...")

X_test = pd.read_csv(
    DATA_DIR / "X_test.csv",
    low_memory=False
)

y_test = pd.read_csv(
    DATA_DIR / "y_test.csv"
).squeeze()

print(f"Testing shape: {X_test.shape}")

# ---------------------------------------------------------
# 2. Train Random Forest
# ---------------------------------------------------------

print("\nInitializing Random Forest...")

model = RandomForestClassifier(
    n_estimators=150,
    random_state=42,
    n_jobs=-1,
    class_weight="balanced_subsample",
    max_features="sqrt"
)

print("Training model...")
print("This may take several minutes.\n")

model.fit(X_train, y_train)

print("Training completed.")

# ---------------------------------------------------------
# 3. Predictions
# ---------------------------------------------------------

print("\nGenerating predictions...")

y_pred = model.predict(X_test)

# ---------------------------------------------------------
# 4. Evaluation
# ---------------------------------------------------------

accuracy = accuracy_score(y_test, y_pred)

print("\n" + "=" * 70)
print("MODEL PERFORMANCE")
print("=" * 70)

print(f"\nAccuracy: {accuracy:.4f}")
print(f"Accuracy: {accuracy * 100:.2f}%")

print("\nClassification Report:")

print(
    classification_report(
        y_test,
        y_pred,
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
# 5. Save model
# ---------------------------------------------------------

MODEL_FILE = MODEL_DIR / "random_forest_ids.pkl"

joblib.dump(
    model,
    MODEL_FILE
)

print("\nModel saved to:")
print(MODEL_FILE)

print("\n" + "=" * 70)
print("RANDOM FOREST TRAINING COMPLETE")
print("=" * 70)