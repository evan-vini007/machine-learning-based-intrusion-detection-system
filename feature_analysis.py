import pandas as pd
import joblib

from pathlib import Path

DATA_DIR = Path("data/processed")
MODEL_DIR = Path("models")
RESULTS_DIR = Path("results")

RESULTS_DIR.mkdir(parents=True, exist_ok=True)

MODEL_FILE = MODEL_DIR / "random_forest_ids.pkl"

print("=" * 70)
print("ML-IDS FEATURE IMPORTANCE ANALYSIS")
print("=" * 70)

# ---------------------------------------------------------
# Load model
# ---------------------------------------------------------

print("\nLoading Random Forest...")

model = joblib.load(MODEL_FILE)

# ---------------------------------------------------------
# Load feature names
# ---------------------------------------------------------

X_train = pd.read_csv(
    DATA_DIR / "X_train.csv",
    nrows=1
)

feature_names = X_train.columns

print(f"Number of features: {len(feature_names)}")

# ---------------------------------------------------------
# Feature importance
# ---------------------------------------------------------

importance = model.feature_importances_

feature_importance = pd.DataFrame({
    "Feature": feature_names,
    "Importance": importance
})

feature_importance.sort_values(
    by="Importance",
    ascending=False,
    inplace=True
)

# ---------------------------------------------------------
# Display top features
# ---------------------------------------------------------

print("\nTop 20 most important features:")

print(
    feature_importance.head(20).to_string(index=False)
)

# ---------------------------------------------------------
# Save results
# ---------------------------------------------------------

output_file = RESULTS_DIR / "feature_importance.csv"

feature_importance.to_csv(
    output_file,
    index=False
)

print("\nFeature importance saved to:")
print(output_file)

print("\n" + "=" * 70)
print("FEATURE ANALYSIS COMPLETE")
print("=" * 70)