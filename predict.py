import pandas as pd
import joblib

from pathlib import Path

# ---------------------------------------------------------
# Paths
# ---------------------------------------------------------

DATA_DIR = Path("data/processed")
MODEL_DIR = Path("models")

BINARY_MODEL_FILE = MODEL_DIR / "binary_random_forest_ids.pkl"
MULTICLASS_MODEL_FILE = MODEL_DIR / "random_forest_ids.pkl"
ENCODER_FILE = DATA_DIR / "label_encoder.pkl"


# ---------------------------------------------------------
# Load models
# ---------------------------------------------------------

print("Loading IDS models...")

binary_model = joblib.load(BINARY_MODEL_FILE)
multiclass_model = joblib.load(MULTICLASS_MODEL_FILE)
label_encoder = joblib.load(ENCODER_FILE)

print("Models loaded successfully.")


# ---------------------------------------------------------
# Get expected feature names
# ---------------------------------------------------------

feature_names = list(
    pd.read_csv(
        DATA_DIR / "X_train.csv",
        nrows=1
    ).columns
)


# ---------------------------------------------------------
# Risk calculation
# ---------------------------------------------------------

def calculate_risk(prediction, confidence):

    if prediction == "BENIGN":
        return "LOW"

    if confidence >= 0.90:
        return "HIGH"

    if confidence >= 0.70:
        return "MEDIUM"

    return "LOW"


# ---------------------------------------------------------
# Main prediction function
# ---------------------------------------------------------

def predict_traffic(features):

    """
    Predict network traffic using the two-stage IDS.

    features:
        Dictionary containing the 78 network-flow features.
    """

    # Convert dictionary to DataFrame
    input_df = pd.DataFrame([features])

    # Ensure exact feature order
    input_df = input_df[feature_names]

    # -----------------------------------------------------
    # Stage 1: Binary classification
    # -----------------------------------------------------

    binary_prediction = binary_model.predict(input_df)[0]

    binary_probabilities = binary_model.predict_proba(input_df)[0]

    binary_confidence = max(binary_probabilities)

    # -----------------------------------------------------
    # BENIGN
    # -----------------------------------------------------

    if binary_prediction == 0:

        return {
            "prediction": "BENIGN",
            "attack_type": "None",
            "confidence": float(binary_confidence),
            "risk": "LOW"
        }

    # -----------------------------------------------------
    # ATTACK → Multiclass classification
    # -----------------------------------------------------

    multiclass_prediction = multiclass_model.predict(input_df)[0]

    multiclass_probabilities = (
        multiclass_model.predict_proba(input_df)[0]
    )

    attack_type = label_encoder.inverse_transform(
        [multiclass_prediction]
    )[0]

    attack_confidence = max(multiclass_probabilities)

    risk = calculate_risk(
        attack_type,
        attack_confidence
    )

    return {
        "prediction": "ATTACK",
        "attack_type": attack_type,
        "confidence": float(attack_confidence),
        "risk": risk
    }


# ---------------------------------------------------------
# Test with one real record
# ---------------------------------------------------------

if __name__ == "__main__":

    print("\nLoading a real test sample...")

    test_data = pd.read_csv(
        DATA_DIR / "X_test.csv",
        nrows=1
    )

    sample = test_data.iloc[0].to_dict()

    result = predict_traffic(sample)

    print("\n" + "=" * 60)
    print("IDS PREDICTION")
    print("=" * 60)

    print(f"\nPrediction   : {result['prediction']}")
    print(f"Attack Type  : {result['attack_type']}")
    print(f"Confidence   : {result['confidence'] * 100:.2f}%")
    print(f"Risk Level   : {result['risk']}")

    print("\n" + "=" * 60)