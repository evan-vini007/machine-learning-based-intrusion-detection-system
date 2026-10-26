import pandas as pd
import joblib

from pathlib import Path


# =========================================================
# PROJECT PATHS
# =========================================================

PROJECT_ROOT = Path(__file__).resolve().parent.parent

DATA_DIR = PROJECT_ROOT / "data" / "processed"
MODEL_DIR = PROJECT_ROOT / "models"

BINARY_MODEL_FILE = MODEL_DIR / "binary_random_forest_ids.pkl"
MULTICLASS_MODEL_FILE = MODEL_DIR / "random_forest_ids.pkl"
ENCODER_FILE = DATA_DIR / "label_encoder.pkl"
TRAIN_FILE = DATA_DIR / "X_train.csv"


# =========================================================
# LOAD MODELS
# =========================================================

print("=" * 65)
print("ML-IDS MODEL ENGINE")
print("=" * 65)

print("\nLoading binary model...")
binary_model = joblib.load(BINARY_MODEL_FILE)

print("Loading multiclass model...")
multiclass_model = joblib.load(MULTICLASS_MODEL_FILE)

print("Loading label encoder...")
label_encoder = joblib.load(ENCODER_FILE)

print("Models loaded successfully.")


# =========================================================
# LOAD FEATURE NAMES
# =========================================================

feature_names = list(
    pd.read_csv(
        TRAIN_FILE,
        nrows=1
    ).columns
)

print(f"Features loaded: {len(feature_names)}")
print("=" * 65)


# =========================================================
# BINARY LABEL HANDLING
# =========================================================

def normalize_binary_prediction(prediction):
    """
    Converts binary model output into BENIGN / ATTACK.
    Supports both numeric and string labels.
    """

    # String output
    if isinstance(prediction, str):

        value = prediction.strip().upper()

        if value == "BENIGN":
            return "BENIGN"

        return "ATTACK"

    # Numeric output
    try:
        value = int(prediction)

        classes = getattr(binary_model, "classes_", None)

        if classes is not None:

            predicted_class = classes[value]

            if isinstance(predicted_class, str):
                if predicted_class.upper() == "BENIGN":
                    return "BENIGN"

        # Fallback
        if value == 0:
            return "BENIGN"

        return "ATTACK"

    except Exception:
        return "ATTACK"


# =========================================================
# RISK CALCULATION
# =========================================================

def calculate_risk(prediction, confidence):

    if prediction == "BENIGN":
        return "LOW"

    if confidence >= 0.90:
        return "CRITICAL"

    if confidence >= 0.70:
        return "HIGH"

    if confidence >= 0.50:
        return "MEDIUM"

    return "LOW"


# =========================================================
# PREDICT TRAFFIC
# =========================================================

def predict_traffic(features):

    """
    Two-stage ML IDS:

    Stage 1:
        BENIGN vs ATTACK

    Stage 2:
        Attack classification
    """

    # -----------------------------------------------------
    # Convert input to dataframe
    # -----------------------------------------------------

    input_df = pd.DataFrame([features])

    # Ensure all expected features exist
    for column in feature_names:

        if column not in input_df.columns:
            input_df[column] = 0

    # Remove unexpected fields
    input_df = input_df[feature_names]

    # Convert everything to numeric
    input_df = input_df.apply(
        pd.to_numeric,
        errors="coerce"
    ).fillna(0)

    # -----------------------------------------------------
    # STAGE 1
    # -----------------------------------------------------

    binary_raw_prediction = binary_model.predict(input_df)[0]

    binary_prediction = normalize_binary_prediction(
        binary_raw_prediction
    )

    binary_probabilities = binary_model.predict_proba(
        input_df
    )[0]

    binary_confidence = float(
        max(binary_probabilities)
    )

    # -----------------------------------------------------
    # BENIGN
    # -----------------------------------------------------

    if binary_prediction == "BENIGN":

        return {
            "prediction": "BENIGN",
            "attack_type": "None",
            "confidence": binary_confidence,
            "risk": "LOW",
            "status": "ALLOWED"
        }

    # -----------------------------------------------------
    # STAGE 2
    # -----------------------------------------------------

    multiclass_prediction = multiclass_model.predict(
        input_df
    )[0]

    multiclass_probabilities = (
        multiclass_model.predict_proba(input_df)[0]
    )

    attack_confidence = float(
        max(multiclass_probabilities)
    )

    # Decode attack class
    try:

        attack_type = label_encoder.inverse_transform(
            [multiclass_prediction]
        )[0]

    except Exception:

        attack_type = str(multiclass_prediction)

    risk = calculate_risk(
        "ATTACK",
        attack_confidence
    )

    return {
        "prediction": "ATTACK",
        "attack_type": attack_type,
        "confidence": attack_confidence,
        "risk": risk,
        "status": "BLOCKED"
    }


# =========================================================
# LOCAL TEST
# =========================================================

if __name__ == "__main__":

    print("\nTesting IDS with real CICIDS2017 sample...")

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
    print(f"Status       : {result['status']}")

    print("\n" + "=" * 60)
    