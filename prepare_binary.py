import pandas as pd
from pathlib import Path

INPUT_FILE = Path("data/processed/ml_dataset.csv")
OUTPUT_FILE = Path("data/processed/binary_dataset.csv")

print("=" * 70)
print("BINARY IDS DATASET PREPARATION")
print("=" * 70)

print("\nLoading dataset...")

df = pd.read_csv(
    INPUT_FILE,
    low_memory=False
)

print(f"Original shape: {df.shape}")

# ---------------------------------------------------------
# Convert labels to binary
# ---------------------------------------------------------

df["Binary_Label"] = (
    df["Label"]
    .apply(lambda x: 0 if x == "BENIGN" else 1)
)

print("\nBinary label distribution:")

print(
    df["Binary_Label"]
    .value_counts()
    .rename(index={
        0: "BENIGN",
        1: "ATTACK"
    })
)

# ---------------------------------------------------------
# Remove original multiclass label
# ---------------------------------------------------------

df.drop(
    columns=["Label"],
    inplace=True
)

# ---------------------------------------------------------
# Shuffle
# ---------------------------------------------------------

df = df.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)

# ---------------------------------------------------------
# Save
# ---------------------------------------------------------

df.to_csv(
    OUTPUT_FILE,
    index=False
)

print(f"\nBinary dataset shape: {df.shape}")

print("\nSaved to:")
print(OUTPUT_FILE)

print("\n" + "=" * 70)
print("BINARY DATASET PREPARATION COMPLETE")
print("=" * 70)