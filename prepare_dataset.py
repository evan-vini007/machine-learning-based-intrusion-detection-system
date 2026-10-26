import pandas as pd
from pathlib import Path

INPUT_FILE = Path("data/processed/cicids2017_cleaned.csv")
OUTPUT_FILE = Path("data/processed/ml_dataset.csv")

# Maximum samples retained from large classes
MAX_SAMPLES_PER_CLASS = 100000

print("=" * 70)
print("ML DATASET PREPARATION")
print("=" * 70)

print("\nLoading label column...")

labels = pd.read_csv(
    INPUT_FILE,
    usecols=["Label"]
)

print(f"Total records: {len(labels):,}")

print("\nOriginal class distribution:")
print(labels["Label"].value_counts())

# Classes with enough samples for meaningful train/test evaluation
MIN_SAMPLES = 100

valid_classes = (
    labels["Label"]
    .value_counts()
)

valid_classes = valid_classes[
    valid_classes >= MIN_SAMPLES
].index.tolist()

print("\nClasses selected for ML:")
for label in valid_classes:
    print(f"  {label}")

print("\nClasses excluded because they have fewer than 100 samples:")
excluded = [
    label for label in labels["Label"].unique()
    if label not in valid_classes
]

for label in excluded:
    count = (labels["Label"] == label).sum()
    print(f"  {label}: {count}")

# We now read the full dataset.
print("\nLoading selected records...")

chunks = []

for chunk in pd.read_csv(
    INPUT_FILE,
    chunksize=100000,
    low_memory=False
):
    selected = chunk[chunk["Label"].isin(valid_classes)]

    if not selected.empty:
        chunks.append(selected)

df = pd.concat(chunks, ignore_index=True)

del chunks

print(f"\nSelected dataset shape: {df.shape}")

# ---------------------------------------------------------
# Balance large classes
# ---------------------------------------------------------

print("\nBalancing classes...")

balanced_parts = []

for label in valid_classes:

    class_df = df[df["Label"] == label]

    if len(class_df) > MAX_SAMPLES_PER_CLASS:
        class_df = class_df.sample(
            n=MAX_SAMPLES_PER_CLASS,
            random_state=42
        )

    balanced_parts.append(class_df)

balanced_df = pd.concat(
    balanced_parts,
    ignore_index=True
)

# Shuffle
balanced_df = balanced_df.sample(
    frac=1,
    random_state=42
).reset_index(drop=True)

print("\nFinal class distribution:")
print(balanced_df["Label"].value_counts())

print(f"\nFinal dataset shape: {balanced_df.shape}")

# ---------------------------------------------------------
# Save
# ---------------------------------------------------------

balanced_df.to_csv(
    OUTPUT_FILE,
    index=False
)

print("\nSaved ML dataset to:")
print(OUTPUT_FILE)

print("\n" + "=" * 70)
print("ML DATASET PREPARATION COMPLETE")
print("=" * 70)