import pandas as pd
import numpy as np
from pathlib import Path

RAW_DIR = Path("data/raw")
PROCESSED_DIR = Path("data/processed")

PROCESSED_DIR.mkdir(parents=True, exist_ok=True)

OUTPUT_FILE = PROCESSED_DIR / "cicids2017_cleaned.csv"

print("=" * 70)
print("CICIDS2017 LOW-MEMORY PREPROCESSING")
print("=" * 70)

csv_files = sorted(RAW_DIR.glob("*.csv"))

if not csv_files:
    raise FileNotFoundError("No CSV files found in data/raw")

print(f"\nFound {len(csv_files)} CSV files.")

# Remove an old output file if it exists
if OUTPUT_FILE.exists():
    OUTPUT_FILE.unlink()
    print("Removed previous processed file.")

first_file = True
total_rows = 0
total_removed = 0

for file in csv_files:

    print("\n" + "-" * 70)
    print(f"Processing: {file.name}")

    # Read ONE file at a time
    df = pd.read_csv(file, low_memory=False)

    print(f"Original shape: {df.shape}")

    # ---------------------------------------------------------
    # 1. Clean column names
    # ---------------------------------------------------------
    df.columns = df.columns.str.strip()

    # ---------------------------------------------------------
    # 2. Check Label column
    # ---------------------------------------------------------
    if "Label" not in df.columns:
        raise ValueError(f"'Label' column not found in {file.name}")

    # ---------------------------------------------------------
    # 3. Convert numeric columns
    # ---------------------------------------------------------
    feature_columns = [col for col in df.columns if col != "Label"]

    for col in feature_columns:
        df[col] = pd.to_numeric(df[col], errors="coerce")

    # ---------------------------------------------------------
    # 4. Replace infinite values
    # ---------------------------------------------------------
    df.replace([np.inf, -np.inf], np.nan, inplace=True)

    # ---------------------------------------------------------
    # 5. Remove invalid rows
    # ---------------------------------------------------------
    before = len(df)

    df.dropna(inplace=True)

    removed = before - len(df)

    total_removed += removed

    print(f"Invalid rows removed: {removed}")

    # ---------------------------------------------------------
    # 6. Clean labels
    # ---------------------------------------------------------
    df["Label"] = df["Label"].astype(str).str.strip()

    print("\nLabels:")
    print(df["Label"].value_counts())

    # ---------------------------------------------------------
    # 7. Append to processed CSV
    # ---------------------------------------------------------
    df.to_csv(
        OUTPUT_FILE,
        mode="w" if first_file else "a",
        header=first_file,
        index=False
    )

    first_file = False

    total_rows += len(df)

    print(f"Cleaned shape: {df.shape}")
    print(f"Processed rows so far: {total_rows}")

    # Free memory before next file
    del df


print("\n" + "=" * 70)
print("PREPROCESSING COMPLETE")
print("=" * 70)

print(f"\nTotal processed rows: {total_rows}")
print(f"Total invalid rows removed: {total_removed}")

print(f"\nProcessed dataset saved to:")
print(OUTPUT_FILE)

print("\n" + "=" * 70)