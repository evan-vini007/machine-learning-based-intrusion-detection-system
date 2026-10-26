"""Build the leakage-aware v2 train / validation / test splits.

Input : data/processed/cicids2017_cleaned.csv  (output of preprocessing.py)
Output: data/processed/splits_v2/{train,val,test,rare}.npz, demo_replay_samples.csv,
        results/evaluation/dataset_report.json

Methodology
-----------
1. Labels are normalised (the raw CSVs contain U+FFFD instead of a dash).
2. Exact duplicate flows (identical 78 features AND label) are removed globally,
   so the same flow can never appear on both sides of a split.
3. Every row is assigned to a split by a hash of its *feature values only*
   (bucket = feature_hash % 100). Rows with identical features but different
   labels therefore always land in the same split (group-aware), and because
   the hash is uniform the split is approximately stratified within each class.
       buckets  0-19 -> test       (20 %, natural class distribution)
       buckets 20-34 -> validation (15 %, natural class distribution)
       buckets 35-99 -> training   (65 %, large classes capped, see below)
4. Classes with < MIN_CLASS_ROWS rows (Infiltration, SQL injection, Heartbleed)
   are too small to learn or evaluate per class. They are excluded from training
   and kept in rare.npz to measure whether the binary attack detector still flags
   them as attacks (an "unseen attack" check).
5. Only the TRAINING split is capped per class (to bound training time). Test and
   validation keep the real benign/attack ratio, so false-positive rates are
   meaningful.

CICIDS2017 MachineLearningCSV files contain no flow IDs, IPs or timestamps, so a
host-grouped or chronological split is not possible; each attack type is also
recorded on a single day, so a day-based split would put entire classes outside
the training data. Duplicate removal + feature-hash grouping is the strongest
leakage control available for this data.
"""

import numpy as np
import pandas as pd

from training.common import (
    DATA_DIR, EVAL_DIR, LABEL_COLUMN, SPLIT_DIR, now_iso, row_hashes, save_json,
)

INPUT_FILE = DATA_DIR / "cicids2017_cleaned.csv"
MIN_CLASS_ROWS = 100
TRAIN_CAP = {"BENIGN": 300_000}
DEFAULT_TRAIN_CAP = 100_000
DEMO_PER_CLASS = 250
SEED = 42


def normalise_label(label: str) -> str:
    return " ".join(str(label).replace("�", "-").split())


def main():
    print("Reading cleaned dataset (float32) ...")
    header = list(pd.read_csv(INPUT_FILE, nrows=0).columns)
    features = [c for c in header if c != LABEL_COLUMN]
    dtypes = {c: np.float32 for c in features}
    parts = []
    for chunk in pd.read_csv(INPUT_FILE, dtype=dtypes, chunksize=250_000):
        parts.append(chunk)
    df = pd.concat(parts, ignore_index=True)
    del parts
    df[LABEL_COLUMN] = df[LABEL_COLUMN].map(normalise_label)
    n_raw = len(df)
    print(f"Rows: {n_raw:,}")

    # Values that only became inf after float32 conversion would break training.
    X_vals = df[features].to_numpy()
    finite = np.isfinite(X_vals).all(axis=1)
    df = df[finite].reset_index(drop=True)
    del X_vals

    feat_hash = row_hashes(df[features])
    label_codes, label_names = pd.factorize(df[LABEL_COLUMN])
    full_key = pd.Series(feat_hash) * 31 + label_codes  # features + label

    dup = full_key.duplicated().to_numpy()
    print(f"Exact duplicate rows removed: {dup.sum():,}")
    df = df[~dup].reset_index(drop=True)
    feat_hash = feat_hash[~dup]

    # Conflicting rows: same features, different labels
    conflict_mask = pd.Series(feat_hash).duplicated(keep=False).to_numpy()
    conflicts_by_label = df.loc[conflict_mask, LABEL_COLUMN].value_counts().to_dict()

    bucket = (feat_hash % np.uint64(100)).astype(np.int64)
    split = np.where(bucket < 20, "test", np.where(bucket < 35, "val", "train"))

    counts = df[LABEL_COLUMN].value_counts()
    rare_classes = sorted(counts[counts < MIN_CLASS_ROWS].index.tolist())
    main_classes = sorted(counts[counts >= MIN_CLASS_ROWS].index.tolist())
    is_rare = df[LABEL_COLUMN].isin(rare_classes).to_numpy()

    SPLIT_DIR.mkdir(parents=True, exist_ok=True)
    rng = np.random.default_rng(SEED)
    summary = {}

    def save(name, mask):
        part = df[mask]
        X = part[features].to_numpy(dtype=np.float32)
        y = part[LABEL_COLUMN].to_numpy().astype(str)
        np.savez(SPLIT_DIR / f"{name}.npz", X=X, y=y, features=np.array(features))
        summary[name] = {"rows": int(len(y)),
                         "class_counts": part[LABEL_COLUMN].value_counts().to_dict()}
        print(f"  {name}: {len(y):,} rows")
        return part

    print("Writing splits ...")
    test_part = save("test", (split == "test") & ~is_rare)
    save("val", (split == "val") & ~is_rare)
    save("rare", is_rare)

    # Training split with per-class caps (sampling happens only inside training data)
    train_idx = []
    for label in main_classes:
        idx = np.flatnonzero((split == "train") & (df[LABEL_COLUMN].to_numpy() == label))
        cap = TRAIN_CAP.get(label, DEFAULT_TRAIN_CAP)
        if len(idx) > cap:
            idx = rng.choice(idx, size=cap, replace=False)
        train_idx.append(idx)
    train_idx = np.sort(np.concatenate(train_idx))
    train_mask = np.zeros(len(df), bool)
    train_mask[train_idx] = True
    save("train", train_mask)
    uncapped_train = int(((split == "train") & ~is_rare).sum())

    # Demo replay samples: drawn ONLY from the held-out test split (+ rare attacks)
    demo_parts = []
    for label, grp in test_part.groupby(LABEL_COLUMN):
        demo_parts.append(grp.sample(n=min(len(grp), DEMO_PER_CLASS), random_state=SEED))
    demo_parts.append(df[is_rare])
    demo = pd.concat(demo_parts).sample(frac=1, random_state=SEED).reset_index(drop=True)
    demo.insert(0, "sample_id", np.arange(1, len(demo) + 1))
    demo.to_csv(SPLIT_DIR / "demo_replay_samples.csv", index=False)
    print(f"  demo_replay_samples.csv: {len(demo):,} rows")

    report = {
        "generated_at": now_iso(),
        "input_file": str(INPUT_FILE.relative_to(INPUT_FILE.parents[2])),
        "raw_rows": int(n_raw),
        "rows_dropped_non_finite_float32": int((~finite).sum()),
        "exact_duplicates_removed": int(dup.sum()),
        "rows_after_dedup": int(len(df)),
        "conflicting_label_rows": int(conflict_mask.sum()),
        "conflicting_rows_by_label": conflicts_by_label,
        "class_counts_after_dedup": counts.to_dict(),
        "main_classes": main_classes,
        "rare_classes_excluded_from_training": rare_classes,
        "train_rows_before_cap": uncapped_train,
        "train_caps": {"BENIGN": TRAIN_CAP["BENIGN"], "other": DEFAULT_TRAIN_CAP},
        "splits": summary,
        "split_method": "feature-hash buckets: 0-19 test, 20-34 validation, 35-99 train",
        "n_input_features": len(features),
        "input_features": features,
    }
    save_json(report, EVAL_DIR / "dataset_report.json")
    print("Done.")


if __name__ == "__main__":
    main()
