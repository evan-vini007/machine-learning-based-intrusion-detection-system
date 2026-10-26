"""Dataset-replay samples for demonstrations and testing.

The samples come exclusively from the held-out TEST split built by
training/build_dataset.py (plus the rare attack classes that were never used
for training), so replaying them never shows the model a flow it was trained on.
This is an offline evaluation mode, not live network monitoring.
"""

import random
import threading

import pandas as pd

LABEL = "Label"


class SampleStore:
    def __init__(self, path):
        self.path = path
        self._df = None
        self._lock = threading.Lock()
        self.error = None

    def _load(self):
        with self._lock:
            if self._df is None:
                if not self.path.exists():
                    self.error = f"Replay sample file not found ({self.path.name})"
                    raise FileNotFoundError(self.error)
                df = pd.read_csv(self.path)
                df[LABEL] = df[LABEL].astype(str)
                self._df = df.set_index("sample_id", drop=False)
        return self._df

    @property
    def available(self):
        try:
            self._load()
            return True
        except (OSError, ValueError):
            return False

    def labels(self):
        df = self._load()
        return df[LABEL].value_counts().sort_index().to_dict()

    def pick(self, label=None, sample_id=None, rng=random):
        """Return (sample_id, true_label, features_dict)."""
        df = self._load()
        if sample_id is not None:
            if sample_id not in df.index:
                raise KeyError(f"Sample {sample_id} does not exist")
            row = df.loc[sample_id]
        else:
            pool = df if not label else df[df[LABEL] == label]
            if pool.empty:
                raise KeyError(f"No replay samples for label '{label}'")
            row = pool.iloc[rng.randrange(len(pool))]
        features = {k: float(v) for k, v in row.items() if k not in (LABEL, "sample_id")}
        return int(row["sample_id"]), str(row[LABEL]), features
