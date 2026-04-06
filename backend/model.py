"""
model.py — Anomaly-detection model (IsolationForest) for the Hybrid IDS.

Lifecycle
---------
1.  On import the module checks for an existing dataset in `dataset/`.
2.  If none exists it generates a synthetic one (see `_generate_dataset`).
3.  The IsolationForest is trained on the numeric feature columns defined
    in config.ML_FEATURES.
4.  `predict(log)` returns a dict:
        {"label": "Normal"|"Anomaly", "score": float}
    where *score* is the raw decision_function value (more negative → more
    anomalous).
"""

import os
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from backend.config import (
    ML_FEATURES,
    CONTAMINATION,
    N_ESTIMATORS,
    RANDOM_STATE,
    DATASET_DIR,
    DATASET_FILE,
    SYNTHETIC_ROWS,
)


# ── Dataset helpers ──────────────────────────────────────────────────

def _dataset_path() -> str:
    """Return the absolute path to the dataset CSV."""
    # Resolve relative to the project root (one level above backend/)
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, DATASET_DIR, DATASET_FILE)


def _generate_dataset(path: str) -> pd.DataFrame:
    """
    Create a synthetic healthcare-activity dataset.

    ~85 % of rows model *normal* behaviour; the remainder are injected
    anomalies (high login attempts, extreme session lengths, etc.).
    """
    rng = np.random.RandomState(RANDOM_STATE)
    n_normal = int(SYNTHETIC_ROWS * 0.85)
    n_anomaly = SYNTHETIC_ROWS - n_normal

    # --- Normal traffic ------------------------------------------------
    normal = pd.DataFrame({
        "login_attempts":       rng.randint(0, 3, size=n_normal),
        "session_duration":     rng.normal(loc=60, scale=20, size=n_normal).clip(5),
        "data_access_frequency": rng.randint(1, 30, size=n_normal),
    })

    # --- Anomalous traffic ---------------------------------------------
    anomaly = pd.DataFrame({
        "login_attempts":       rng.randint(5, 20, size=n_anomaly),
        "session_duration":     rng.normal(loc=300, scale=80, size=n_anomaly).clip(5),
        "data_access_frequency": rng.randint(60, 150, size=n_anomaly),
    })

    df = pd.concat([normal, anomaly], ignore_index=True).sample(frac=1, random_state=RANDOM_STATE)

    os.makedirs(os.path.dirname(path), exist_ok=True)
    df.to_csv(path, index=False)
    print(f"[model] Synthetic dataset saved → {path}  ({len(df)} rows)")
    return df


def _load_dataset() -> pd.DataFrame:
    """Load the dataset from disk, generating it first if needed."""
    path = _dataset_path()

    # Also check for NSL-KDD (user may supply it)
    nsl_path = os.path.join(os.path.dirname(path), "nsl_kdd.csv")
    if os.path.exists(nsl_path):
        print(f"[model] Loading NSL-KDD dataset → {nsl_path}")
        df = pd.read_csv(nsl_path)
        # NSL-KDD may have different column names; map if possible
        col_map = {}
        for feat in ML_FEATURES:
            if feat not in df.columns:
                # Try to find a reasonable match (fallback: drop feature)
                pass
        if all(f in df.columns for f in ML_FEATURES):
            return df[ML_FEATURES]
        print("[model] NSL-KDD columns do not match ML_FEATURES; falling back to synthetic data.")

    if os.path.exists(path):
        print(f"[model] Loading existing dataset → {path}")
        return pd.read_csv(path)

    return _generate_dataset(path)


# ── Model training ───────────────────────────────────────────────────

class AnomalyDetector:
    """Wraps an IsolationForest with fit → predict workflow."""

    def __init__(self):
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=N_ESTIMATORS,
            contamination=CONTAMINATION,
            random_state=RANDOM_STATE,
        )
        self._trained = False

    def train(self) -> None:
        """Load data, scale features, fit the IsolationForest."""
        df = _load_dataset()
        X = df[ML_FEATURES].values.astype(float)
        X_scaled = self.scaler.fit_transform(X)
        self.model.fit(X_scaled)
        self._trained = True
        print(f"[model] IsolationForest trained on {len(X)} samples.")

    def predict(self, log: dict) -> dict:
        """
        Classify a single log entry.

        Returns
        -------
        {"label": "Normal" | "Anomaly", "score": float}
        """
        if not self._trained:
            raise RuntimeError("Model has not been trained yet. Call train() first.")

        # Build feature vector in the correct order
        x = np.array([[float(log.get(f, 0)) for f in ML_FEATURES]])
        x_scaled = self.scaler.transform(x)

        pred = self.model.predict(x_scaled)[0]        # 1 = normal, -1 = anomaly
        score = self.model.decision_function(x_scaled)[0]

        return {
            "label": "Normal" if pred == 1 else "Anomaly",
            "score": round(float(score), 4),
        }


# ── Module-level singleton (trained on first import) ─────────────────
detector = AnomalyDetector()
detector.train()
