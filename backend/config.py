"""
config.py — Central configuration for the Hybrid IDS.

All tuneable thresholds, model parameters, and application settings
are kept here so every other module imports a single source of truth.
"""

# ── Flask server ─────────────────────────────────────────────────────
HOST = "0.0.0.0"
PORT = 5000
DEBUG = True

# ── Signature-rule thresholds ────────────────────────────────────────
MAX_FAILED_LOGINS = 3          # login_attempts above this → HIGH alert
REQUEST_RATE_SPIKE = 50        # data_access_frequency above this → MEDIUM alert

# Resources that should never be accessed by non-admin roles
RESTRICTED_RESOURCES = [
    "admin_panel",
    "system_config",
    "audit_logs",
    "encryption_keys",
    "root_database",
]

# Roles allowed to touch restricted resources
PRIVILEGED_ROLES = ["admin", "security_officer"]

# ── ML / Anomaly-detection settings ─────────────────────────────────
# Features used by the IsolationForest model
ML_FEATURES = ["login_attempts", "session_duration", "data_access_frequency"]

# IsolationForest hyper-parameters
CONTAMINATION = 0.15           # expected fraction of anomalies
N_ESTIMATORS = 120             # number of trees
RANDOM_STATE = 42

# ── Dataset ──────────────────────────────────────────────────────────
DATASET_DIR = "dataset"
DATASET_FILE = "synthetic_healthcare.csv"
SYNTHETIC_ROWS = 400           # rows to generate when no dataset exists

# ── Simulator ────────────────────────────────────────────────────────
SIMULATION_BATCH_SIZE = 10     # logs generated per /simulate call

# ── Cryptography ─────────────────────────────────────────────────────
# Set True to expose raw AES ciphertext on /alerts (demo/proof mode).
# Set False (default) for normal operation — data decrypted transparently.
SHOW_ENCRYPTED = False

