"""
simulator.py — Generates realistic healthcare-activity logs for testing.

Each call to `generate_logs()` returns a batch of dicts that look like
real EHR/hospital network traffic.  A fraction of the logs are
deliberately *suspicious* so the IDS has something to catch.
"""

import random
import string
from backend.config import SIMULATION_BATCH_SIZE, RESTRICTED_RESOURCES


# ── Pools of realistic values ────────────────────────────────────────

_ROLES = ["doctor", "nurse", "admin", "lab_technician", "receptionist", "pharmacist"]

_NORMAL_RESOURCES = [
    "patient_records",
    "lab_results",
    "prescription_system",
    "appointment_scheduler",
    "billing_portal",
    "imaging_viewer",
    "pharmacy_inventory",
    "discharge_summaries",
]

_ALL_RESOURCES = _NORMAL_RESOURCES + RESTRICTED_RESOURCES


def _random_user_id() -> str:
    """Return a user ID like 'U7A3'."""
    return "U" + "".join(random.choices(string.ascii_uppercase + string.digits, k=3))


# ── Log generators ───────────────────────────────────────────────────

def _normal_log() -> dict:
    """Generate a benign healthcare log entry."""
    return {
        "user_id":              _random_user_id(),
        "role":                 random.choice(_ROLES),
        "login_attempts":       random.randint(0, 2),
        "session_duration":     random.randint(10, 120),
        "data_access_frequency": random.randint(1, 25),
        "resource_accessed":    random.choice(_NORMAL_RESOURCES),
    }


def _suspicious_log() -> dict:
    """
    Generate a log that is likely to trigger either a rule or the
    anomaly detector.  Randomly picks one of three attack patterns.
    """
    attack_type = random.choice(["brute_force", "restricted", "exfiltration", "ml_anomaly"])

    if attack_type == "brute_force":
        return {
            "user_id":              _random_user_id(),
            "role":                 random.choice(_ROLES),
            "login_attempts":       random.randint(5, 20),
            "session_duration":     random.randint(1, 15),
            "data_access_frequency": random.randint(1, 10),
            "resource_accessed":    random.choice(_NORMAL_RESOURCES),
        }

    if attack_type == "restricted":
        # Non-privileged role touching a restricted resource
        return {
            "user_id":              _random_user_id(),
            "role":                 random.choice(["nurse", "receptionist", "lab_technician"]),
            "login_attempts":       random.randint(0, 2),
            "session_duration":     random.randint(5, 60),
            "data_access_frequency": random.randint(10, 40),
            "resource_accessed":    random.choice(RESTRICTED_RESOURCES),
        }

    if attack_type == "exfiltration":
        # abnormally high data-access frequency (triggers signature rule: REQUEST_RATE_SPIKE)
        return {
            "user_id":              _random_user_id(),
            "role":                 random.choice(_ROLES),
            "login_attempts":       random.randint(0, 3),
            "session_duration":     random.randint(200, 600),
            "data_access_frequency": random.randint(55, 150),
            "resource_accessed":    random.choice(_NORMAL_RESOURCES),
        }
        
    # --- ML Anomaly ---
    # High session duration + borderline high frequency. 
    # Bypasses signature rules (attempts <= 3, freq <= 50, normal resource)
    # but isolation forest WILL flag this due to strange combinations.
    return {
        "user_id":              _random_user_id(),
        "role":                 random.choice(_ROLES),
        "login_attempts":       random.randint(0, 2),
        "session_duration":     random.randint(400, 900),
        "data_access_frequency": random.randint(35, 49),
        "resource_accessed":    random.choice(_NORMAL_RESOURCES),
    }




# ── Public API ───────────────────────────────────────────────────────

def generate_logs(n: int = SIMULATION_BATCH_SIZE) -> list[dict]:
    """
    Return *n* logs.  Roughly 30 % will be suspicious so the dashboard
    always has something interesting to show.
    """
    logs = []
    for _ in range(n):
        if random.random() < 0.30:
            logs.append(_suspicious_log())
        else:
            logs.append(_normal_log())
    return logs
