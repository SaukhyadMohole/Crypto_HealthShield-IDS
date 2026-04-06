"""
app.py — Flask REST API for the Hybrid Intrusion Detection System.

Endpoints
---------
POST /analyze   – Analyse a single log entry (hybrid signature + ML).
GET  /simulate  – Generate a batch of simulated healthcare logs.
GET  /alerts    – Retrieve all stored alerts.
GET  /          – Serve the frontend dashboard.
"""

import os
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS

from backend.config import HOST, PORT, DEBUG
from backend.rules import evaluate as rule_evaluate
from backend.model import detector
from backend.simulator import generate_logs
from backend.storage import alert_store
from backend.crypto_utils import encrypt_data, decrypt_data, KEY_FILE

# ── App factory ──────────────────────────────────────────────────────

app = Flask(
    __name__,
    static_folder=os.path.join(os.path.dirname(os.path.dirname(__file__)), "frontend"),
)
CORS(app)   # allow cross-origin calls during development


# ── Serve frontend ───────────────────────────────────────────────────

@app.route("/")
def index():
    """Serve the main dashboard page."""
    return send_from_directory(app.static_folder, "index.html")


@app.route("/<path:filename>")
def static_files(filename):
    """Serve any static asset (CSS, JS, images)."""
    return send_from_directory(app.static_folder, filename)


# ── API endpoints ────────────────────────────────────────────────────

@app.route("/analyze", methods=["POST"])
def analyze():
    """
    Hybrid analysis: run signature rules first, then ML anomaly detection.

    Request body (JSON):
        {
          "user_id": "U123",
          "role": "doctor",
          "login_attempts": 3,
          "session_duration": 120,
          "data_access_frequency": 25,
          "resource_accessed": "patient_records"
        }

    Response (JSON):
        {
          "status": "Normal" | "Attack",
          "type": "Signature" | "Anomaly" | "None",
          "severity": "Low" | "Medium" | "High",
          "reason": "...",
          "ml_score": float,
          "input": { ... original log ... }
        }
    """
    log = request.get_json(force=True, silent=True)
    if not log:
        return jsonify({"error": "Invalid or missing JSON body."}), 400

    # --- Step 1: Signature rules --------------------------------------
    sig_attack, sig_severity, sig_reason = rule_evaluate(log)

    if sig_attack:
        result = {
            "status": "Attack",
            "type": "Signature",
            "severity": sig_severity,
            "reason": sig_reason,
            "ml_score": None,
            "input": log,
        }
        alert_store.add(dict(result))   # persist a copy
        return jsonify(result)

    # --- Step 2: ML anomaly detection ---------------------------------
    ml_result = detector.predict(log)

    if ml_result["label"] == "Anomaly":
        result = {
            "status": "Attack",
            "type": "Anomaly",
            "severity": "Medium",
            "reason": (
                f"ML model flagged anomalous behaviour "
                f"(score={ml_result['score']}). "
                f"Unusual combination of login_attempts={log.get('login_attempts')}, "
                f"session_duration={log.get('session_duration')}, "
                f"data_access_frequency={log.get('data_access_frequency')}."
            ),
            "ml_score": ml_result["score"],
            "input": log,
        }
        alert_store.add(dict(result))
        return jsonify(result)

    # --- Step 3: Normal -----------------------------------------------
    result = {
        "status": "Normal",
        "type": "None",
        "severity": "Low",
        "reason": "No threats detected.",
        "ml_score": ml_result["score"],
        "input": log,
    }
    # Store normal entries too (useful for the dashboard log table)
    alert_store.add(dict(result))
    return jsonify(result)


@app.route("/simulate", methods=["GET"])
def simulate():
    """Generate and return a batch of simulated healthcare logs."""
    logs = generate_logs()
    return jsonify(logs)


@app.route("/alerts", methods=["GET"])
def alerts():
    """Return all stored alerts (newest first)."""
    return jsonify(alert_store.get_all())


@app.route("/alerts/clear", methods=["POST"])
def clear_alerts():
    """Clear all stored alerts."""
    alert_store.clear()
    return jsonify({"message": "All alerts cleared."})


@app.route("/alerts/raw", methods=["GET"])
def alerts_raw():
    """
    DEMO ENDPOINT — Returns the raw AES-encrypted ciphertext for every
    stored alert.  This proves to evaluators that data is actually stored
    in encrypted form and is unreadable without the key.

    Example response item:
        {
          "id": 1,
          "ts": "2026-04-06T13:41:00+00:00",
          "encrypted": "gAAAAABm...VjGQ=="
        }
    """
    return jsonify(alert_store.get_raw_encrypted())


@app.route("/crypto/info", methods=["GET"])
def crypto_info():
    """Return metadata about the active encryption configuration."""
    return jsonify({
        "algorithm":   "AES-128-CBC",
        "mode":        "Fernet (AES-CBC + HMAC-SHA256)",
        "key_file":    KEY_FILE,
        "status":      "Active — all alerts encrypted at rest",
        "use_case":    "HIPAA-compliant Data-at-Rest encryption for PHI",
    })


# ── Entry point ──────────────────────────────────────────────────────

if __name__ == "__main__":
    print("=" * 60)
    print("  Hybrid IDS — Healthcare Data Protection")
    print(f"  Dashboard      → http://localhost:{PORT}")
    print(f"  Crypto Info    → http://localhost:{PORT}/crypto/info")
    print(f"  Raw Ciphertext → http://localhost:{PORT}/alerts/raw")
    print("=" * 60)
    app.run(host=HOST, port=PORT, debug=DEBUG)
