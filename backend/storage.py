"""
storage.py — Thread-safe in-memory storage for alerts and logs.

CRYPTO INTEGRATION (AES / Fernet):
  Every alert dict is encrypted via crypto_utils.encrypt_data() BEFORE
  being appended to _alerts.  The raw ciphertext string (opaque Base64)
  is what lives in memory — never plaintext PHI.

  On retrieval, crypto_utils.decrypt_data() restores the original dict
  so the API/frontend always receive human-readable JSON.

  Toggle SHOW_ENCRYPTED = True (in config.py) to return raw ciphertext
  instead of decrypted data — useful for live demos and coursework
  proof-of-encryption.

Uses a threading lock so the Flask dev-server stays safe under
concurrent requests.
"""

import threading
from datetime import datetime, timezone

from backend.crypto_utils import encrypt_data, decrypt_data
from backend.config import SHOW_ENCRYPTED


class AlertStore:
    """
    In-memory store for IDS alerts with AES-at-rest encryption.

    Internal layout of self._alerts:
        [
            {
                "id":        int,          # monotonic counter
                "ts":        str,          # ISO-8601 UTC timestamp
                "encrypted": str,          # Fernet ciphertext of the full alert dict
            },
            ...
        ]

    External callers always receive the decrypted original dicts (unless
    SHOW_ENCRYPTED is True, in which case they receive the wrapper with
    the raw ciphertext for demonstration purposes).
    """

    def __init__(self):
        self._alerts: list[dict] = []   # stores { id, ts, encrypted }
        self._lock = threading.Lock()

    # ── public API ───────────────────────────────────────────────────

    def add(self, alert: dict) -> dict:
        """
        Encrypt and persist an alert.

        Steps
        -----
        1. Assigns id / ts metadata to the alert.
        2. Encrypts the ENTIRE alert dict → opaque ciphertext string.
        3. Stores { id, ts, encrypted } — plaintext never touches disk/memory.
        4. Returns the original plaintext alert (so the API response is readable).
        """
        with self._lock:
            alert_id = len(self._alerts) + 1
            ts       = datetime.now(timezone.utc).isoformat()

            # Stamp the metadata on the plaintext copy first
            alert["id"] = alert_id
            alert["ts"] = ts

            # ── ENCRYPT ──────────────────────────────────────────────
            ciphertext = encrypt_data(alert)

            # Store only the wrapper — no plaintext in memory
            self._alerts.append({
                "id":        alert_id,
                "ts":        ts,
                "encrypted": ciphertext,
            })

            return alert   # return plaintext for immediate API response

    def get_all(self) -> list[dict]:
        """
        Return every stored alert, newest first.

        If SHOW_ENCRYPTED is True → returns the raw wrapper including
        the opaque ciphertext (for demo/proof purposes).
        If SHOW_ENCRYPTED is False → decrypts each entry transparently.
        """
        with self._lock:
            entries = list(reversed(self._alerts))

        if SHOW_ENCRYPTED:
            # Expose raw ciphertext so evaluators can see encryption is real
            return entries

        # Transparently decrypt before handing to the frontend
        results = []
        for entry in entries:
            try:
                decrypted = decrypt_data(entry["encrypted"])
                results.append(decrypted)
            except Exception as exc:
                # If decryption fails (tampered token, wrong key), surface error
                results.append({
                    "id":    entry["id"],
                    "ts":    entry["ts"],
                    "error": f"Decryption failed: {exc}",
                })
        return results

    def get_attacks_only(self) -> list[dict]:
        """Return only alerts whose status is 'Attack' (decrypted)."""
        return [a for a in self.get_all() if a.get("status") == "Attack"]

    def get_raw_encrypted(self) -> list[dict]:
        """
        Return the raw wrapper dicts including the opaque ciphertext.
        Used by GET /alerts/raw to demonstrate that at-rest data
        is actually encrypted and unreadable without the key.
        """
        with self._lock:
            return list(reversed(self._alerts))

    def clear(self) -> None:
        """Wipe all stored (encrypted) alerts."""
        with self._lock:
            self._alerts.clear()

    def count(self) -> int:
        with self._lock:
            return len(self._alerts)


# ── Module-level singleton so every import shares the same store ─────
alert_store = AlertStore()
