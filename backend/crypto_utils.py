"""
crypto_utils.py — AES Symmetric Encryption layer for Healthcare IDS.

Uses Python's `cryptography` library (Fernet) which implements:
  • AES-128-CBC with PKCS7 padding  (encryption)
  • HMAC-SHA256                      (authentication tag)
  • Base64-URL-safe encoding         (safe transport / storage)

This simulates "Data-at-Rest" encryption — a hard requirement under
HIPAA for any system that stores PHI (Protected Health Information).

Public API
----------
  generate_key()            → creates + saves key to KEY_FILE
  load_key()                → loads key from KEY_FILE (auto-generates if missing)
  encrypt_data(data: dict)  → JSON-serialises then encrypts; returns str token
  decrypt_data(token: str)  → decrypts + JSON-deserialises; returns dict
"""

import json
import os

from cryptography.fernet import Fernet

# ── Key storage path ─────────────────────────────────────────────────
# Stored one level above backend/ so it lives at project root.
_BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY_FILE = os.path.join(_BASE_DIR, "ids_secret.key")

# ── Key management ───────────────────────────────────────────────────

def generate_key() -> bytes:
    """
    Generate a brand-new Fernet key and persist it to KEY_FILE.

    Fernet keys are 32 random bytes encoded as URL-safe Base64 (44 chars).
    Call this ONCE to bootstrap; subsequent runs should call load_key().

    Returns the raw key bytes.
    """
    key = Fernet.generate_key()
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    print(f"[crypto] New AES key generated → {KEY_FILE}")
    return key


def load_key() -> bytes:
    """
    Load the AES key from KEY_FILE.

    If the key file does not exist, generate_key() is called first so
    the system is always self-bootstrapping — no manual setup required.

    Returns the raw key bytes.
    """
    if not os.path.exists(KEY_FILE):
        print("[crypto] Key file not found — generating a new one.")
        return generate_key()

    with open(KEY_FILE, "rb") as f:
        key = f.read().strip()

    print(f"[crypto] AES key loaded from → {KEY_FILE}")
    return key


# ── Module-level Fernet instance (loaded once on import) ─────────────
_fernet = Fernet(load_key())


# ── Encryption / Decryption ──────────────────────────────────────────

def encrypt_data(data: dict) -> str:
    """
    Encrypt a Python dict.

    Steps:
      1. JSON-serialise the dict to a UTF-8 byte string.
      2. Encrypt with Fernet (AES-128-CBC + HMAC-SHA256).
      3. Return the result as a plain str (URL-safe Base64 token).

    The returned token is opaque ciphertext — safe to store in memory,
    a database, or a log file without exposing PHI.

    Example output (each run differs due to random IV):
      'gAAAAABm...VjGQ=='
    """
    plaintext_bytes = json.dumps(data).encode("utf-8")
    cipher_token = _fernet.encrypt(plaintext_bytes)          # returns bytes
    return cipher_token.decode("utf-8")                      # store as str


def decrypt_data(token: str) -> dict:
    """
    Decrypt a token previously produced by encrypt_data().

    Steps:
      1. Decode the str token back to bytes.
      2. Fernet decrypts + verifies the HMAC integrity tag.
         (Raises cryptography.fernet.InvalidToken if tampered.)
      3. JSON-deserialise back to a Python dict.

    Raises
    ------
    cryptography.fernet.InvalidToken
        If the token has been tampered with or the wrong key is used.
    json.JSONDecodeError
        If the decrypted payload is not valid JSON (should never happen).
    """
    plaintext_bytes = _fernet.decrypt(token.encode("utf-8"))
    return json.loads(plaintext_bytes.decode("utf-8"))
