"""
rules.py — Signature-based rule engine for the Hybrid IDS.

Each rule inspects a single log dict and returns a tuple:
    (is_attack: bool, severity: str, reason: str)

The top-level `evaluate()` function runs every rule in priority order
and returns the first matching result, or a clean bill of health.
"""

from backend.config import (
    MAX_FAILED_LOGINS,
    REQUEST_RATE_SPIKE,
    RESTRICTED_RESOURCES,
    PRIVILEGED_ROLES,
)


# ── Individual rules ─────────────────────────────────────────────────

def _check_failed_logins(log: dict) -> tuple[bool, str, str]:
    """Flag excessive failed login attempts."""
    attempts = log.get("login_attempts", 0)
    if attempts > MAX_FAILED_LOGINS:
        return (
            True,
            "High",
            f"Excessive login attempts ({attempts}) exceed threshold ({MAX_FAILED_LOGINS}). "
            "Possible brute-force attack.",
        )
    return (False, "Low", "")


def _check_restricted_resource(log: dict) -> tuple[bool, str, str]:
    """Flag access to restricted resources by non-privileged roles."""
    resource = log.get("resource_accessed", "").lower()
    role = log.get("role", "").lower()

    if resource in RESTRICTED_RESOURCES and role not in PRIVILEGED_ROLES:
        return (
            True,
            "High",
            f"Unauthorized access to restricted resource '{resource}' by role '{role}'.",
        )
    return (False, "Low", "")


def _check_request_rate_spike(log: dict) -> tuple[bool, str, str]:
    """Flag abnormally high data-access frequency."""
    freq = log.get("data_access_frequency", 0)
    if freq > REQUEST_RATE_SPIKE:
        return (
            True,
            "Medium",
            f"Request-rate spike detected (frequency={freq}, threshold={REQUEST_RATE_SPIKE}). "
            "Possible data exfiltration.",
        )
    return (False, "Low", "")


# ── Ordered rule chain ───────────────────────────────────────────────
_RULES = [
    _check_failed_logins,
    _check_restricted_resource,
    _check_request_rate_spike,
]


def evaluate(log: dict) -> tuple[bool, str, str]:
    """
    Run every signature rule against *log*.

    Returns the FIRST rule that fires (highest-priority first).
    If no rule fires, returns (False, "Low", "No signature match.").
    """
    for rule_fn in _RULES:
        is_attack, severity, reason = rule_fn(log)
        if is_attack:
            return (is_attack, severity, reason)
    return (False, "Low", "No signature match.")
