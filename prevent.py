"""
Intelligent Prevention Engine (SIMULATED POLICY ONLY).

Selects a proportionate response based on predicted class and confidence:

* Normal                       -> Logged (no alert)
* Attack, confidence >= block  -> Blocked   / HIGH
* Attack, confidence >= limit  -> Rate-limited / MEDIUM
* Attack, confidence <  limit  -> Logged    / LOW

"Blocked" and "Rate-limited" are database decisions in this dataset replay
application. They do not modify an operating-system firewall or network device.

Thresholds may be configured with environment variables:

    AI_IDPS_BLOCK_THRESHOLD   default 0.90
    AI_IDPS_LIMIT_THRESHOLD   default 0.60
"""

import math
import os
from datetime import datetime

DEFAULT_BLOCK_THRESHOLD = 0.90
DEFAULT_LIMIT_THRESHOLD = 0.60


def _env_threshold(name, default):
    raw = os.environ.get(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        return default
    return value if math.isfinite(value) and 0.0 <= value <= 1.0 else default


def _validated_threshold(value, name):
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a number between 0 and 1") from exc
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise ValueError(f"{name} must be between 0 and 1")
    return number


def _validated_confidence(value):
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError("confidence must be a number between 0 and 1") from exc
    if not math.isfinite(number) or not 0.0 <= number <= 1.0:
        raise ValueError("confidence must be between 0 and 1")
    return number


_DEFAULT_BLOCK = _env_threshold("AI_IDPS_BLOCK_THRESHOLD", DEFAULT_BLOCK_THRESHOLD)
_DEFAULT_LIMIT = _env_threshold("AI_IDPS_LIMIT_THRESHOLD", DEFAULT_LIMIT_THRESHOLD)
if _DEFAULT_LIMIT > _DEFAULT_BLOCK:
    _DEFAULT_LIMIT = min(_DEFAULT_LIMIT, _DEFAULT_BLOCK)

_settings = {
    "block_threshold": _DEFAULT_BLOCK,
    "limit_threshold": _DEFAULT_LIMIT,
}


def get_thresholds():
    """Return a copy of the current prevention thresholds."""
    return dict(_settings)


def set_thresholds(block_threshold=None, limit_threshold=None):
    """
    Validate and apply new thresholds.

    Raises ValueError for non-numeric values, values outside [0, 1], or a
    rate-limit threshold greater than the block threshold.
    """
    block = (
        _settings["block_threshold"]
        if block_threshold is None
        else _validated_threshold(block_threshold, "block_threshold")
    )
    limit = (
        _settings["limit_threshold"]
        if limit_threshold is None
        else _validated_threshold(limit_threshold, "limit_threshold")
    )
    block = _validated_threshold(block, "block_threshold")
    limit = _validated_threshold(limit, "limit_threshold")
    if limit > block:
        raise ValueError("limit_threshold cannot be greater than block_threshold")

    _settings["block_threshold"] = block
    _settings["limit_threshold"] = limit
    return dict(_settings)


def decide(label, confidence, block_threshold=None, limit_threshold=None):
    """Determine (action, severity) for one prediction."""
    confidence = _validated_confidence(confidence)

    if str(label) == "Normal":
        return "Logged", "LOW"

    if block_threshold is None and limit_threshold is None:
        block = _settings["block_threshold"]
        limit = _settings["limit_threshold"]
    else:
        block = (
            _settings["block_threshold"]
            if block_threshold is None
            else _validated_threshold(block_threshold, "block_threshold")
        )
        limit = (
            _settings["limit_threshold"]
            if limit_threshold is None
            else _validated_threshold(limit_threshold, "limit_threshold")
        )
        if limit > block:
            raise ValueError("limit_threshold cannot be greater than block_threshold")

    if confidence >= block:
        return "Blocked", "HIGH"
    if confidence >= limit:
        return "Rate-limited", "MEDIUM"
    return "Logged", "LOW"


def apply_action(
    db,
    log_id,
    src_ip,
    label,
    confidence,
    block_threshold=None,
    limit_threshold=None,
    timestamp=None,
):
    """
    Apply the prevention policy, record alerts/blocked IPs, and return
    (action, severity). Caller is responsible for committing the transaction.
    """
    action, severity = decide(label, confidence, block_threshold, limit_threshold)
    confidence = _validated_confidence(confidence)
    now = timestamp or datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    block_id = None
    if str(label) != "Normal":
        if action == "Blocked":
            existing = db.execute(
                "SELECT block_id FROM blocked_ips WHERE ip_address = ? AND status = 'Blocked'",
                (src_ip,),
            ).fetchone()
            if existing:
                block_id = existing["block_id"]
            else:
                cur = db.execute(
                    """
                    INSERT INTO blocked_ips (ip_address, reason, blocked_at, status)
                    VALUES (?, ?, ?, 'Blocked')
                    """,
                    (src_ip, str(label), now),
                )
                block_id = cur.lastrowid

        db.execute(
            """
            INSERT INTO alerts
            (log_id, block_id, attack_type, confidence, severity, action_taken, alert_time)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (log_id, block_id, str(label), round(confidence, 4), severity, action, now),
        )

    return action, severity
