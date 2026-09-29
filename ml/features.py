import re
from collections import Counter
from datetime import datetime
from typing import Any

import pandas as pd

FEATURE_COLUMNS = [
    "hour_of_day",
    "day_of_week",
    "failed_authentication",
    "sensitive_file_access",
    "privileged_action",
    "user_event_frequency",
    "ip_event_frequency",
    "location_present",
]


def _get(event: dict[str, Any], *names: str) -> Any:
    normalized = {re.sub(r"[^a-z0-9]+", "_", str(key).lower()).strip("_"): value for key, value in event.items()}
    for name in names:
        value = normalized.get(name)
        if value is not None:
            return value
    return None


def build_features(events: list[dict[str, Any]]) -> pd.DataFrame:
    """Build a stable, numeric feature vector from normalized or raw log events."""
    user_counts = Counter(str(_get(event, "username", "user", "account") or "unknown") for event in events)
    ip_counts = Counter(str(_get(event, "source_ip", "src_ip", "ip", "ip_address") or "unknown") for event in events)
    rows = []
    for event in events:
        event_type = str(_get(event, "event_type", "event", "action", "type", "activity") or "").lower()
        content = " ".join(str(value) for value in event.values() if value is not None).lower()
        timestamp = _get(event, "event_time", "timestamp", "time", "datetime", "@timestamp")
        try:
            parsed = datetime.fromisoformat(str(timestamp).replace("Z", "+00:00"))
            hour = parsed.hour
            weekday = parsed.weekday()
        except (TypeError, ValueError):
            hour = 0
            weekday = 0
        user = str(_get(event, "username", "user", "account") or "unknown")
        ip = str(_get(event, "source_ip", "src_ip", "ip", "ip_address") or "unknown")
        rows.append(
            {
                "hour_of_day": hour,
                "day_of_week": weekday,
                "failed_authentication": int(
                    any(term in event_type or term in content for term in ("failed login", "login failed", "auth fail", "authentication failure", "denied"))
                ),
                "sensitive_file_access": int(
                    any(term in content for term in ("sensitive", "confidential", "restricted", ".pem", ".key", "payroll", "secret"))
                ),
                "privileged_action": int(
                    any(term in event_type or term in content for term in ("sudo", "privilege", "admin action", "permission change", "root"))
                ),
                "user_event_frequency": user_counts[user],
                "ip_event_frequency": ip_counts[ip],
                "location_present": int(bool(_get(event, "location", "country", "region"))),
            }
        )
    return pd.DataFrame(rows, columns=FEATURE_COLUMNS, dtype="float64")
