from datetime import datetime
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest

from app.models.log import Log

DETECTION_VERSION = "isolation-forest-v1"


def _event_text(log: Log) -> str:
    values = [log.event_type or "", str(log.raw_event)]
    return " ".join(values).casefold()


def _feature_row(log: Log, user_counts: dict[str, int], ip_counts: dict[str, int]) -> list[float]:
    raw = log.raw_event if isinstance(log.raw_event, dict) else {}
    event_text = _event_text(log)
    timestamp = log.event_time
    hour = timestamp.hour if isinstance(timestamp, datetime) else 0
    weekday = timestamp.weekday() if isinstance(timestamp, datetime) else 0
    failed = any(term in event_text for term in ("failed login", "login failed", "auth fail", "authentication failure"))
    sensitive = any(term in event_text for term in ("sensitive", "confidential", "restricted", ".pem", ".key", "payroll", "secret"))
    privileged = any(term in event_text for term in ("sudo", "privilege", "permission change", "admin action"))
    return [
        float(hour),
        float(weekday),
        float(failed),
        float(sensitive),
        float(privileged),
        float(user_counts.get(log.username or "unknown", 1)),
        float(ip_counts.get(log.source_ip or "unknown", 1)),
        float(bool(log.location or raw.get("location"))),
    ]


def _rule_anomaly(log: Log) -> bool:
    text = _event_text(log)
    explicit = log.raw_event.get("suspicious") if isinstance(log.raw_event, dict) else False
    return bool(explicit) or any(
        term in text
        for term in ("failed login", "login failed", "brute force", "malware", "unauthorized", "privilege escalation")
    )


class IsolationForestDetector:
    """Fits an unsupervised Isolation Forest to each bounded analysis batch."""

    def __init__(self, contamination: float = 0.05, random_state: int = 42) -> None:
        if not 0 < contamination <= 0.5:
            raise ValueError("contamination must be greater than 0 and at most 0.5")
        self.contamination = contamination
        self.random_state = random_state

    def detect(self, logs: list[Log]) -> list[tuple[Log, float, dict[str, Any]]]:
        if not logs:
            return []
        user_counts: dict[str, int] = {}
        ip_counts: dict[str, int] = {}
        for log in logs:
            user_key = log.username or "unknown"
            ip_key = log.source_ip or "unknown"
            user_counts[user_key] = user_counts.get(user_key, 0) + 1
            ip_counts[ip_key] = ip_counts.get(ip_key, 0) + 1
        matrix = np.asarray([_feature_row(log, user_counts, ip_counts) for log in logs])
        if len(logs) >= 5:
            model = IsolationForest(
                n_estimators=150,
                contamination=self.contamination,
                random_state=self.random_state,
                n_jobs=-1,
            )
            predictions = model.fit_predict(matrix)
            scores = -model.decision_function(matrix)
        else:
            predictions = np.ones(len(logs), dtype=int)
            scores = np.zeros(len(logs), dtype=float)
        found = []
        for log, prediction, score, feature in zip(logs, predictions, scores, matrix, strict=True):
            rule_hit = _rule_anomaly(log)
            if prediction == -1 or rule_hit:
                text = _event_text(log)
                kind = "suspicious_activity"
                if "login" in text or "authentication" in text:
                    kind = "authentication_anomaly"
                elif any(word in text for word in ("file", "sensitive", "confidential")):
                    kind = "sensitive_file_access"
                elif "privilege" in text or "sudo" in text:
                    kind = "privilege_anomaly"
                features = {
                    "hour": int(feature[0]),
                    "weekday": int(feature[1]),
                    "failed_authentication": bool(feature[2]),
                    "sensitive_file_access": bool(feature[3]),
                    "privileged_action": bool(feature[4]),
                    "user_event_frequency": int(feature[5]),
                    "ip_event_frequency": int(feature[6]),
                    "location_present": bool(feature[7]),
                    "rule_match": rule_hit,
                }
                found.append((log, float(score), {"threat_type": kind, **features}))
        return found
