from dataclasses import dataclass

from app.models.security import Severity

SCORING_VERSION = "rules-v1"
FACTOR_POINTS = {
    "failed_login": 25,
    "unknown_location_login": 40,
    "sensitive_file_access": 35,
    "behavioral_anomaly": 20,
}


@dataclass(frozen=True)
class RiskResult:
    score: int
    severity: Severity
    factors: dict[str, int]


def score_threat(
    *,
    failed_login: bool,
    unknown_location_login: bool,
    sensitive_file_access: bool,
    behavioral_anomaly: bool,
) -> RiskResult:
    signals = {
        "failed_login": failed_login,
        "unknown_location_login": unknown_location_login,
        "sensitive_file_access": sensitive_file_access,
        "behavioral_anomaly": behavioral_anomaly,
    }
    factors = {key: FACTOR_POINTS[key] for key, active in signals.items() if active}
    score = min(100, sum(factors.values()))
    if score >= 75:
        severity = Severity.CRITICAL
    elif score >= 50:
        severity = Severity.HIGH
    elif score >= 25:
        severity = Severity.MEDIUM
    else:
        severity = Severity.LOW
    return RiskResult(score=score, severity=severity, factors=factors)
