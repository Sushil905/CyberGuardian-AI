from app.models.security import Severity
from app.services.risk_scoring import score_threat


def test_risk_score_sums_known_factors_and_caps_at_100():
    result = score_threat(
        failed_login=True,
        unknown_location_login=True,
        sensitive_file_access=True,
        behavioral_anomaly=False,
    )
    assert result.score == 100
    assert result.severity == Severity.CRITICAL


def test_risk_score_assigns_medium_severity():
    result = score_threat(
        failed_login=True,
        unknown_location_login=False,
        sensitive_file_access=False,
        behavioral_anomaly=True,
    )
    assert result.score == 45
    assert result.severity == Severity.MEDIUM
