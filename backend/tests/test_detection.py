from app.detection.isolation_forest import IsolationForestDetector
from app.models.log import Log


def test_detection_engine_applies_explicit_security_rules():
    log = Log(
        id="log-1",
        source="events.json",
        event_time=None,
        event_type="failed login",
        username="alice",
        source_ip="192.0.2.8",
        location="unknown",
        raw_event={"event": "failed login", "suspicious": True},
    )
    detections = IsolationForestDetector().detect([log])
    assert len(detections) == 1
    assert detections[0][2]["rule_match"] is True
