from datetime import timedelta

from app.core.config import settings
from app.detection.base_rule import DetectionFinding, DetectionRule, event_time_utc, relevant_logs
from app.models.log import Log, LogCategory
from app.models.security import Severity

NETWORK_EVENT_TYPES = {
    "firewall_allowed",
    "firewall_denied",
    "connection_attempt",
    "network_connection",
    "port_access",
    "tcp_connection",
    "udp_connection",
    "connection_blocked",
}


def _is_network_event(log: Log) -> bool:
    return log.category == LogCategory.FIREWALL or (
        log.category == LogCategory.SYSTEM
        and (log.event_type or "").strip().casefold().replace("-", "_").replace(" ", "_")
        in NETWORK_EVENT_TYPES
    )


class PortScanRule(DetectionRule):
    rule_id = "port_scan"
    title = "Port scan activity detected"

    @property
    def window_seconds(self) -> int:
        return settings.port_scan_window_minutes * 60

    def evaluate(self, trigger: Log, window_logs: list[Log]) -> DetectionFinding | None:
        timestamp = event_time_utc(trigger)
        if timestamp is None or not trigger.source_ip or trigger.destination_port is None:
            return None
        if not _is_network_event(trigger):
            return None
        start = timestamp - timedelta(seconds=self.window_seconds)
        matches = [
            row
            for row in relevant_logs(trigger, window_logs, start, timestamp)
            if row.destination_port is not None and _is_network_event(row)
        ]
        ports = {row.destination_port for row in matches}
        if len(ports) <= settings.port_scan_threshold:
            return None
        first = min(event_time_utc(row) for row in matches if event_time_utc(row) is not None)
        last = max(event_time_utc(row) for row in matches if event_time_utc(row) is not None)
        return DetectionFinding(
            rule_id=self.rule_id,
            title=self.title,
            description=(
                f"Source {trigger.source_ip} contacted {len(ports)} unique destination ports "
                f"within {settings.port_scan_window_minutes} minutes, exceeding the configured "
                f"threshold of {settings.port_scan_threshold}."
            ),
            severity=Severity.HIGH,
            source_ip=trigger.source_ip,
            identity=None,
            first_seen=first,
            last_seen=last,
            occurrence_count=len(matches),
            related_log_ids=tuple(row.id for row in matches if row.id),
            evidence={
                "window_minutes": settings.port_scan_window_minutes,
                "threshold": settings.port_scan_threshold,
                "unique_destination_ports": len(ports),
                "destination_ports": sorted(ports),
            },
        )
