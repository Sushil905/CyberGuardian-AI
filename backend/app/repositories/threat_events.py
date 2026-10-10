from datetime import datetime

from sqlalchemy import distinct, func, select
from sqlalchemy.orm import Session

from app.models.log import Log


class ThreatEventRepository:
    """Bounded, parameterized lookups used by the real-time detection rules."""

    def __init__(self, db: Session):
        self.db = db

    def failed_logins(self, source_ip: str, start: datetime, end: datetime) -> int:
        statement = select(func.count(Log.id)).where(
            Log.source_ip == source_ip,
            Log.created_at >= start,
            Log.created_at <= end,
            func.lower(Log.event_type).in_(
                ("login_failed", "failed_login", "login failed", "failed login")
            ),
        )
        return int(self.db.scalar(statement) or 0)

    def accessed_port_count(self, source_ip: str, start: datetime, end: datetime) -> int:
        statement = select(func.count(distinct(Log.destination_port))).where(
            Log.source_ip == source_ip,
            Log.destination_port.is_not(None),
            Log.created_at >= start,
            Log.created_at <= end,
        )
        return int(self.db.scalar(statement) or 0)

    def failed_login_before_success(
        self, source_ip: str, start: datetime, success_at: datetime, minimum: int = 2
    ) -> bool:
        return self.failed_logins(source_ip, start, success_at) >= minimum
