from datetime import datetime

from sqlalchemy import and_, func, or_, select
from sqlalchemy.orm import Session

from app.detection.rules.port_scan import NETWORK_EVENT_TYPES
from app.detection.rules.privilege_escalation import PRIVILEGE_EVENT_TYPES
from app.models.log import Log, LogCategory

AUTH_EVENT_TYPES = {
    "login_failed",
    "failed_login",
    "authentication_failed",
    "auth_failure",
    "login_failure",
    "failed_authentication",
    "login_success",
    "successful_login",
    "authentication_success",
    "auth_success",
    "login_succeeded",
    "successful_authentication",
    "login failed",
    "failed login",
    "authentication failed",
    "login success",
    "successful login",
}


class DetectionRepository:
    """Bounded database reads for rule contexts and scheduled window runs."""

    def __init__(self, db: Session):
        self.db = db

    def context(self, source_ip: str, start: datetime, end: datetime, limit: int) -> list[Log]:
        candidate_types = NETWORK_EVENT_TYPES | PRIVILEGE_EVENT_TYPES | AUTH_EVENT_TYPES
        statement = (
            select(Log)
            .where(
                Log.source_ip == source_ip,
                or_(
                    and_(Log.event_time >= start, Log.event_time <= end),
                    and_(
                        Log.event_time.is_(None), Log.ingested_at >= start, Log.ingested_at <= end
                    ),
                ),
                or_(
                    Log.category.in_((LogCategory.AUTHENTICATION, LogCategory.FIREWALL)),
                    func.lower(Log.event_type).in_(candidate_types),
                ),
            )
            .order_by(func.coalesce(Log.event_time, Log.ingested_at).asc(), Log.id.asc())
            .limit(limit)
        )
        return list(self.db.scalars(statement).all())

    def candidates(self, start: datetime, end: datetime, limit: int) -> list[Log]:
        candidate_types = NETWORK_EVENT_TYPES | PRIVILEGE_EVENT_TYPES | AUTH_EVENT_TYPES
        statement = (
            select(Log)
            .where(
                Log.source_ip.is_not(None),
                or_(
                    and_(Log.event_time >= start, Log.event_time <= end),
                    and_(
                        Log.event_time.is_(None), Log.ingested_at >= start, Log.ingested_at <= end
                    ),
                ),
                or_(
                    Log.category.in_((LogCategory.AUTHENTICATION, LogCategory.FIREWALL)),
                    func.lower(Log.event_type).in_(candidate_types),
                ),
            )
            .order_by(func.coalesce(Log.event_time, Log.ingested_at).asc(), Log.id.asc())
            .limit(limit)
        )
        return list(self.db.scalars(statement).all())
