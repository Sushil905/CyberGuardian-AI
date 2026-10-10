from datetime import datetime
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.log import EventSeverity, Log, LogCategory


class LogRepository:
    """Parameterized persistence operations for security logs."""

    def __init__(self, db: Session):
        self.db = db

    def add(self, log: Log) -> Log:
        self.db.add(log)
        self.db.flush()
        return log

    def add_many(self, logs: list[Log]) -> list[Log]:
        self.db.add_all(logs)
        self.db.flush()
        return logs

    def get_by_id(self, log_id: str) -> Log | None:
        return self.db.get(Log, log_id)

    def count(
        self,
        *,
        category: LogCategory | None = None,
        severity: EventSeverity | None = None,
        event_type: str | None = None,
        source_ip: str | None = None,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        username: str | None = None,
        source: str | None = None,
    ) -> int:
        filters = self._filters(
            category=category,
            severity=severity,
            event_type=event_type,
            source_ip=source_ip,
            start_date=start_date,
            end_date=end_date,
            username=username,
            source=source,
        )
        return int(self.db.scalar(select(func.count(Log.id)).where(*filters)) or 0)

    def list(
        self,
        *,
        page: int,
        page_size: int,
        sort_order: Literal["asc", "desc"],
        offset: int | None = None,
        category: LogCategory | None = None,
        severity: EventSeverity | None = None,
        event_type: str | None = None,
        source_ip: str | None = None,
        start_date: datetime | None = None,
        end_date: datetime | None = None,
        username: str | None = None,
        source: str | None = None,
    ) -> list[Log]:
        filters = self._filters(
            category=category,
            severity=severity,
            event_type=event_type,
            source_ip=source_ip,
            start_date=start_date,
            end_date=end_date,
            username=username,
            source=source,
        )
        timestamp_order = Log.event_time.asc() if sort_order == "asc" else Log.event_time.desc()
        id_order = Log.id.asc() if sort_order == "asc" else Log.id.desc()
        statement = (
            select(Log)
            .where(*filters)
            .order_by(timestamp_order, id_order)
            .offset(offset if offset is not None else (page - 1) * page_size)
            .limit(page_size)
        )
        return list(self.db.scalars(statement).all())

    @staticmethod
    def _filters(
        *,
        category: LogCategory | None,
        severity: EventSeverity | None,
        event_type: str | None,
        source_ip: str | None,
        start_date: datetime | None,
        end_date: datetime | None,
        username: str | None,
        source: str | None,
    ):
        filters = []
        if category is not None:
            filters.append(Log.category == category)
        if severity is not None:
            filters.append(Log.severity == severity)
        if event_type is not None:
            filters.append(Log.event_type == event_type)
        if source_ip is not None:
            filters.append(Log.source_ip == source_ip)
        if start_date is not None:
            filters.append(Log.event_time >= start_date)
        if end_date is not None:
            filters.append(Log.event_time <= end_date)
        if username is not None:
            filters.append(Log.username == username)
        if source is not None:
            filters.append(Log.source == source)
        return filters
