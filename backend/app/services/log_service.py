from datetime import UTC, datetime
from typing import Literal

from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.log import EventSeverity, Log, LogCategory
from app.repositories.log_repository import LogRepository
from app.schemas.log import LogCreate


class DuplicateEventIdError(Exception):
    """Raised when the database already contains an event_id in the request."""


class LogPersistenceError(Exception):
    """Raised when a log database operation fails for a non-deduplication reason."""


def _event_id_conflict(error: IntegrityError) -> bool:
    message = str(error.orig).lower()
    return "uq_logs_event_id" in message or "logs.event_id" in message


def _utc_naive(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).replace(tzinfo=None)


class LogService:
    """Validation-adjacent ingestion and query orchestration for security logs."""

    def __init__(self, db: Session):
        self.db = db
        self.repository = LogRepository(db)

    def _to_model(self, payload: LogCreate, uploaded_by: str | None) -> Log:
        occurred_at = payload.timestamp or datetime.now(UTC)
        return Log(
            uploaded_by=uploaded_by,
            source=payload.source or "api",
            event_id=payload.event_id,
            category=payload.category,
            event_time=_utc_naive(occurred_at),
            event_type=payload.event_type,
            username=payload.username,
            source_ip=str(payload.source_ip) if payload.source_ip is not None else None,
            destination_ip=(
                str(payload.destination_ip) if payload.destination_ip is not None else None
            ),
            source_port=payload.source_port,
            destination_port=payload.destination_port,
            severity=payload.severity,
            hostname=payload.hostname,
            location=payload.location,
            message=payload.message,
            raw_event=payload.raw_log or {},
            event_metadata=payload.metadata,
        )

    def stage_one(self, payload: LogCreate, uploaded_by: str | None) -> Log:
        """Flush one log into the caller's transaction without committing it."""
        try:
            return self.repository.add(self._to_model(payload, uploaded_by))
        except IntegrityError as exc:
            self.db.rollback()
            if _event_id_conflict(exc):
                raise DuplicateEventIdError from exc
            raise LogPersistenceError from exc
        except SQLAlchemyError as exc:
            self.db.rollback()
            raise LogPersistenceError from exc

    def ingest_many(self, payloads: list[LogCreate], uploaded_by: str | None) -> list[Log]:
        if len(payloads) > settings.log_bulk_max_records:
            raise ValueError(
                f"A bulk request may contain at most {settings.log_bulk_max_records} logs"
            )
        rows = [self._to_model(payload, uploaded_by) for payload in payloads]
        try:
            self.repository.add_many(rows)
            self.db.commit()
            return rows
        except IntegrityError as exc:
            self.db.rollback()
            if _event_id_conflict(exc):
                raise DuplicateEventIdError from exc
            raise LogPersistenceError from exc
        except SQLAlchemyError as exc:
            self.db.rollback()
            raise LogPersistenceError from exc

    def get(self, log_id: str) -> Log | None:
        return self.repository.get_by_id(log_id)

    def list_logs(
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
    ) -> tuple[list[Log], int]:
        start_date = _utc_naive(start_date) if start_date else None
        end_date = _utc_naive(end_date) if end_date else None
        total = self.repository.count(
            category=category,
            severity=severity,
            event_type=event_type,
            source_ip=source_ip,
            start_date=start_date,
            end_date=end_date,
            username=username,
            source=source,
        )
        items = self.repository.list(
            page=page,
            page_size=page_size,
            sort_order=sort_order,
            offset=offset,
            category=category,
            severity=severity,
            event_type=event_type,
            source_ip=source_ip,
            start_date=start_date,
            end_date=end_date,
            username=username,
            source=source,
        )
        return items, total
