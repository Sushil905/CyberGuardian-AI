import logging
from datetime import UTC, datetime
from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from pydantic import IPvAnyAddress
from sqlalchemy import func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.config import settings
from app.db import get_db
from app.detection.detection_engine import DetectionEngine
from app.models.log import EventSeverity, Log, LogCategory
from app.models.user import User
from app.schemas.events import LogEventPage
from app.schemas.log import (
    BulkLogCreate,
    BulkLogResponse,
    LogCreate,
    LogListResponse,
    LogPagination,
    LogResponse,
    UploadResponse,
)
from app.services.log_ingestion import parse_upload
from app.services.log_service import (
    DuplicateEventIdError,
    LogPersistenceError,
    LogService,
)

router = APIRouter(prefix="/logs", tags=["Log Management"])
logger = logging.getLogger("cyberguardian.logs")


@router.post("", response_model=LogResponse, status_code=status.HTTP_201_CREATED)
def ingest_event(
    payload: LogCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        log = LogService(db).stage_one(payload, user.id)
        db.commit()
    except DuplicateEventIdError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="This event_id has already been ingested",
        ) from exc
    except LogPersistenceError as exc:
        logger.error("Log database operation failed (%s)", type(exc.__cause__).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Log storage failed",
        ) from exc
    except SQLAlchemyError as exc:
        db.rollback()
        logger.error("Log database operation failed (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Log storage failed",
        ) from exc
    except Exception:
        db.rollback()
        raise
    db.refresh(log)
    try:
        DetectionEngine(db).evaluate_log(log)
    except Exception:
        logger.exception("Detection failed after log persistence log_id=%s", log.id)
    return log


@router.post("/bulk", response_model=BulkLogResponse, status_code=status.HTTP_201_CREATED)
def ingest_bulk(
    payload: BulkLogCreate,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    try:
        logs = LogService(db).ingest_many(payload.logs, user.id)
    except DuplicateEventIdError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="One or more event_id values have already been ingested",
        ) from exc
    except LogPersistenceError as exc:
        logger.error("Bulk log database operation failed (%s)", type(exc.__cause__).__name__)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Log storage failed; no batch records were committed",
        ) from exc
    for log in logs:
        try:
            DetectionEngine(db).evaluate_log(log)
        except Exception:
            logger.exception("Detection failed after log persistence log_id=%s", log.id)
    return BulkLogResponse(accepted=len(logs), log_ids=[log.id for log in logs])


@router.get("/events", response_model=LogEventPage)
def list_soc_events(
    source_ip: IPvAnyAddress | None = None,
    destination_ip: str | None = None,
    severity: EventSeverity | None = None,
    event_type: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    filters = []
    if source_ip:
        filters.append(Log.source_ip == str(source_ip))
    if destination_ip:
        filters.append(Log.destination_ip == destination_ip)
    if severity:
        filters.append(Log.severity == severity)
    if event_type:
        filters.append(Log.event_type == event_type)
    total = db.scalar(select(func.count()).select_from(Log).where(*filters)) or 0
    rows = db.scalars(
        select(Log).where(*filters).order_by(Log.created_at.desc()).offset(offset).limit(limit)
    ).all()
    return LogEventPage(items=rows, total=total, limit=limit, offset=offset)


@router.post("/upload", response_model=UploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_logs(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    rows = await parse_upload(file, settings.upload_max_bytes, settings.upload_max_records)
    logs = [Log(uploaded_by=user.id, **row) for row in rows]
    db.add_all(logs)
    try:
        db.flush()
        db.commit()
    except Exception:
        db.rollback()
        raise
    alert_count = 0
    for log in logs:
        try:
            alert_count += len(DetectionEngine(db).evaluate_log(log))
        except Exception:
            logger.exception("Detection failed after uploaded log persistence log_id=%s", log.id)
    return UploadResponse(
        filename=file.filename or "upload", accepted=len(logs), alerts_created=alert_count
    )


@router.get("", response_model=LogListResponse)
def list_logs(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    category: LogCategory | None = None,
    severity: EventSeverity | None = None,
    event_type: str | None = Query(default=None, min_length=1, max_length=100),
    source_ip: IPvAnyAddress | None = None,
    start_date: datetime | None = None,
    end_date: datetime | None = None,
    sort_order: Literal["asc", "desc"] = "desc",
    username: str | None = None,
    source: str | None = None,
    # Compatibility with the previous limit/offset query parameters.
    limit: int | None = Query(default=None, ge=1, le=100),
    offset: int | None = Query(default=None, ge=0),
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    if start_date is not None and start_time is not None:
        raise HTTPException(status_code=422, detail="Use only one of start_date or start_time")
    if end_date is not None and end_time is not None:
        raise HTTPException(status_code=422, detail="Use only one of end_date or end_time")
    start_date = start_date or start_time
    end_date = end_date or end_time

    def as_utc(value: datetime | None) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is None or value.utcoffset() is None:
            return value.replace(tzinfo=UTC)
        return value.astimezone(UTC)

    start_date = as_utc(start_date)
    end_date = as_utc(end_date)
    if start_date and end_date and start_date > end_date:
        raise HTTPException(status_code=422, detail="start_date must not be later than end_date")

    effective_page_size = limit or page_size
    requested_offset = offset
    effective_page = page
    if requested_offset is not None:
        effective_page = requested_offset // effective_page_size + 1

    service = LogService(db)
    items, total = service.list_logs(
        page=effective_page,
        page_size=effective_page_size,
        sort_order=sort_order,
        category=category,
        severity=severity,
        event_type=event_type,
        source_ip=str(source_ip) if source_ip is not None else None,
        start_date=start_date,
        end_date=end_date,
        username=username,
        source=source,
        offset=requested_offset,
    )
    actual_offset = (
        requested_offset if requested_offset is not None else (page - 1) * effective_page_size
    )
    return LogListResponse(
        items=items,
        pagination=LogPagination(
            page=effective_page,
            page_size=effective_page_size,
            total_items=total,
            total_pages=(total + effective_page_size - 1) // effective_page_size,
        ),
        total=total,
        limit=effective_page_size,
        offset=actual_offset,
    )


@router.get("/{log_id}", response_model=LogResponse)
def get_log(log_id: UUID, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    log = LogService(db).get(str(log_id))
    if log is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Log not found")
    return log
