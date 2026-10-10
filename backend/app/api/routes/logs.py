from datetime import datetime, timezone

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.core.config import settings
from app.db import get_db
from app.models.log import EventSeverity, Log
from app.models.user import User
from app.schemas.events import LogCreateRequest, LogEventPage, LogEventResponse
from app.schemas.log import LogPage, LogResponse, UploadResponse
from app.services.log_ingestion import parse_upload
from app.services.threat_detector import detect_and_create_alerts

router = APIRouter(prefix="/logs", tags=["Log Management"])


@router.post("", response_model=LogEventResponse, status_code=status.HTTP_201_CREATED)
def ingest_event(
    payload: LogCreateRequest,
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    log = Log(
        uploaded_by=user.id,
        source="api",
        event_type=payload.event_type,
        source_ip=str(payload.source_ip) if payload.source_ip else None,
        destination_ip=str(payload.destination_ip) if payload.destination_ip else None,
        destination_port=payload.destination_port,
        severity=payload.severity,
        username=payload.username,
        hostname=payload.hostname,
        raw_event=payload.raw_log,
    )
    db.add(log)
    db.flush()
    try:
        detect_and_create_alerts(db, log)
        db.commit()
    except Exception:
        db.rollback()
        raise
    db.refresh(log)
    return log


@router.get("/events", response_model=LogEventPage)
def list_soc_events(
    source_ip: str | None = None,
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
        filters.append(Log.source_ip == source_ip)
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


def _utc_naive(value: datetime | None) -> datetime | None:
    if value is not None and value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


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
        alert_count = sum(len(detect_and_create_alerts(db, log)) for log in logs)
        db.commit()
    except Exception:
        db.rollback()
        raise
    return UploadResponse(
        filename=file.filename or "upload", accepted=len(logs), alerts_created=alert_count
    )


@router.get("", response_model=LogPage)
def list_logs(
    event_type: str | None = None,
    username: str | None = None,
    source_ip: str | None = None,
    source: str | None = None,
    start_time: datetime | None = None,
    end_time: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    start_time = _utc_naive(start_time)
    end_time = _utc_naive(end_time)
    if start_time and end_time and start_time > end_time:
        raise HTTPException(status_code=422, detail="start_time must be earlier than or equal to end_time")
    filters = []
    if event_type:
        filters.append(Log.event_type == event_type)
    if username:
        filters.append(Log.username == username)
    if source_ip:
        filters.append(Log.source_ip == source_ip)
    if source:
        filters.append(Log.source == source)
    if start_time:
        filters.append(Log.event_time >= start_time)
    if end_time:
        filters.append(Log.event_time <= end_time)
    total = db.scalar(select(func.count()).select_from(Log).where(*filters)) or 0
    items = db.scalars(
        select(Log).where(*filters).order_by(Log.ingested_at.desc()).offset(offset).limit(limit)
    ).all()
    return LogPage(items=items, total=total, limit=limit, offset=offset)


@router.get("/{log_id}", response_model=LogResponse)
def get_log(log_id: str, db: Session = Depends(get_db), _: User = Depends(get_current_user)):
    log = db.get(Log, log_id)
    if log is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Log not found")
    return log
