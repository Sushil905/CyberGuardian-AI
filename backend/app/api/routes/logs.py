from datetime import datetime

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.db import get_db
from app.models.log import Log
from app.models.user import User
from app.schemas.log import LogPage, LogResponse, UploadResponse
from app.services.log_ingestion import parse_upload

router = APIRouter(prefix="/logs", tags=["Log Management"])


@router.post("/upload", response_model=UploadResponse, status_code=status.HTTP_201_CREATED)
async def upload_logs(
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    rows = await parse_upload(file)
    logs = [Log(uploaded_by=user.id, **row) for row in rows]
    db.add_all(logs)
    db.commit()
    return UploadResponse(filename=file.filename or "upload", accepted=len(logs))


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
