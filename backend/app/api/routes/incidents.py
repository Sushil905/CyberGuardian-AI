from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.api.dependencies import get_current_user
from app.db import get_db
from app.models.security import Alert, Incident, IncidentStatus
from app.models.user import User
from app.repositories.incidents import IncidentRepository
from app.schemas.incidents import (
    IncidentCreateRequest,
    IncidentPage,
    IncidentResponse,
    IncidentUpdateRequest,
)

router = APIRouter(prefix="/incidents", tags=["Incident Management"])


@router.post("", response_model=IncidentResponse, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreateRequest,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    if db.get(Alert, payload.alert_id) is None:
        raise HTTPException(status_code=404, detail="Alert not found")
    if payload.assigned_to:
        assignee = db.get(User, payload.assigned_to)
        if assignee is None or not assignee.is_active:
            raise HTTPException(status_code=422, detail="Assignee must be an active user")
    incident = Incident(**payload.model_dump())
    db.add(incident)
    db.commit()
    db.refresh(incident)
    return incident


@router.get("", response_model=IncidentPage)
def list_incidents(
    status_filter: IncidentStatus | None = Query(default=None, alias="status"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    items, total = IncidentRepository(db).list(status=status_filter, limit=limit, offset=offset)
    return IncidentPage(items=items, total=total, limit=limit, offset=offset)


@router.get("/{incident_id}", response_model=IncidentResponse)
def get_incident(
    incident_id: str,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    incident = IncidentRepository(db).get(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@router.patch("/{incident_id}", response_model=IncidentResponse)
def update_incident(
    incident_id: str,
    payload: IncidentUpdateRequest,
    db: Session = Depends(get_db),
    _: User = Depends(get_current_user),
):
    incident = IncidentRepository(db).get(incident_id)
    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        raise HTTPException(status_code=422, detail="At least one incident field must be supplied")
    if updates.get("assigned_to"):
        assignee = db.get(User, updates["assigned_to"])
        if assignee is None or not assignee.is_active:
            raise HTTPException(status_code=422, detail="Assignee must be an active user")
    for field, value in updates.items():
        setattr(incident, field, value)
    db.commit()
    db.refresh(incident)
    return incident
