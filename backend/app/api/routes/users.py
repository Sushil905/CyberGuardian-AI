from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.api.dependencies import require_roles
from app.core.security import hash_password
from app.db import get_db
from app.models.user import RefreshSession, User, UserRole
from app.schemas.auth import AdminUserCreateRequest, AdminUserUpdateRequest, UserResponse

router = APIRouter(prefix="/users", tags=["User Administration"])


@router.get("", response_model=list[UserResponse])
def list_users(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN)),
):
    return db.scalars(
        select(User).order_by(User.created_at.desc()).offset(offset).limit(limit)
    ).all()


@router.post("", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: AdminUserCreateRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN)),
):
    user = User(
        email=str(payload.email).strip().lower(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role,
    )
    if len(user.full_name) < 2:
        raise HTTPException(
            status_code=422, detail="Full name must contain at least two characters"
        )
    db.add(user)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=409, detail="An account with this email already exists"
        ) from exc
    db.refresh(user)
    return user


@router.patch("/{user_id}", response_model=UserResponse)
def update_user(
    user_id: str,
    payload: AdminUserUpdateRequest,
    db: Session = Depends(get_db),
    _: User = Depends(require_roles(UserRole.ADMIN)),
):
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    changed = False
    active_status_changed = False
    for field in payload.model_fields_set:
        value = getattr(payload, field)
        if value is not None:
            if field == "is_active" and user.is_active != value:
                active_status_changed = True
            setattr(user, field, value.strip() if field == "full_name" else value)
            changed = True
    if not changed:
        raise HTTPException(status_code=422, detail="No user changes supplied")
    if active_status_changed:
        user.token_version += 1
    if active_status_changed and user.is_active is False:
        db.execute(
            update(RefreshSession)
            .where(RefreshSession.user_id == user.id, RefreshSession.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
        )
    db.commit()
    db.refresh(user)
    return user
