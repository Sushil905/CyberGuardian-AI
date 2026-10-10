"""Database-backed refresh-token lifecycle with rotation and reuse detection."""

import hashlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import create_access_token
from app.models.user import RefreshSession, User


class InvalidRefreshToken(Exception):
    pass


@dataclass(frozen=True)
class TokenPair:
    access_token: str
    expires_in: int
    refresh_token: str
    refresh_expires_in: int


def hash_refresh_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _mint_refresh_token() -> str:
    return secrets.token_urlsafe(48)


def _new_session(user_id: str, family_id: str) -> tuple[RefreshSession, str]:
    raw_token = _mint_refresh_token()
    now = datetime.now(UTC)
    row = RefreshSession(
        user_id=user_id,
        family_id=family_id,
        token_hash=hash_refresh_token(raw_token),
        expires_at=now + timedelta(days=settings.refresh_token_expire_days),
    )
    return row, raw_token


def issue_token_pair(db: Session, user: User) -> TokenPair:
    access_token, access_lifetime = create_access_token(
        user.id, user.role.value, user.token_version
    )
    row, refresh_token = _new_session(user.id, str(uuid.uuid4()))
    db.add(row)
    return TokenPair(
        access_token=access_token,
        expires_in=access_lifetime,
        refresh_token=refresh_token,
        refresh_expires_in=settings.refresh_token_expire_days * 24 * 60 * 60,
    )


def _revoke_family(db: Session, family_id: str, now: datetime) -> None:
    db.execute(
        update(RefreshSession)
        .where(RefreshSession.family_id == family_id, RefreshSession.revoked_at.is_(None))
        .values(revoked_at=now)
    )


def rotate_refresh_token(db: Session, raw_token: str) -> tuple[TokenPair, User]:
    now = datetime.now(UTC)
    token_hash = hash_refresh_token(raw_token)
    current = db.scalar(
        select(RefreshSession).where(RefreshSession.token_hash == token_hash).with_for_update()
    )
    if current is None:
        raise InvalidRefreshToken
    if current.revoked_at is not None:
        # A previously rotated token being presented again indicates theft or replay.
        _revoke_family(db, current.family_id, now)
        db.commit()
        raise InvalidRefreshToken

    expires_at = current.expires_at
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    if expires_at <= now:
        current.revoked_at = now
        db.commit()
        raise InvalidRefreshToken

    user = db.get(User, current.user_id)
    if user is None or not user.is_active:
        _revoke_family(db, current.family_id, now)
        db.commit()
        raise InvalidRefreshToken

    next_session, next_raw_token = _new_session(user.id, current.family_id)
    current.revoked_at = now
    current.replaced_by_hash = next_session.token_hash
    db.add(next_session)
    access_token, access_lifetime = create_access_token(
        user.id, user.role.value, user.token_version
    )
    return (
        TokenPair(
            access_token=access_token,
            expires_in=access_lifetime,
            refresh_token=next_raw_token,
            refresh_expires_in=settings.refresh_token_expire_days * 24 * 60 * 60,
        ),
        user,
    )


def revoke_refresh_token_family(db: Session, raw_token: str) -> bool:
    row = db.scalar(
        select(RefreshSession).where(RefreshSession.token_hash == hash_refresh_token(raw_token))
    )
    if row is None:
        return False
    _revoke_family(db, row.family_id, datetime.now(UTC))
    db.commit()
    return True
