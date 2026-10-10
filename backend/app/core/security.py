from datetime import UTC, datetime, timedelta

import jwt
from pwdlib import PasswordHash

from app.core.config import settings

try:
    from passlib.context import CryptContext
except ImportError:  # Lightweight local environments may omit the optional legacy migration tool.
    CryptContext = None


password_hash = PasswordHash.recommended()
bcrypt_context = CryptContext(schemes=["bcrypt"], deprecated="auto") if CryptContext else None


def hash_password(password: str) -> str:
    if bcrypt_context is None:
        return password_hash.hash(password)
    return bcrypt_context.hash(password)


def verify_password(password: str, hashed_password: str) -> bool:
    try:
        if hashed_password.startswith(("$2a$", "$2b$", "$2y$")):
            if len(password.encode("utf-8")) > 72:
                return False
            if bcrypt_context is None:
                return False
            return bcrypt_context.verify(password, hashed_password)
        # Upgrade accounts created by the earlier Argon2 implementation at next login.
        return password_hash.verify(password, hashed_password)
    except Exception:
        return False


def create_access_token(user_id: str, role: str) -> tuple[str, int]:
    lifetime = settings.access_token_expire_minutes * 60
    now = datetime.now(UTC)
    claims = {
        "sub": user_id,
        "role": role,
        "iat": now,
        "exp": now + timedelta(seconds=lifetime),
        "type": "access",
    }
    token = jwt.encode(
        claims,
        settings.jwt_secret_key.get_secret_value(),
        algorithm=settings.jwt_algorithm,
    )
    return token, lifetime
