from datetime import UTC, datetime, timedelta

import bcrypt
import jwt
from pwdlib import PasswordHash

from app.core.config import settings

# Argon2 verification is retained only to migrate passwords created by older builds.
password_hash = PasswordHash.recommended()
BCRYPT_ROUNDS = 12


def hash_password(password: str) -> str:
    encoded_password = password.encode("utf-8")
    if len(encoded_password) > 72:
        raise ValueError("Password must be at most 72 UTF-8 bytes")
    return bcrypt.hashpw(encoded_password, bcrypt.gensalt(rounds=BCRYPT_ROUNDS)).decode("ascii")


def verify_password(password: str, hashed_password: str) -> bool:
    try:
        if hashed_password.startswith(("$2a$", "$2b$", "$2y$")):
            if len(password.encode("utf-8")) > 72:
                return False
            return bcrypt.checkpw(password.encode("utf-8"), hashed_password.encode("ascii"))
        # Upgrade accounts created by the earlier Argon2 implementation at next login.
        return password_hash.verify(password, hashed_password)
    except Exception:
        return False


def password_needs_rehash(hashed_password: str) -> bool:
    if hashed_password.startswith(("$2a$", "$2b$", "$2y$")):
        try:
            return int(hashed_password.split("$")[2]) < BCRYPT_ROUNDS
        except (IndexError, ValueError):
            return True
    # Passwords from the initial implementation used Argon2 and are upgraded
    # to bcrypt after successful verification.
    return True


def create_access_token(user_id: str, role: str, token_version: int = 0) -> tuple[str, int]:
    lifetime = settings.access_token_expire_minutes * 60
    now = datetime.now(UTC)
    claims = {
        "sub": user_id,
        "role": role,
        "ver": token_version,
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
