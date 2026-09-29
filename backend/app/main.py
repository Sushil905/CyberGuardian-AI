from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes.auth import router as auth_router
from app.api.routes.logs import router as logs_router
from app.api.routes.dashboard import router as dashboard_router
from app.core.config import settings
from app.db import SessionLocal
from app.models.user import User, UserRole
from app.core.security import hash_password
from sqlalchemy import select


@asynccontextmanager
async def lifespan(_: FastAPI):
    # The schema is created explicitly from database/schema.sql in MySQL Workbench.
    if settings.bootstrap_admin_email and settings.bootstrap_admin_password:
        with SessionLocal() as db:
            email = str(settings.bootstrap_admin_email).lower()
            if db.scalar(select(User.id).where(User.email == email)) is None:
                db.add(
                    User(
                        email=email,
                        full_name="CyberGuardian Administrator",
                        password_hash=hash_password(settings.bootstrap_admin_password.get_secret_value()),
                        role=UserRole.ADMIN,
                    )
                )
                db.commit()
    yield


app = FastAPI(title=settings.app_name, version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.get("/health", tags=["Health"])
def health():
    return {"status": "ok"}


app.include_router(auth_router, prefix=settings.api_v1_prefix)
app.include_router(logs_router, prefix=settings.api_v1_prefix)
app.include_router(dashboard_router, prefix=settings.api_v1_prefix)
