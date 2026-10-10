import json
import logging
import uuid
from contextlib import asynccontextmanager
from time import perf_counter

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.utils import get_openapi
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select, text
from starlette.exceptions import HTTPException as StarletteHTTPException

try:
    from redis.asyncio import Redis
except ImportError:  # Redis support remains optional for local and single-container runs.
    Redis = None

import app.models  # Import all models so migration tooling can inspect complete metadata.
from app.api.routes.ai_analysis import router as ai_analysis_router
from app.api.routes.alerts import router as alerts_router
from app.api.routes.auth import router as auth_router
from app.api.routes.dashboard import router as dashboard_router
from app.api.routes.detection import router as rule_detection_router
from app.api.routes.incidents import router as incidents_router
from app.api.routes.logs import router as logs_router
from app.api.routes.threats import risk_router, threat_router
from app.api.routes.threats import router as detections_router
from app.api.routes.users import router as users_router
from app.core.config import settings
from app.core.security import hash_password
from app.db import SessionLocal, engine
from app.models import User, UserRole

logger = logging.getLogger("cyberguardian.requests")


@asynccontextmanager
async def lifespan(_: FastAPI):
    app.state.redis = None
    if settings.redis_url and Redis is not None:
        cache = Redis.from_url(settings.redis_url, decode_responses=True)
        try:
            await cache.ping()
            app.state.redis = cache
        except Exception:
            logger.exception("Redis is unavailable; continuing without the optional cache")
            await cache.aclose()
    elif settings.redis_url:
        logger.warning("REDIS_URL is set but the redis package is unavailable; cache is disabled")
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
    if app.state.redis is not None:
        await app.state.redis.aclose()


app = FastAPI(title=settings.app_name, version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type"],
)


@app.get("/", include_in_schema=False)
def root():
    return RedirectResponse(url="/docs")


@app.middleware("http")
async def request_hardening(request: Request, call_next):
    request_id = request.headers.get("x-request-id") or str(uuid.uuid4())
    request.state.request_id = request_id
    started = perf_counter()
    content_length = request.headers.get("content-length")
    if content_length and content_length.isdigit():
        # Allow room for multipart boundaries and metadata around a max-sized file.
        max_request_bytes = settings.upload_max_bytes + 64 * 1024
        if int(content_length) > max_request_bytes:
            return JSONResponse(
                status_code=413,
                content={
                    "success": False,
                    "message": "Request body is too large",
                    "errors": [{"code": "request_too_large"}],
                },
                headers={"X-Request-ID": request_id},
            )
    try:
        response = await call_next(request)
    except Exception:
        logger.exception("Request failed request_id=%s path=%s", request_id, request.url.path)
        raise
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["X-Request-ID"] = request_id
    logger.info(
        "request_id=%s method=%s path=%s status=%s elapsed_ms=%.2f",
        request_id,
        request.method,
        request.url.path,
        response.status_code,
        (perf_counter() - started) * 1000,
    )
    if (
        request.url.path != app.openapi_url
        and response.status_code < 400
        and response.headers.get("content-type", "").startswith("application/json")
    ):
        body = b"".join([chunk async for chunk in response.body_iterator])
        data = json.loads(body) if body else None
        preserved_headers = {
            key.decode("latin-1"): value.decode("latin-1")
            for key, value in response.raw_headers
            if key.lower() not in {b"content-length", b"content-type", b"transfer-encoding"}
        }
        return JSONResponse(
            content={"success": True, "message": "Operation completed", "data": data},
            status_code=response.status_code,
            headers=preserved_headers,
            background=response.background,
        )
    return response


@app.exception_handler(StarletteHTTPException)
async def http_exception_handler(_request: Request, exc: StarletteHTTPException):
    message = exc.detail if isinstance(exc.detail, str) else "Request failed"
    return JSONResponse(
        status_code=exc.status_code,
        headers=exc.headers,
        content={"success": False, "message": message, "errors": [{"code": exc.status_code}]},
    )


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(_request: Request, exc: RequestValidationError):
    errors = [
        {
            "location": error.get("loc", []),
            "message": error.get("msg", "Invalid value"),
            "code": error.get("type"),
        }
        for error in exc.errors()
    ]
    return JSONResponse(
        status_code=422,
        content={"success": False, "message": "Validation error", "errors": errors},
    )


@app.exception_handler(Exception)
async def unexpected_exception_handler(request: Request, exc: Exception):
    logger.exception(
        "Unhandled application error request_id=%s",
        getattr(request.state, "request_id", "unknown"),
        exc_info=exc,
    )
    return JSONResponse(
        status_code=500,
        content={"success": False, "message": "Internal server error", "errors": []},
    )


@app.get("/health", tags=["Health"])
def health():
    return {"status": "ok"}


@app.get("/health/ready", tags=["Health"])
def readiness():
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
    return {"status": "ready", "database": "connected"}


app.include_router(auth_router, prefix=settings.api_v1_prefix)
app.include_router(users_router, prefix=settings.api_v1_prefix)
app.include_router(logs_router, prefix=settings.api_v1_prefix)
app.include_router(rule_detection_router, prefix=settings.api_v1_prefix)
app.include_router(dashboard_router, prefix=settings.api_v1_prefix)
app.include_router(detections_router, prefix=settings.api_v1_prefix)
app.include_router(threat_router, prefix=settings.api_v1_prefix)
app.include_router(risk_router, prefix=settings.api_v1_prefix)
app.include_router(alerts_router, prefix=settings.api_v1_prefix)
app.include_router(ai_analysis_router, prefix=settings.api_v1_prefix)
app.include_router(incidents_router, prefix=settings.api_v1_prefix)


def custom_openapi():
    if app.openapi_schema:
        return app.openapi_schema
    schema = get_openapi(title=app.title, version=app.version, routes=app.routes)
    schema["components"]["schemas"]["ApiSuccess"] = {
        "type": "object",
        "required": ["success", "message", "data"],
        "properties": {
            "success": {"type": "boolean", "const": True},
            "message": {"type": "string"},
            "data": {},
        },
    }
    schema["components"]["schemas"]["ApiError"] = {
        "type": "object",
        "required": ["success", "message", "errors"],
        "properties": {
            "success": {"type": "boolean", "const": False},
            "message": {"type": "string"},
            "errors": {"type": "array", "items": {"type": "object"}},
        },
    }
    success_ref = {"$ref": "#/components/schemas/ApiSuccess"}
    error_ref = {"$ref": "#/components/schemas/ApiError"}
    for path_item in schema["paths"].values():
        for operation in path_item.values():
            if not isinstance(operation, dict) or "responses" not in operation:
                continue
            for code, result in operation["responses"].items():
                if code.startswith("2") and code != "204":
                    result["content"] = {"application/json": {"schema": success_ref}}
            for code in ("400", "401", "403", "404", "413", "422", "500"):
                operation["responses"].setdefault(
                    code,
                    {
                        "description": "Standard API error response",
                        "content": {"application/json": {"schema": error_ref}},
                    },
                )
    app.openapi_schema = schema
    return schema


app.openapi = custom_openapi
