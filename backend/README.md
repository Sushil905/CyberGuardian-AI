# CyberGuardian FastAPI backend

FastAPI service using SQLAlchemy ORM and MySQL. It provides JWT authentication, CSV/JSON log ingestion, Isolation Forest/rule-based detection, risk scoring, alert lifecycle management, and dashboard APIs.

## Local setup

1. Create an empty `prjects` database in MySQL Workbench, or run `database/schema.sql` to create the full schema.
2. From `backend/`, create a virtual environment and install dependencies:

   ```bash
   python -m venv .venv
   source .venv/bin/activate
   pip install -e '.[dev]'
   ```

3. Copy `.env.example` to `.env`; set `DATABASE_URL` and a random `JWT_SECRET_KEY` of at least 32 bytes.
4. For an empty database, run `alembic upgrade head`. After creating all tables from `database/schema.sql`, run `alembic stamp 0005_security_log_ingestion` instead.
5. Start the API with `uvicorn app.main:app --reload`.
6. Visit `http://localhost:8000/docs` for Swagger/OpenAPI.

## Environment configuration

- `DATABASE_URL`: SQLAlchemy MySQL URL, e.g. `mysql+pymysql://user:password@localhost:3306/prjects?charset=utf8mb4`.
- `JWT_SECRET_KEY`: private signing secret, at least 32 bytes.
- `ACCESS_TOKEN_EXPIRE_MINUTES`: access-token lifetime.
- `REFRESH_TOKEN_EXPIRE_DAYS`: rotating refresh-token lifetime; only token hashes are persisted.
- `ALERT_RISK_THRESHOLD`: score at which detection creates an alert (0–100).
- `UPLOAD_MAX_BYTES`, `UPLOAD_MAX_RECORDS`: ingestion bounds.
- `LOG_BULK_MAX_RECORDS`: maximum records in one API bulk request (default 500, configurable up to 10,000).
- `LOG_MAX_JSON_BYTES`: combined `raw_log` and `metadata` size per record (default 16 KiB).
- `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD`: optional initial Admin, set together.

Never use the MySQL root account from the API. Rotate credentials and signing secrets between environments.

## Main endpoints

- Authentication: `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/profile`.
- Logs: `POST /api/v1/logs`, `POST /api/v1/logs/bulk`, `POST /api/v1/logs/upload`, `GET /api/v1/logs`, `GET /api/v1/logs/{log_id}`.
- Detection: `POST /api/v1/detections`, `GET /api/v1/threats`, `GET /api/v1/threats/{threat_id}`.
- Risk: `GET /api/v1/risk-scores`, `GET /api/v1/risk-scores/{risk_score_id}`.
- Alerts: `GET /api/v1/alerts`, `GET /api/v1/alerts/{alert_id}`, `PATCH /api/v1/alerts/{alert_id}`, alert history, and recommendation completion.
- SOC events: `POST /api/v1/logs`, `GET /api/v1/logs/events` with validated IPv4/IPv6 addresses and severity filters.
- Incidents: `POST /api/v1/incidents`, `GET /api/v1/incidents`, `GET /api/v1/incidents/{incident_id}`, `PATCH /api/v1/incidents/{incident_id}`.
- Dashboard: `GET /api/v1/dashboard/summary`, `/trends`, `/risk-distribution`.

`REDIS_URL` is optional. To enable Redis, set `REDIS_URL=redis://redis:6379/0` in the root `.env` and run `docker compose --profile cache up --build`; the API stays available if Redis is unavailable.

Successful API responses use `{ "success": true, "message": "Operation completed", "data": ... }`. Errors use `{ "success": false, "message": ..., "errors": [...] }`; request IDs are returned in `X-Request-ID`.

## Tests

Run `pytest` from this directory. API/unit tests use an isolated in-memory SQLite database. The opt-in MySQL constraint/transaction integration test runs only when `MYSQL_TEST_DATABASE_URL` points to a migrated, disposable database whose name contains `test`; it is skipped otherwise. Install dev dependencies with `pip install -e '.[dev]'` to report coverage using `pytest --cov=app --cov-report=term-missing`.

Schema changes are tracked with Alembic migrations in `migrations/`. Back up the database before applying production migrations.
