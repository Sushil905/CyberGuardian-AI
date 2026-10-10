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
4. For an empty database, run `alembic upgrade head`. After creating all tables from `database/schema.sql`, run `alembic stamp 0006_rule_based_detection_alerts` instead.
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
- `BRUTE_FORCE_WINDOW_MINUTES` and `BRUTE_FORCE_THRESHOLD`: default 10 minutes and more than 5 confirmed failed authentication events.
- `PORT_SCAN_WINDOW_MINUTES` and `PORT_SCAN_THRESHOLD`: default 5 minutes and more than 20 unique destination ports.
- `SUSPICIOUS_LOGIN_WINDOW_MINUTES` and `SUSPICIOUS_LOGIN_THRESHOLD`: default 10 minutes and at least 3 failures before a successful login.
- `DETECTION_CONTEXT_MAX_LOGS`: maximum source-IP records loaded for an individual detection window (default 1000).
- `AI_PROVIDER`, `OLLAMA_BASE_URL`, `OLLAMA_MODEL`, `AI_REQUEST_TIMEOUT_SECONDS`: local Ollama analysis provider configuration. `OLLAMA_MODEL` must identify a model installed separately with Ollama.
- `BOOTSTRAP_ADMIN_EMAIL` and `BOOTSTRAP_ADMIN_PASSWORD`: optional initial Admin, set together.

Never use the MySQL root account from the API. Rotate credentials and signing secrets between environments.

## Main endpoints

- Authentication: `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `POST /api/v1/auth/refresh`, `POST /api/v1/auth/logout`, `GET /api/v1/auth/profile`.
- Logs: `POST /api/v1/logs`, `POST /api/v1/logs/bulk`, `POST /api/v1/logs/upload`, `GET /api/v1/logs`, `GET /api/v1/logs/{log_id}`.
- Detection: `POST /api/v1/detections`, `GET /api/v1/threats`, `GET /api/v1/threats/{threat_id}`.
- Rule-based detection: `GET /api/v1/detection/rules`, `GET /api/v1/detection/status`, and analyst/admin-only `POST /api/v1/detection/run` (maximum 500 candidates in a 24 hour interval).
- Risk: `GET /api/v1/risk-scores`, `GET /api/v1/risk-scores/{risk_score_id}`.
- Alerts: `GET /api/v1/alerts`, `GET /api/v1/alerts/{alert_id}`, `PATCH /api/v1/alerts/{alert_id}`, alert history, and recommendation completion.
- AI analysis: analyst/admin-only `POST /api/v1/ai/analyze/{alert_id}`. See [AI Threat Analyzer setup and limitations](../docs/ai-threat-analyzer.md).
- SOC events: `POST /api/v1/logs`, `GET /api/v1/logs/events` with validated IPv4/IPv6 addresses and severity filters.
- Incidents: `POST /api/v1/incidents`, `GET /api/v1/incidents`, `GET /api/v1/incidents/{incident_id}`, `PATCH /api/v1/incidents/{incident_id}`.
- Dashboard: `GET /api/v1/dashboard/summary`, `/trends`, `/risk-distribution`.

`REDIS_URL` is optional. To enable Redis, set `REDIS_URL=redis://redis:6379/0` in the root `.env` and run `docker compose --profile cache up --build`; the API stays available if Redis is unavailable.

Successful API responses use `{ "success": true, "message": "Operation completed", "data": ... }`. Errors use `{ "success": false, "message": ..., "errors": [...] }`; request IDs are returned in `X-Request-ID`.

## Rule-based detection behavior

The modular rules run after each log commit and can also be run over an explicitly bounded time interval with `POST /api/v1/detection/run`. A detection error is logged for operators while already-committed log ingestion still succeeds. This keeps ingestion reliable but means an operator may need to retry a failed interval. No worker queue or automatic response action is introduced.

Authentication rules only use exact normalized event types (`login_failed`, `failed_login`, `authentication_failed`, `auth_failure`, `login_failure`, `failed_authentication`, and successful equivalents). Generic `authentication` events do not qualify. If structured `outcome`, `result`, or `status` conflicts with the event type, the event is ignored. Port-scan rules use `firewall` category logs or explicit network event types in `system` logs. Suspicious-login alerts require the same source IP and username. Privilege escalation requires an explicit privilege/role-change event, an administrator-level target role, and a structured unauthorized or suspicious marker. No automatic remediation is attempted. Alerts are correlated with a hash of rule, source, identity, and a fixed UTC time bucket; a unique database constraint makes retries idempotent within that bucket, and the association table records supporting logs.

## Tests

Run `pytest` from this directory. API/unit tests use an isolated in-memory SQLite database. The opt-in MySQL constraint/transaction integration test runs only when `MYSQL_TEST_DATABASE_URL` points to a migrated, disposable database whose name contains `test`; it is skipped otherwise. Install dev dependencies with `pip install -e '.[dev]'` to report coverage using `pytest --cov=app --cov-report=term-missing`.

Schema changes are tracked with Alembic migrations in `migrations/`. Back up the database before applying production migrations.
