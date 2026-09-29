# CyberGuardian API — Authentication foundation

This module implements analyst registration, login, JWT bearer authentication, current-user lookup, role-aware authorization dependencies, and an optional environment-configured admin bootstrap. New public registrations are always Security Analysts; clients cannot assign themselves the Admin role.

## Run locally

1. Create a MySQL 8 database and account, then grant the account access to that database.
2. From `backend/`, create and activate a virtual environment and install the project: `pip install -e .`.
3. Copy `.env.example` to `.env`; set a unique random `JWT_SECRET_KEY` of at least 32 bytes and the MySQL `DATABASE_URL`.
4. Optionally set both bootstrap admin variables. The bootstrap account is only created when its email does not already exist.
5. Start the API with `uvicorn app.main:app --reload`.
6. Open `/docs` for the interactive API reference.

Create the schema by running `database/schema.sql` in MySQL Workbench before starting the API. Use versioned migrations before changing schema in shared or production environments.

## Authentication endpoints

- `POST /api/v1/auth/register` — register a Security Analyst; returns the created user without credentials.
- `POST /api/v1/auth/login` — accepts email/password; returns an access token and user profile.
- `GET /api/v1/auth/me` — returns the authenticated user's profile. Send `Authorization: Bearer <token>`.
- `POST /api/v1/logs/upload` — authenticated CSV or JSON log ingestion (10 MiB and 10,000 records per upload).
- `GET /api/v1/logs` — paginated log search by event type, username, IP, source, and time range.
- `GET /api/v1/logs/{log_id}` — retrieve a stored log and its original event payload.
- `GET /api/v1/dashboard/summary` — counts for logs, detected threats, open alerts, and critical unresolved alerts.
- `GET /api/v1/dashboard/trends?days=7` — daily counts for logs, threats, and alerts (1–90 days).
- `GET /api/v1/dashboard/risk-distribution` — counts grouped by severity.

The Isolation Forest training and inference scripts are in the repository-level `ml/` directory. See `ml/README.md` for training and prediction commands. Training creates a local `ml/model.pkl` artifact, which is excluded from source control.

Tokens expire after `ACCESS_TOKEN_EXPIRE_MINUTES` (30 by default). Passwords are stored as Argon2 hashes. The `require_roles(...)` dependency in `app/api/dependencies.py` is ready for Admin-only routes in later modules.

## Current scope

The authentication module intentionally does not add account recovery, refresh tokens, rate limiting, email verification, or a user management API; those need explicit product policies and can be added in integration work. Registration is open and grants analyst role. For a closed deployment, disable the registration route before exposing the API publicly.
