# Installation guide

## Prerequisites

- Python 3.11+ for the API and ML scripts
- MySQL 8+ and MySQL Workbench
- Node.js LTS when the React frontend is added

## MySQL setup

1. Start or connect to a MySQL 8 server.
2. Either create an empty `prjects` database, or open `database/schema.sql` in MySQL Workbench and run the full schema. If you run the full script, stamp it at `0005_security_log_ingestion`; for an empty schema, use `alembic upgrade head`. Existing databases at an earlier revision should run `alembic upgrade head`.
3. Create an application user and grant it privileges on the `prjects` database.
4. Set `DATABASE_URL` in `backend/.env` to a SQLAlchemy MySQL URL. URL-encode special characters in credentials.

Do not use root credentials in the API. Keep `.env` local; `.env.example` contains placeholders only.

## Run the API locally

From the repository root, create the backend environment file, configure the MySQL connection and a random JWT secret, then run:

```bash
cd backend
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
alembic upgrade head
uvicorn app.main:app --reload
```

OpenAPI documentation is served at `http://localhost:8000/docs`.

## Run with Docker

Copy the root `.env.example` to `.env` and `backend/.env.example` to `backend/.env`, update credentials and secrets, then run `docker compose up --build`. The API applies pending Alembic migrations after MySQL is ready.

## ML scripts

Install backend Python dependencies from `backend/` with `pip install -e .`, then follow `ml/README.md` to train or run the Isolation Forest scripts. Training requires a representative CSV or JSON dataset; no trained model is committed.
