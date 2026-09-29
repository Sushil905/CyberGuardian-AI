# Installation guide

## Prerequisites

- Go (for the API; implementation is in progress)
- Python 3.11+ for the separate ML scripts
- MySQL 8+ and MySQL Workbench
- Node.js LTS when the React frontend is added

## MySQL setup

1. Start or connect to a MySQL 8 server.
2. Open `database/schema.sql` in MySQL Workbench and run it.
3. Create an application user and grant it privileges on the `cyberguardian` database.
4. Set `DATABASE_URL` in the API environment to `mysql://...` according to the Go service's configuration when it is added. URL-encode special characters in credentials.

Do not use root credentials in the API. Keep `.env` local; `.env.example` contains placeholders only.

## API status

The API scaffold in `backend/` is currently being migrated from Python to Go. A final Go run/build command and environment variable list will be documented when that migration is in place. Until then, see `backend/README.md` for the current scaffold notes.

## ML scripts

Install backend Python dependencies from `backend/` with `pip install -e .`, then follow `ml/README.md` to train or run the Isolation Forest scripts. Training requires a representative CSV or JSON dataset; no trained model is committed.
