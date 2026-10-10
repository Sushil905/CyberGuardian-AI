# CyberGuardian AI

**Behavioral Threat Detection and Intelligent Incident Response Platform**

CyberGuardian AI ingests system and network logs, detects suspicious behavior, assigns explainable risk scores, and helps security analysts respond to incidents.

## Features

- JWT authentication with Admin and Security Analyst roles
- CSV/JSON log upload, parsing, search, and event details
- Isolation Forest and explainable signal-based threat detection
- Risk scores from 0–100 with Low, Medium, High, and Critical severity
- Alert investigation workflow, history, assignment, and recommendations
- Dashboard counts, daily trends, and risk distribution
- MySQL persistence through SQLAlchemy and Docker Compose support

## Technology

| Component | Technology |
|---|---|
| API | FastAPI, Python, SQLAlchemy |
| Database | MySQL 8+ |
| Detection | scikit-learn, pandas, NumPy |
| Frontend | React and Tailwind CSS (planned) |
| Deployment | Docker Compose |

## Repository structure

```text
backend/    FastAPI application, models, APIs, and tests
database/   MySQL schema and setup notes
ml/         Isolation Forest training and inference scripts
docs/       Architecture, API, database, installation, and roadmap
docker-compose.yml
```

## Quick start

1. Copy `.env.example` to `.env` and set local MySQL credentials.
2. Copy `backend/.env.example` to `backend/.env` and set a random `JWT_SECRET_KEY` of at least 32 bytes.
3. Start the services with `docker compose up --build`.
4. Open the API docs at `http://localhost:8000/docs`.

For local Python development or MySQL Workbench setup, see [Installation](docs/installation.md) and [Database setup](database/README.md).

## Tests

From `backend/`, install development dependencies and run the test suite:

```bash
pip install -e '.[dev]'
pytest
```

The API tests use an isolated SQLite database; runtime and deployment use MySQL.

## Documentation

- [System architecture](docs/architecture.md)
- [API endpoints](docs/api.md)
- [Database and ER description](docs/database-er.md)
- [Installation guide](docs/installation.md)
- [Development roadmap](docs/roadmap.md)
- [Isolation Forest module](ml/README.md)
- [AI Threat Analyzer and Ollama setup](docs/ai-threat-analyzer.md)

## Security notes

Do not commit `.env` files, real security logs, passwords, signing keys, or generated model artifacts. Use a dedicated MySQL application account and rotate secrets between environments. The Compose setup binds services to loopback for local development; deploy behind a TLS reverse proxy with production secrets and restricted CORS origins. The Isolation Forest output is an anomaly signal, not a calibrated probability; the risk engine applies explicit factors separately.

## GitHub About

Suggested description: **AI-powered cybersecurity platform for behavioral log analysis, anomaly detection, risk scoring, and incident response.**

Suggested topics: `cybersecurity`, `threat-detection`, `anomaly-detection`, `incident-response`, `machine-learning`, `isolation-forest`, `mysql`, `fastapi`, `react`, `final-year-project`.
