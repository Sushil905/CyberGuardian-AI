# CyberGuardian AI

**Behavioral Threat Detection and Intelligent Incident Response Platform**

CyberGuardian AI is a final-year major project for ingesting system and network logs, identifying unusual activity, assigning risk, and helping analysts respond to security incidents.

> **Project status:** Work in progress. The MySQL schema and initial API/ML scaffolds are in the repository. The backend is being aligned to Go; the Isolation Forest tooling remains in Python.

## Planned capabilities

- JWT authentication with Admin and Security Analyst roles
- CSV and JSON log ingestion, search, and event details
- Isolation Forest anomaly detection
- Explainable 0–100 risk scores and Low / Medium / High / Critical severity
- Alert investigation workflow and response recommendations
- Dashboard analytics for event volume, threats, alerts, and risk distribution

## Technology

| Component | Technology |
|---|---|
| Backend API | Go (planned implementation) |
| Machine learning | Python, scikit-learn, pandas, NumPy |
| Database | MySQL 8+, managed with MySQL Workbench |
| Frontend | React and Tailwind CSS (planned) |
| Local deployment | Docker (planned) |

## Repository layout

```text
backend/    API scaffold and configuration
database/   MySQL schema and setup notes
ml/         Isolation Forest training and inference scripts
docs/       Architecture, API, database, installation, and roadmap
```

## Getting started

1. Install MySQL 8 or connect to a MySQL server.
2. Open `database/schema.sql` in MySQL Workbench and execute it.
3. Review [Installation](docs/installation.md) and [Backend setup](backend/README.md).
4. Review the project plan in [Development roadmap](docs/roadmap.md).

Database credentials and signing keys belong in local environment files. Do not commit `.env` files, passwords, tokens, or real security logs.

## Documentation

- [System architecture](docs/architecture.md)
- [Database and ER description](docs/database-er.md)
- [API outline](docs/api.md)
- [Installation guide](docs/installation.md)
- [Development roadmap](docs/roadmap.md)
- [MySQL Workbench schema setup](database/README.md)
- [Isolation Forest module](ml/README.md)

## Team workflow

Use feature branches and pull requests so team members can review changes before they reach `main`. Keep generated model artifacts and real log data out of Git. Add sample data only after removing identifying or sensitive information.

## Current scope notes

The initial Python API scaffold predates the Go backend decision and is scheduled for migration before backend feature work continues. API routes and database contracts may change as the Go service is implemented. The ML model artifact is generated from training data and is not included in the repository.

## Repository description

Suggested GitHub description: **AI-powered cybersecurity platform for behavioral log analysis, anomaly detection, risk scoring, and incident response.**

Suggested topics: `cybersecurity`, `threat-detection`, `anomaly-detection`, `incident-response`, `golang`, `machine-learning`, `isolation-forest`, `mysql`, `react`, `final-year-project`.
