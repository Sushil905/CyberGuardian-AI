# System architecture

CyberGuardian AI separates its web client, Go API, MySQL persistence, and Python ML utilities. The API owns authentication, validation, authorization, log persistence, threat/risk workflows, and dashboard aggregation. The ML module owns feature preparation and Isolation Forest training/inference; the API-to-ML integration will be selected during integration work.

```mermaid
flowchart LR
    Analyst[Admin / Security Analyst] --> Web[React + Tailwind frontend]
    Web -->|HTTPS + JWT| API[Go REST API]
    API --> Auth[Authentication and RBAC]
    API --> Logs[Log ingestion and search]
    API --> Detect[Detection orchestration]
    Detect --> ML[Python Isolation Forest]
    API --> Risk[Risk scoring]
    Risk --> Alerts[Alert lifecycle and recommendations]
    API --> Dashboard[Dashboard analytics]
    Auth --> DB[(MySQL)]
    Logs --> DB
    Detect --> DB
    Risk --> DB
    Alerts --> DB
    Dashboard --> DB
```

## Request flow

1. Users authenticate and receive a short-lived JWT. Protected API routes resolve the user and enforce role permissions.
2. Analysts upload CSV or JSON events. The API validates and normalizes common fields while retaining each original event in a JSON column.
3. Detection evaluates event features with Isolation Forest and records findings. A separate explainable risk engine converts threat factors into a bounded score and severity.
4. Scores over the configured threshold create alerts. Status changes, assignment, and recommendations are retained for investigation history.
5. The dashboard reads aggregate counts, trends, and severity distributions from MySQL.

## Design boundaries

- MySQL is the source of truth for users, logs, detections, scores, alerts, and response history.
- Raw event fields remain available for investigation; indexed normalized fields support common filters.
- The ML anomaly score is not itself the product risk score. Detection and risk scoring remain separate so the final score can include explainable rules.
- Generated model artifacts are versioned operational assets, not source code; do not load untrusted pickle files.
- API secrets, database credentials, and production CORS origins are configured through environment variables.

## Status

This is the target architecture. The repository currently contains the MySQL schema and initial Python API/ML scaffolds; the API scaffold is being migrated to Go before implementation proceeds.
