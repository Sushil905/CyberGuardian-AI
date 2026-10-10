# API outline

The API uses JSON request/response bodies except for multipart log uploads. Successful responses follow `{ "success": true, "message": "Operation completed", "data": ... }`; errors follow `{ "success": false, "message": ..., "errors": [...] }`. Protected endpoints use `Authorization: Bearer <access-token>`. Collection routes are paginated where appropriate and use ISO 8601 timestamps. OpenAPI/Swagger is available at `/docs`.

| Method | Path | Access | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/auth/register` | Public | Register as Security Analyst |
| `POST` | `/api/v1/auth/login` | Public | Authenticate and issue JWT |
| `POST` | `/api/v1/auth/refresh` | Public with refresh token | Rotate refresh token and issue a new access token |
| `POST` | `/api/v1/auth/logout` | Public with refresh token | Revoke the refresh-token family |
| `GET` | `/api/v1/auth/me` | Authenticated | Get current account |
| `GET` | `/api/v1/auth/profile` | Authenticated | Get current account profile |
| `GET` | `/api/v1/users` | Admin | List users |
| `POST` | `/api/v1/users` | Admin | Create user |
| `PATCH` | `/api/v1/users/{id}` | Admin | Update role or account state |
| `POST` | `/api/v1/logs/upload` | Authenticated | Upload CSV or JSON logs |
| `POST` | `/api/v1/logs` | Authenticated | Ingest a validated normalized SOC event and evaluate detection rules |
| `GET` | `/api/v1/logs/events` | Authenticated | Filter normalized SOC events by IP, severity, and event type |
| `GET` | `/api/v1/logs` | Authenticated | Search and filter logs |
| `GET` | `/api/v1/logs/{id}` | Authenticated | Get a log and original event |
| `POST` | `/api/v1/detections` | Authenticated | Run anomaly detection on recent or selected logs |
| `GET` | `/api/v1/threats` | Authenticated | List detections |
| `GET` | `/api/v1/threats/{id}` | Authenticated | Get detection details |
| `GET` | `/api/v1/risk-scores` | Authenticated | List risk scores |
| `GET` | `/api/v1/risk-scores/{id}` | Authenticated | Get score and factors |
| `GET` | `/api/v1/alerts` | Authenticated | List and filter alerts |
| `GET` | `/api/v1/alerts/{id}` | Authenticated | Get alert, history, recommendations |
| `PATCH` | `/api/v1/alerts/{id}` | Analyst/Admin | Update alert status or assignment |
| `GET` | `/api/v1/alerts/{id}/history` | Authenticated | Get alert status history |
| `PATCH` | `/api/v1/alerts/{id}/recommendations/{recommendation_id}` | Authenticated | Mark a response recommendation complete or reopen it |
| `GET` | `/api/v1/dashboard/summary` | Authenticated | Dashboard counts |
| `GET` | `/api/v1/dashboard/trends` | Authenticated | Daily log/threat/alert counts |
| `GET` | `/api/v1/dashboard/risk-distribution` | Authenticated | Counts by severity |
| `POST` | `/api/v1/incidents` | Authenticated | Create an incident from an alert |
| `GET` | `/api/v1/incidents` | Authenticated | List incidents with pagination and status filter |
| `GET` | `/api/v1/incidents/{id}` | Authenticated | Get incident details |
| `PATCH` | `/api/v1/incidents/{id}` | Authenticated | Update assignment, response action, or status |

Expected errors use standard HTTP status codes: `400` malformed input, `401` unauthenticated, `403` insufficient role, `404` resource missing, `409` conflict, `413` upload too large, and `422` validation failure.
