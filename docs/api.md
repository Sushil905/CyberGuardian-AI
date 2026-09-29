# API outline

The API uses JSON request/response bodies except for multipart log uploads. Protected endpoints use `Authorization: Bearer <access-token>`. Collection routes should be paginated and use ISO 8601 timestamps. The Go implementation is in progress; these paths are the current API contract proposal.

| Method | Path | Access | Purpose |
|---|---|---|---|
| `POST` | `/api/v1/auth/register` | Public | Register as Security Analyst |
| `POST` | `/api/v1/auth/login` | Public | Authenticate and issue JWT |
| `GET` | `/api/v1/auth/me` | Authenticated | Get current account |
| `GET` | `/api/v1/users` | Admin | List users |
| `POST` | `/api/v1/users` | Admin | Create user |
| `PATCH` | `/api/v1/users/{id}` | Admin | Update role or account state |
| `POST` | `/api/v1/logs/upload` | Authenticated | Upload CSV or JSON logs |
| `GET` | `/api/v1/logs` | Authenticated | Search and filter logs |
| `GET` | `/api/v1/logs/{id}` | Authenticated | Get a log and original event |
| `POST` | `/api/v1/detections` | Analyst/Admin | Run anomaly detection |
| `GET` | `/api/v1/threats` | Authenticated | List detections |
| `GET` | `/api/v1/threats/{id}` | Authenticated | Get detection details |
| `GET` | `/api/v1/risk-scores` | Authenticated | List risk scores |
| `GET` | `/api/v1/risk-scores/{id}` | Authenticated | Get score and factors |
| `GET` | `/api/v1/alerts` | Authenticated | List and filter alerts |
| `GET` | `/api/v1/alerts/{id}` | Authenticated | Get alert, history, recommendations |
| `PATCH` | `/api/v1/alerts/{id}` | Analyst/Admin | Update alert status or assignment |
| `GET` | `/api/v1/dashboard/summary` | Authenticated | Dashboard counts |
| `GET` | `/api/v1/dashboard/trends` | Authenticated | Daily log/threat/alert counts |
| `GET` | `/api/v1/dashboard/risk-distribution` | Authenticated | Counts by severity |

Expected errors use standard HTTP status codes: `400` malformed input, `401` unauthenticated, `403` insufficient role, `404` resource missing, `409` conflict, `413` upload too large, and `422` validation failure. OpenAPI documentation will be added with the Go API implementation.
