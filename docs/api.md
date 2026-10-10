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
| `POST` | `/api/v1/logs` | Authenticated | Ingest one validated security log |
| `POST` | `/api/v1/logs/bulk` | Authenticated | Atomically ingest a batch of security logs |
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

Expected errors use standard HTTP status codes: `400` malformed input, `401` unauthenticated, `403` insufficient role, `404` resource missing, `409` duplicate event ID, `413` request/upload too large, and `422` validation failure.

## Security log ingestion

All three log APIs require an Analyst or Admin access token in `Authorization: Bearer <access-token>`. They accept the `authentication`, `firewall`, `system`, or `application` category and `low`, `medium`, `high`, or `critical` severity. IP addresses must be valid IPv4/IPv6 values; ports must be integers from 1 through 65535. `timestamp`, when present, must include a timezone and is stored in UTC. If omitted, the service uses the current UTC time for the event timestamp. The database generates `created_at` independently as the ingestion time. `raw_log` and `metadata` are optional JSON objects and share the per-record limit configured by `LOG_MAX_JSON_BYTES` (default 16 KiB).

```bash
curl -X POST http://localhost:8000/api/v1/logs \
  -H 'Authorization: Bearer <access-token>' \
  -H 'Content-Type: application/json' \
  -d '{"category":"authentication","event_type":"failed_login","severity":"high","source_ip":"192.168.1.25","destination_ip":"192.168.1.10","source_port":51824,"destination_port":443,"message":"Repeated failed login attempts","timestamp":"2026-10-10T14:30:00Z","raw_log":{"username":"test_user","result":"failure"},"metadata":{"hostname":"endpoint-01"}}'
```

`event_id` is optional. A MySQL unique constraint provides persistent deduplication: repeating an ID returns `409 Conflict`. In a bulk request, any duplicate ID rolls back the whole batch. Bulk batches contain at least one log and default to a maximum of 500; `LOG_BULK_MAX_RECORDS` can lower or raise this limit up to 10,000. Bulk ingestion is transactional and returns `201` with the accepted count and new IDs.

`GET /api/v1/logs` filters at the database by `category`, `severity`, `event_type`, `source_ip`, and inclusive `start_date`/`end_date` event timestamps. Date values should be ISO 8601; naive query dates are treated as UTC. Use `page` (default 1), `page_size` (default 20, maximum 100), and `sort_order=asc|desc` (default `desc`). Ties are ordered by log ID for stable paging. The response includes `items` and `pagination` (`page`, `page_size`, `total_items`, `total_pages`); the previous `total`, `limit`, and `offset` fields remain for compatibility. An empty match returns an empty `items` array and zero total pages. The older `limit`, `offset`, `start_time`, and `end_time` parameters are retained as compatibility aliases.

```bash
curl -H 'Authorization: Bearer <access-token>' \
  'http://localhost:8000/api/v1/logs?category=authentication&severity=high&page=1&page_size=20&sort_order=desc'

curl -H 'Authorization: Bearer <access-token>' \
  'http://localhost:8000/api/v1/logs/123e4567-e89b-12d3-a456-426614174000'

curl -X POST http://localhost:8000/api/v1/logs/bulk \
  -H 'Authorization: Bearer <access-token>' \
  -H 'Content-Type: application/json' \
  -d '{"logs":[{"category":"authentication","event_type":"failed_login","severity":"medium","timestamp":"2026-10-10T14:30:00Z","raw_log":{"result":"failure"}},{"category":"firewall","event_type":"connection_blocked","severity":"high","source_ip":"2001:db8::1","destination_ip":"2001:db8::2","destination_port":443,"timestamp":"2026-10-10T14:31:00Z"}]}'
```

The existing individual SOC event route continues to call the pre-existing detection hook for backward compatibility. Bulk ingestion stores records only; threat analysis and automated remediation are not part of the log service.
