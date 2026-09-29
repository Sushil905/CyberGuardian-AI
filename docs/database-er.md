# Database schema and ER description

The canonical MySQL 8 schema is [`database/schema.sql`](../database/schema.sql). It uses InnoDB, `utf8mb4`, UUID strings stored as `VARCHAR(36)`, foreign keys, UTC-oriented `DATETIME` values, and indexes for common filters.

```mermaid
erDiagram
    USERS ||--o{ LOGS : uploads
    LOGS ||--o{ THREATS : produces
    THREATS ||--o{ RISK_SCORES : scored_as
    THREATS ||--o{ ALERTS : raises
    RISK_SCORES ||--o| ALERTS : triggers
    USERS ||--o{ ALERTS : assigned
    ALERTS ||--o{ ALERT_HISTORY : tracks
    USERS ||--o{ ALERT_HISTORY : changes
    ALERTS ||--o{ RECOMMENDATIONS : suggests
```

## Tables

- `users`: unique email, password hash, role, active state, and account timestamps.
- `logs`: uploader, source, event timestamp, normalized event fields, and original JSON event.
- `threats`: anomaly finding, event type, model score, feature values, and detector version.
- `risk_scores`: score from 0 to 100, severity, factor breakdown, and scoring version.
- `alerts`: threat and risk references, status, assignment, and lifecycle timestamps.
- `alert_history`: each status change, actor, optional note, and timestamp.
- `recommendations`: incident-response suggestions attached to an alert and completion time.

Deleting a source log cascades to its detections and dependent records. Deleting a user preserves logs and alert history while clearing optional user references. Use a dedicated application account rather than MySQL `root`.
