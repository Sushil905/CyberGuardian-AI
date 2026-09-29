# MySQL database setup

## MySQL Workbench

1. Open `database/schema.sql` in MySQL Workbench.
2. Connect to your MySQL 8.0+ server.
3. Execute the script. It creates the `cyberguardian` schema and all tables; `IF NOT EXISTS` makes rerunning it safe for existing tables.
4. Create a dedicated MySQL application user and grant it privileges on `cyberguardian.*` (avoid using the server's root account from the API).
5. Set `DATABASE_URL` in `backend/.env` to `mysql+pymysql://<user>:<password>@<host>:3306/cyberguardian?charset=utf8mb4`. URL-encode special characters in the password.

The schema aligns `users` with the Authentication module. Application-generated primary keys use UUID strings (`VARCHAR(36)`). Event-specific source fields are kept in MySQL `JSON` columns, while common search fields have regular indexes.

## Tables

- `users`: accounts and roles.
- `logs`: normalized searchable fields plus the original JSON event.
- `threats`: anomaly findings tied to source logs.
- `risk_scores`: bounded 0–100 score and severity per finding.
- `alerts`: alert state, assignment, and one alert per risk score.
- `alert_history`: status change audit trail.
- `recommendations`: response guidance attached to an alert.

For a fresh local database, run the SQL before starting the API. The API must not connect as MySQL `root` in a deployed environment.
