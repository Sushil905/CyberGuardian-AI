# Development roadmap

Implementation is delivered in small, reviewable modules. The backend target is Go, the database is MySQL, and the isolated ML utilities use Python.

1. **Authentication** — Go registration/login, JWT, role checks, password hashing, and admin bootstrap.
2. **Database** — Go persistence layer and schema integration for the existing MySQL schema.
3. **Log Management** — CSV/JSON validation, normalization, upload, search, and detail retrieval.
4. **Dashboard** — summary, daily trends, and severity analytics endpoints.
5. **ML Module** — feature review, Isolation Forest training/inference, and API integration boundary.
6. **Risk Engine** — explainable factor aggregation, 0–100 bounds, severity rules, and threshold configuration.
7. **Alerts** — alert creation, assignment, status transitions, history, and response recommendations.
8. **Final Integration** — React pages, Docker configuration, documentation, and end-to-end verification.

## Team contribution workflow

- Pull the latest `main` before starting a task.
- Create one branch per feature or fix, for example `feature/log-upload`.
- Keep commits focused and open a pull request for review before merging.
- Do not commit local secrets, live logs, database dumps, or generated model binaries.
- Coordinate changes to database schema and API contracts with the team before merging.
