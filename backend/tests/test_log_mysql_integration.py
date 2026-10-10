"""Opt-in MySQL tests. Set MYSQL_TEST_DATABASE_URL to an isolated migrated test database."""

import os
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, delete, select, text
from sqlalchemy.orm import Session

from app.models.log import Log
from app.schemas.log import LogCreate
from app.services.log_service import DuplicateEventIdError, LogService

MYSQL_TEST_DATABASE_URL = os.getenv("MYSQL_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not MYSQL_TEST_DATABASE_URL,
    reason="MYSQL_TEST_DATABASE_URL is not configured; MySQL integration test not run",
)


def test_mysql_unique_event_ids_enforce_atomic_bulk_rollback():
    assert MYSQL_TEST_DATABASE_URL is not None
    engine = create_engine(MYSQL_TEST_DATABASE_URL, pool_pre_ping=True)
    database_name = engine.url.database or ""
    if "test" not in database_name.lower():
        engine.dispose()
        pytest.fail("MYSQL_TEST_DATABASE_URL must target a database with 'test' in its name")

    event_id = f"mysql-test-{uuid4()}"
    payload = LogCreate(
        event_id=event_id,
        category="authentication",
        event_type="failed_login",
        severity="high",
    )
    try:
        with engine.connect() as connection:
            revision = connection.execute(
                text("SELECT version_num FROM alembic_version")
            ).scalar_one()
            assert revision == "0005_security_log_ingestion"

        with Session(engine) as session:
            service = LogService(session)
            with pytest.raises(DuplicateEventIdError):
                service.ingest_many([payload, payload], uploaded_by=None)

        with Session(engine) as session:
            assert session.scalar(select(Log.id).where(Log.event_id == event_id)) is None
    finally:
        with Session(engine) as session:
            session.execute(delete(Log).where(Log.event_id == event_id))
            session.commit()
        engine.dispose()
