"""Opt-in MySQL tests. Set MYSQL_TEST_DATABASE_URL to an isolated migrated test database."""

import os
import re
from uuid import uuid4

import pytest
from sqlalchemy import create_engine, make_url, select, text
from sqlalchemy.orm import Session

from app.models.log import Log
from app.schemas.log import LogCreate
from app.services.log_service import DuplicateEventIdError, LogService

MYSQL_TEST_DATABASE_URL = os.getenv("MYSQL_TEST_DATABASE_URL")
pytestmark = pytest.mark.skipif(
    not MYSQL_TEST_DATABASE_URL,
    reason="MYSQL_TEST_DATABASE_URL is not configured; MySQL integration test not run",
)


def _validated_test_url():
    """Reject non-local or non-dedicated targets before opening a connection."""
    assert MYSQL_TEST_DATABASE_URL is not None
    url = make_url(MYSQL_TEST_DATABASE_URL)
    database_name = url.database or ""
    is_test_database = bool(
        re.fullmatch(r"(?:test_[a-z0-9_]+|[a-z0-9_]+_test)", database_name.lower())
    )
    if url.drivername != "mysql+pymysql":
        pytest.fail("MYSQL_TEST_DATABASE_URL must use mysql+pymysql")
    if url.host not in {"localhost", "127.0.0.1", "::1"}:
        pytest.fail("MYSQL_TEST_DATABASE_URL must target a local MySQL server")
    if url.port != 3307:
        pytest.fail("MYSQL_TEST_DATABASE_URL must use the local Compose MySQL port 3307")
    if not is_test_database or database_name.lower() == "prjects":
        pytest.fail("MYSQL_TEST_DATABASE_URL must target a dedicated *_test or test_* database")
    return url


def test_mysql_unique_event_ids_enforce_atomic_bulk_rollback():
    test_url = _validated_test_url()
    engine = create_engine(test_url, pool_pre_ping=True)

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
            assert revision == "0007_ai_analysis_history"

        with Session(engine) as session:
            service = LogService(session)
            with pytest.raises(DuplicateEventIdError):
                service.ingest_many([payload, payload], uploaded_by=None)

        with Session(engine) as session:
            assert session.scalar(select(Log.id).where(Log.event_id == event_id)) is None
    finally:
        engine.dispose()
