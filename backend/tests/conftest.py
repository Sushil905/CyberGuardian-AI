import os
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from collections.abc import Generator

import app.models  # noqa: F401
from app.db import Base, get_db
from app.main import app
from app.core.config import settings

# Force the attribute onto the singleton for tests
setattr(settings, "public_registration_enabled", True)

os.environ["JWT_SECRET_KEY"] = "test-only-signing-secret-with-at-least-32-bytes"
os.environ["DATABASE_URL"] = "sqlite+pysqlite:///:memory:"

@pytest.fixture
def test_session_factory() -> Generator[sessionmaker, None, None]:
    engine = create_engine(
        "sqlite+pysqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(bind=engine)
    test_session = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    yield test_session

    Base.metadata.drop_all(bind=engine)
    engine.dispose()


@pytest.fixture
def client(test_session_factory) -> Generator[TestClient, None, None]:
    def override_get_db():
        session = test_session_factory()
        try:
            yield session
        finally:
            session.close()

    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as test_client:
        yield test_client
    app.dependency_overrides.clear()
