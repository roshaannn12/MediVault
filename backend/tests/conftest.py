"""Shared pytest fixtures using an isolated PostgreSQL test database.

Never modifies, truncates, or resets the development database configured in .env.
"""
from collections.abc import Generator
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import settings
from app.core.database import Base, get_db
import app.models  # noqa: F401
from app.main import app as fastapi_app
from app.services.email_service import LocalDevelopmentEmailService, get_email_service
from app.services.rate_limiter import (
    InMemoryRateLimiter,
    get_change_password_rate_limiter,
    get_forgot_password_rate_limiter,
    get_login_rate_limiter,
    get_resend_rate_limiter,
    get_reset_password_rate_limiter,
)

TEST_DB_NAME = "medivault_test"


def _build_db_url(db_name: str) -> str:
    url = URL.create(
        drivername="postgresql+psycopg",
        username=settings.POSTGRES_USER,
        password=settings.POSTGRES_PASSWORD,
        host=settings.POSTGRES_HOST,
        port=settings.POSTGRES_PORT,
        database=db_name,
    )
    return url.render_as_string(hide_password=False)


@pytest.fixture(scope="session")
def test_engine():
    """Provision an isolated PostgreSQL test database distinct from the dev DB."""
    assert TEST_DB_NAME != settings.POSTGRES_DB, (
        "Test database name must never equal the development database name."
    )

    admin_engine = create_engine(_build_db_url("postgres"), isolation_level="AUTOCOMMIT")
    with admin_engine.connect() as conn:
        exists = conn.scalar(
            text("SELECT 1 FROM pg_database WHERE datname = :name"),
            {"name": TEST_DB_NAME},
        )
        if not exists:
            conn.execute(text(f'CREATE DATABASE "{TEST_DB_NAME}"'))
    admin_engine.dispose()

    engine = create_engine(_build_db_url(TEST_DB_NAME), pool_pre_ping=True)
    assert engine.url.database == TEST_DB_NAME

    with engine.begin() as conn:
        conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector"))

    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)

    yield engine

    engine.dispose()


@pytest.fixture(scope="function")
def db_session(test_engine) -> Generator[Session, None, None]:
    """Provide a clean PostgreSQL session per test and truncate all test tables afterward."""
    TestingSessionLocal = sessionmaker(
        autocommit=False,
        autoflush=False,
        bind=test_engine,
    )
    session = TestingSessionLocal()
    try:
        yield session
    finally:
        session.close()
        with test_engine.begin() as conn:
            table_names = ", ".join(
                f'"{table.name}"' for table in reversed(Base.metadata.sorted_tables)
            )
            if table_names:
                conn.execute(text(f"TRUNCATE TABLE {table_names} RESTART IDENTITY CASCADE"))


@pytest.fixture(scope="function")
def dev_email_service() -> LocalDevelopmentEmailService:
    """Isolated local development email outbox per test."""
    service = LocalDevelopmentEmailService()
    service.clear_outbox()
    return service


@pytest.fixture(scope="function")
def rate_limiter() -> InMemoryRateLimiter:
    """Isolated in-memory rate limiter for resend-verification per test."""
    limiter = InMemoryRateLimiter()
    limiter.reset()
    return limiter


@pytest.fixture(scope="function")
def login_rate_limiter() -> InMemoryRateLimiter:
    """Isolated in-memory rate limiter for login per test."""
    limiter = InMemoryRateLimiter()
    limiter.reset()
    return limiter


@pytest.fixture(scope="function")
def forgot_password_rate_limiter() -> InMemoryRateLimiter:
    limiter = InMemoryRateLimiter()
    limiter.reset()
    return limiter


@pytest.fixture(scope="function")
def reset_password_rate_limiter() -> InMemoryRateLimiter:
    limiter = InMemoryRateLimiter()
    limiter.reset()
    return limiter


@pytest.fixture(scope="function")
def change_password_rate_limiter() -> InMemoryRateLimiter:
    limiter = InMemoryRateLimiter()
    limiter.reset()
    return limiter


@pytest.fixture(scope="function")
def auth_client(
    db_session: Session,
    dev_email_service: LocalDevelopmentEmailService,
    rate_limiter: InMemoryRateLimiter,
    login_rate_limiter: InMemoryRateLimiter,
    forgot_password_rate_limiter: InMemoryRateLimiter,
    reset_password_rate_limiter: InMemoryRateLimiter,
    change_password_rate_limiter: InMemoryRateLimiter,
) -> Generator[TestClient, None, None]:
    """FastAPI TestClient wired to the isolated test DB, email outbox, and rate limiters."""

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    fastapi_app.dependency_overrides[get_db] = _override_get_db
    fastapi_app.dependency_overrides[get_email_service] = lambda: dev_email_service
    fastapi_app.dependency_overrides[get_resend_rate_limiter] = lambda: rate_limiter
    fastapi_app.dependency_overrides[get_login_rate_limiter] = lambda: login_rate_limiter
    fastapi_app.dependency_overrides[get_forgot_password_rate_limiter] = lambda: forgot_password_rate_limiter
    fastapi_app.dependency_overrides[get_reset_password_rate_limiter] = lambda: reset_password_rate_limiter
    fastapi_app.dependency_overrides[get_change_password_rate_limiter] = lambda: change_password_rate_limiter

    with TestClient(fastapi_app) as client:
        yield client

    fastapi_app.dependency_overrides.clear()
