from collections.abc import Generator
from sqlalchemy import create_engine
from sqlalchemy.orm import DeclarativeBase, sessionmaker, Session
from app.core.config import settings


# SQLAlchemy 2.0 Declarative Base
class Base(DeclarativeBase):
    pass


# Database engine using configured credentials and connection pooling
engine = create_engine(
    settings.SQLALCHEMY_DATABASE_URI,
    pool_pre_ping=True,
    pool_size=10,
    max_overflow=20,
)

# Session factory for synchronous sessions
SessionLocal = sessionmaker(
    autocommit=False,
    autoflush=False,
    bind=engine,
)


def get_db() -> Generator[Session, None, None]:
    """FastAPI dependency that provides a database session and guarantees closure."""
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

