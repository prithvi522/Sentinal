from sqlalchemy import create_engine
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Callable, Iterator

from sqlalchemy.orm import Session, declarative_base, sessionmaker

from app.core.config import settings


database_url = settings.database_url
if settings.environment == "development" and "@db:" in database_url:
    database_url = "sqlite:///./dev.db"

is_sqlite = database_url.startswith("sqlite")
engine_kwargs = (
    {"connect_args": {"check_same_thread": False, "timeout": settings.database_pool_timeout_seconds}}
    if is_sqlite else {
        "pool_size": settings.database_pool_size,
        "max_overflow": settings.database_max_overflow,
        "pool_timeout": settings.database_pool_timeout_seconds,
        "pool_recycle": settings.database_pool_recycle_seconds,
    }
)


engine = create_engine(database_url, pool_pre_ping=True, **engine_kwargs)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()

_session_factory_override: ContextVar[Callable[[], Session] | None] = ContextVar(
    "sentinel_session_factory_override", default=None,
)


def contextual_session_factory(default_factory: Callable[[], Session]) -> Callable[[], Session]:
    """Return a session factory that honors a context-local isolated override."""
    def create_session() -> Session:
        selected = _session_factory_override.get() or default_factory
        return selected()

    return create_session


@contextmanager
def bind_session_factory(factory: Callable[[], Session]) -> Iterator[None]:
    """Bind sessions created in this execution context to an isolated database."""
    token = _session_factory_override.set(factory)
    try:
        yield
    finally:
        _session_factory_override.reset(token)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
