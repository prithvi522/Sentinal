"""Explicit, ordered deployment schema migrations for supported SQLAlchemy databases."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

from sqlalchemy import DateTime, MetaData, String, Table, Column, inspect, select, text
from sqlalchemy.engine import Engine

from app.db.session import Base


MIGRATION_TABLE_NAME = "sentinel_schema_migrations"
_migration_metadata = MetaData()
migration_table = Table(
    MIGRATION_TABLE_NAME,
    _migration_metadata,
    Column("revision_id", String(96), primary_key=True),
    Column("applied_at", DateTime(timezone=True), nullable=False),
)


@dataclass(frozen=True)
class Migration:
    revision_id: str
    down_revision: str | None
    upgrade: Callable[[Engine], None]
    downgrade: Callable[[Engine], None] | None = None


def _load_application_models() -> None:
    # Route imports are the existing model-registration path used by the app.
    # Importing the router has no startup/lifespan side effects.
    from app.api.v1 import router as _application_router  # noqa: F401


def _create_core_schema(engine: Engine) -> None:
    _load_application_models()
    reliability_tables = {
        "sih_threat_intel_provider_rate_windows",
        "sih_threat_intel_correlation_job_metadata",
        "sih_threat_intel_correlation_job_events",
    }
    Base.metadata.create_all(
        bind=engine,
        tables=[table for table in Base.metadata.sorted_tables if table.name not in reliability_tables],
    )


def _capture_directional_statistics(engine: Engine) -> None:
    from app.db.migrations import ensure_capture_directional_statistics_column
    ensure_capture_directional_statistics_column(engine)


def _vulnerability_scan_owner_nullable(engine: Engine) -> None:
    from app.db.migrations import ensure_vulnerability_scan_owner_nullable
    ensure_vulnerability_scan_owner_nullable(engine)


def _feature10_reliability(engine: Engine) -> None:
    from app.db.migrations import ensure_threat_intelligence_reliability_persistence
    ensure_threat_intelligence_reliability_persistence(engine)


def _enforcement_persistence(engine: Engine) -> None:
    from app.db.migrations import ensure_local_enforcement_persistence
    ensure_local_enforcement_persistence(engine)


def _unidirectional_flow_duration_nullable(engine: Engine) -> None:
    from app.db.migrations import ensure_unidirectional_flow_duration_nullable
    ensure_unidirectional_flow_duration_nullable(engine)


def _drop_unidirectional_flow_duration_nullable(engine: Engine) -> None:
    from app.db.migrations import downgrade_unidirectional_flow_duration_nullable
    downgrade_unidirectional_flow_duration_nullable(engine)


def _unidirectional_flow_id_width(engine: Engine) -> None:
    from app.db.migrations import ensure_unidirectional_flow_id_width
    ensure_unidirectional_flow_id_width(engine)


def _drop_unidirectional_flow_id_width(engine: Engine) -> None:
    from app.db.migrations import downgrade_unidirectional_flow_id_width
    downgrade_unidirectional_flow_id_width(engine)


def _drop_feature10_reliability(engine: Engine) -> None:
    from app.db.migrations import downgrade_threat_intelligence_reliability_persistence
    downgrade_threat_intelligence_reliability_persistence(engine)


def _drop_enforcement_persistence(engine: Engine) -> None:
    from app.db.migrations import downgrade_local_enforcement_persistence
    downgrade_local_enforcement_persistence(engine)


MIGRATIONS = (
    Migration("20261223_0001_core_schema", None, _create_core_schema),
    Migration("20261223_0002_capture_directional_statistics", "20261223_0001_core_schema", _capture_directional_statistics),
    Migration("20261223_0003_vulnerability_scan_owner_nullable", "20261223_0002_capture_directional_statistics", _vulnerability_scan_owner_nullable),
    Migration("20261223_0004_feature10_reliability", "20261223_0003_vulnerability_scan_owner_nullable",
              _feature10_reliability, _drop_feature10_reliability),
    Migration("20261223_0005_enforcement_persistence", "20261223_0004_feature10_reliability",
              _enforcement_persistence, _drop_enforcement_persistence),
    Migration("20261224_0006_unidirectional_flow_duration_nullable", "20261223_0005_enforcement_persistence",
              _unidirectional_flow_duration_nullable, _drop_unidirectional_flow_duration_nullable),
    Migration("20261224_0007_unidirectional_flow_id_width", "20261224_0006_unidirectional_flow_duration_nullable",
              _unidirectional_flow_id_width, _drop_unidirectional_flow_id_width),
)
LATEST_REVISION = MIGRATIONS[-1].revision_id
_REVISION_INDEX = {item.revision_id: index for index, item in enumerate(MIGRATIONS)}


def _migration_lock(engine: Engine):
    """Hold a cross-process PostgreSQL advisory lock for the full migration run."""
    from contextlib import contextmanager

    @contextmanager
    def locked():
        if engine.dialect.name != "postgresql":
            yield
            return
        with engine.connect() as connection:
            connection.execute(text("SELECT pg_advisory_lock(1397312837)"))
            try:
                yield
            finally:
                connection.execute(text("SELECT pg_advisory_unlock(1397312837)"))
                connection.commit()

    return locked()


def _ensure_migration_table(engine: Engine) -> None:
    if engine.dialect.name not in {"sqlite", "postgresql"}:
        raise RuntimeError(f"Deployment migrations do not support database dialect {engine.dialect.name}.")
    migration_table.create(engine, checkfirst=True)


def _applied_revisions(engine: Engine) -> list[str]:
    if not inspect(engine).has_table(MIGRATION_TABLE_NAME):
        return []
    with engine.connect() as connection:
        return list(connection.execute(
            select(migration_table.c.revision_id).order_by(migration_table.c.applied_at, migration_table.c.revision_id)
        ).scalars())


def migration_status(engine: Engine) -> dict[str, object]:
    """Return safe schema-version status without exposing connection details."""
    applied = _applied_revisions(engine)
    expected = [item.revision_id for item in MIGRATIONS]
    known_prefix = expected[:len(applied)]
    if applied != known_prefix:
        return {"ready": False, "current_revision": None, "latest_revision": LATEST_REVISION,
                "pending_count": None, "reason": "Migration history is unknown or out of order."}
    current = applied[-1] if applied else None
    return {"ready": current == LATEST_REVISION, "current_revision": current,
            "latest_revision": LATEST_REVISION, "pending_count": len(MIGRATIONS) - len(applied),
            "reason": None if current == LATEST_REVISION else "Explicit database migrations are pending."}


def is_schema_current(engine: Engine) -> bool:
    try:
        return bool(migration_status(engine)["ready"])
    except Exception:
        return False


def upgrade_database(engine: Engine) -> list[str]:
    """Apply each unapplied migration in order; every step is safe to retry."""
    with _migration_lock(engine):
        _ensure_migration_table(engine)
        applied = _applied_revisions(engine)
        expected = [item.revision_id for item in MIGRATIONS]
        if applied != expected[:len(applied)]:
            raise RuntimeError("Migration history is unknown or out of order; refusing automatic repair.")
        newly_applied = []
        for migration in MIGRATIONS[len(applied):]:
            migration.upgrade(engine)
            with engine.begin() as connection:
                connection.execute(migration_table.insert().values(
                    revision_id=migration.revision_id,
                    applied_at=datetime.now(timezone.utc),
                ))
            newly_applied.append(migration.revision_id)
        return newly_applied


def downgrade_database(engine: Engine, target_revision: str) -> list[str]:
    """Downgrade one revision only when its explicit safety guard permits it."""
    if target_revision and target_revision not in _REVISION_INDEX:
        raise RuntimeError("Unknown target migration revision.")
    with _migration_lock(engine):
        applied = _applied_revisions(engine)
        if applied != [item.revision_id for item in MIGRATIONS[:len(applied)]]:
            raise RuntimeError("Migration history is unknown or out of order; refusing downgrade.")
        target_index = _REVISION_INDEX[target_revision] if target_revision else -1
        if target_index != len(applied) - 2:
            raise RuntimeError("Downgrade exactly one revision at a time; core and historical migrations are irreversible.")
        migration = MIGRATIONS[len(applied) - 1]
        if migration.downgrade is None:
            raise RuntimeError(f"Migration {migration.revision_id} has no safe downgrade.")
        migration.downgrade(engine)
        with engine.begin() as connection:
            connection.execute(migration_table.delete().where(
                migration_table.c.revision_id == migration.revision_id,
            ))
        return [migration.revision_id]

