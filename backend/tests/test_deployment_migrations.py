from __future__ import annotations

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.db.deployment_migrations import (
    LATEST_REVISION,
    MIGRATIONS,
    downgrade_database,
    migration_status,
    upgrade_database,
)
from app.db.session import Base
from app.models.user import User


def _engine(tmp_path):
    return create_engine("sqlite:///" + str(tmp_path / "deployment.sqlite").replace("\\", "/"))


def test_upgrade_creates_ordered_revision_history_and_is_repeatable(tmp_path):
    database = _engine(tmp_path)
    try:
        first = upgrade_database(database)
        assert first == [migration.revision_id for migration in MIGRATIONS]
        assert migration_status(database) == {
            "ready": True, "current_revision": LATEST_REVISION,
            "latest_revision": LATEST_REVISION, "pending_count": 0, "reason": None,
        }
        assert upgrade_database(database) == []
        tables = set(inspect(database).get_table_names())
        assert {
            "users", "traffic_captures", "sih_threat_intel_provider_rate_windows",
            "sih_threat_intel_correlation_job_metadata", "enforcement_operations",
            "sentinel_schema_migrations",
        }.issubset(tables)
    finally:
        database.dispose()


def test_upgrade_preserves_existing_user_data_and_supported_downgrade_is_one_step(tmp_path):
    database = _engine(tmp_path)
    factory = sessionmaker(bind=database)
    try:
        Base.metadata.create_all(database, tables=[User.__table__])
        with factory() as session:
            session.add(User(
                email="existing@example.test", full_name="Existing Account",
                password_hash="unmodified-hash", role="analyst", is_active=True,
            ))
            session.commit()

        upgrade_database(database)
        with factory() as session:
            existing = session.query(User).filter_by(email="existing@example.test").one()
            assert existing.password_hash == "unmodified-hash"
            assert existing.role == "analyst"

        previous = MIGRATIONS[-2].revision_id
        removed = downgrade_database(database, previous)
        assert removed == [MIGRATIONS[-1].revision_id]
        assert "enforcement_operations" in set(inspect(database).get_table_names())
        previous = MIGRATIONS[-3].revision_id
        removed = downgrade_database(database, previous)
        assert removed == [MIGRATIONS[-2].revision_id]
        assert "enforcement_operations" in set(inspect(database).get_table_names())
        previous = MIGRATIONS[-4].revision_id
        removed = downgrade_database(database, previous)
        assert removed == [MIGRATIONS[-3].revision_id]
        assert "enforcement_operations" not in set(inspect(database).get_table_names())
        assert migration_status(database)["current_revision"] == previous
        with factory() as session:
            assert session.query(User).filter_by(email="existing@example.test").count() == 1
    finally:
        database.dispose()


def test_downgrade_refuses_to_skip_revisions_or_cross_irreversible_history(tmp_path):
    database = _engine(tmp_path)
    try:
        upgrade_database(database)
        with pytest.raises(RuntimeError, match="one revision at a time"):
            downgrade_database(database, MIGRATIONS[-3].revision_id)
        assert migration_status(database)["current_revision"] == LATEST_REVISION
    finally:
        database.dispose()
