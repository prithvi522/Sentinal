import pytest
from sqlalchemy import Column, DateTime, Float, Integer, JSON, MetaData, String, Table, inspect
from sqlalchemy import create_engine, text

from app.db.migrations import (
    downgrade_unidirectional_flow_duration_nullable,
    ensure_unidirectional_flow_duration_nullable,
)
from app.models.unidirectional import UnidirectionalFlow


def test_flow_duration_migration_preserves_rows_and_allows_unavailable_measurements(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'legacy-flow-duration.sqlite'}")
    metadata = MetaData()
    legacy = Table(
        "unidirectional_flows",
        metadata,
        Column("id", Integer, primary_key=True),
        Column("flow_id", String(64), unique=True),
        Column("timestamp", DateTime, nullable=False),
        Column("source_ip", String(64), nullable=False),
        Column("destination_ip", String(64), nullable=False),
        Column("protocol", String(16), nullable=False),
        Column("packet_count", Integer, nullable=False),
        Column("byte_count", Integer, nullable=False),
        Column("duration_seconds", Float, nullable=False),
        Column("features", JSON, nullable=False),
    )
    try:
        legacy.create(engine)
        for index in UnidirectionalFlow.__table__.indexes:
            from sqlalchemy import Index

            Index(
                index.name,
                *(legacy.c[column.name] for column in index.columns),
                unique=index.unique,
            ).create(engine)
        with engine.begin() as connection:
            connection.execute(text(
                "INSERT INTO unidirectional_flows "
                "(id, flow_id, timestamp, source_ip, destination_ip, protocol, packet_count, "
                "byte_count, duration_seconds, features) "
                "VALUES (1, 'existing-flow', '2026-01-01 00:00:00', '192.0.2.1', '198.51.100.1', "
                "'TCP', 2, 108, 0.05, '{\"source_provenance\": \"OFFLINE_REPLAY\"}')"
            ))

        ensure_unidirectional_flow_duration_nullable(engine)
        ensure_unidirectional_flow_duration_nullable(engine)

        duration = next(
            column for column in inspect(engine).get_columns("unidirectional_flows")
            if column["name"] == "duration_seconds"
        )
        assert duration["nullable"] is True
        assert {index["name"] for index in inspect(engine).get_indexes("unidirectional_flows")} == {
            index.name for index in UnidirectionalFlow.__table__.indexes
        }
        with engine.begin() as connection:
            existing = connection.execute(text(
                "SELECT flow_id, packet_count, byte_count, duration_seconds, features "
                "FROM unidirectional_flows WHERE id = 1"
            )).one()
            connection.execute(text(
                "INSERT INTO unidirectional_flows "
                "(id, flow_id, timestamp, source_ip, destination_ip, protocol, packet_count, "
                "byte_count, duration_seconds, features) "
                "VALUES (2, 'single-packet-flow', '2026-01-01 00:00:01', '192.0.2.2', '198.51.100.2', "
                "'TCP', 1, 54, NULL, '{}')"
            ))
            unavailable = connection.execute(text(
                "SELECT duration_seconds FROM unidirectional_flows WHERE id = 2"
            )).scalar_one_or_none()

        assert existing.flow_id == "existing-flow"
        assert existing.packet_count == 2
        assert existing.byte_count == 108
        assert existing.duration_seconds == 0.05
        assert '"source_provenance": "OFFLINE_REPLAY"' in existing.features
        assert unavailable is None
        with pytest.raises(RuntimeError, match="unavailable duration measurements"):
            downgrade_unidirectional_flow_duration_nullable(engine)
        assert next(
            column for column in inspect(engine).get_columns("unidirectional_flows")
            if column["name"] == "duration_seconds"
        )["nullable"] is True
    finally:
        engine.dispose()
