import pytest
from sqlalchemy import MetaData, String, create_engine, inspect

from app.db.migrations import downgrade_unidirectional_flow_id_width, ensure_unidirectional_flow_id_width
from app.models.unidirectional import UnidirectionalAlert, UnidirectionalFlow


def test_flow_id_width_migration_preserves_rows_and_accepts_window_suffixes(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'legacy-flow-id-width.sqlite'}")
    legacy_metadata = MetaData()
    flow_table = UnidirectionalFlow.__table__.to_metadata(legacy_metadata)
    alert_table = UnidirectionalAlert.__table__.to_metadata(legacy_metadata)
    flow_table.c.flow_id.type = String(64)
    alert_table.c.flow_id.type = String(64)
    old_flow_id = "f" * 64
    replay_flow_id = f"{old_flow_id}:window:0"
    try:
        legacy_metadata.create_all(engine)
        with engine.begin() as connection:
            connection.execute(flow_table.insert().values(
                id=1,
                flow_id=old_flow_id,
                source_ip="192.0.2.10",
                destination_ip="198.51.100.10",
                protocol="TCP",
                packet_count=2,
                byte_count=108,
                duration_seconds=0.05,
                features={"source_provenance": "OFFLINE_REPLAY"},
            ))
            connection.execute(alert_table.insert().values(
                id=1,
                alert_id="ALT-legacy",
                flow_id=old_flow_id,
                threat_class="SYN_FLOOD",
                severity="MEDIUM",
                confidence=0.7,
                risk_score=50,
                source_ip="192.0.2.10",
                destination_ip="198.51.100.10",
                protocol="TCP",
                evidence={"capture_id": "existing-capture"},
                detection_method="test-evidence",
                model_name="test-model",
            ))

        ensure_unidirectional_flow_id_width(engine)
        ensure_unidirectional_flow_id_width(engine)

        for table_name in ("unidirectional_flows", "unidirectional_alerts"):
            column = next(
                item for item in inspect(engine).get_columns(table_name) if item["name"] == "flow_id"
            )
            assert column["type"].length == 128
        with engine.begin() as connection:
            existing_flow = connection.execute(
                flow_table.select().where(flow_table.c.id == 1)
            ).mappings().one()
            existing_alert = connection.execute(
                alert_table.select().where(alert_table.c.id == 1)
            ).mappings().one()
            connection.execute(flow_table.insert().values(
                id=2,
                flow_id=replay_flow_id,
                source_ip="192.0.2.11",
                destination_ip="198.51.100.11",
                protocol="TCP",
                packet_count=1,
                byte_count=54,
                duration_seconds=None,
                features={"source_provenance": "OFFLINE_REPLAY"},
            ))
            connection.execute(alert_table.insert().values(
                id=2,
                alert_id="ALT-window",
                flow_id=replay_flow_id,
                threat_class="SYN_FLOOD",
                severity="MEDIUM",
                confidence=0.7,
                risk_score=50,
                source_ip="192.0.2.11",
                destination_ip="198.51.100.11",
                protocol="TCP",
                evidence={"capture_id": "replay-capture"},
                detection_method="test-evidence",
                model_name="test-model",
            ))
            stored_long_flow = connection.execute(
                flow_table.select().where(flow_table.c.id == 2)
            ).mappings().one()
            stored_long_alert = connection.execute(
                alert_table.select().where(alert_table.c.id == 2)
            ).mappings().one()

        assert existing_flow["flow_id"] == old_flow_id
        assert existing_alert["flow_id"] == old_flow_id
        assert existing_flow["features"]["source_provenance"] == "OFFLINE_REPLAY"
        assert stored_long_flow["flow_id"] == replay_flow_id
        assert stored_long_alert["flow_id"] == replay_flow_id
        with pytest.raises(RuntimeError, match="longer than 64 characters"):
            downgrade_unidirectional_flow_id_width(engine)
    finally:
        engine.dispose()
