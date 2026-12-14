from sqlalchemy import create_engine, inspect

from app.db.migrations import ensure_capture_directional_statistics_column


def test_capture_directional_column_migration_preserves_existing_rows(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'legacy-captures.sqlite'}")
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "CREATE TABLE traffic_captures (capture_id VARCHAR(36) PRIMARY KEY, file_name VARCHAR(255))"
            )
            connection.exec_driver_sql(
                "INSERT INTO traffic_captures (capture_id, file_name) VALUES ('existing-id', 'old.pcap')"
            )

        ensure_capture_directional_statistics_column(engine)
        ensure_capture_directional_statistics_column(engine)

        assert "directional_statistics" in {
            column["name"] for column in inspect(engine).get_columns("traffic_captures")
        }
        with engine.connect() as connection:
            existing = connection.exec_driver_sql(
                "SELECT capture_id, file_name, directional_statistics FROM traffic_captures"
            ).one()
        assert existing == ("existing-id", "old.pcap", None)
    finally:
        engine.dispose()
