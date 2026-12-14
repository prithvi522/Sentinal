"""Small additive schema upgrades required by existing installations."""
from sqlalchemy import inspect
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError


def ensure_capture_directional_statistics_column(engine: Engine) -> None:
    """Add the nullable capture totals column without replacing existing rows."""
    inspector = inspect(engine)
    table_name = "traffic_captures"
    column_name = "directional_statistics"
    if not inspector.has_table(table_name):
        return
    if column_name in {column["name"] for column in inspector.get_columns(table_name)}:
        return

    preparer = engine.dialect.identifier_preparer
    table = preparer.quote(table_name)
    column = preparer.quote(column_name)
    try:
        with engine.begin() as connection:
            connection.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {column} JSON")
    except SQLAlchemyError:
        # A second worker may have applied the same additive change concurrently.
        refreshed = inspect(engine)
        if not refreshed.has_table(table_name) or column_name not in {
            item["name"] for item in refreshed.get_columns(table_name)
        }:
            raise
