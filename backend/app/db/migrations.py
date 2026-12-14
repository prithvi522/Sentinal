"""Small additive schema upgrades required by existing installations."""
from sqlalchemy import MetaData, Table, inspect
from sqlalchemy.schema import CreateTable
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


def ensure_vulnerability_scan_owner_nullable(engine: Engine) -> None:
    """Allow deleted accounts to be detached while retaining vulnerability scan history."""
    table_name = "vulnerability_scans"
    inspector = inspect(engine)
    if not inspector.has_table(table_name):
        return
    user_id = next((column for column in inspector.get_columns(table_name) if column["name"] == "user_id"), None)
    if user_id is None or user_id["nullable"]:
        return

    if engine.dialect.name == "postgresql":
        with engine.begin() as connection:
            connection.exec_driver_sql("ALTER TABLE vulnerability_scans ALTER COLUMN user_id DROP NOT NULL")
        return
    if engine.dialect.name != "sqlite":
        raise RuntimeError(f"Cannot safely migrate {table_name}.user_id for database dialect {engine.dialect.name}.")

    from app.db.session import Base

    source_table = Base.metadata.tables.get(table_name)
    if source_table is None or source_table.c.user_id.nullable is not True:
        raise RuntimeError("VulnerabilityScan metadata must declare user_id nullable before migration.")
    existing_columns = {column["name"] for column in inspector.get_columns(table_name)}
    model_columns = {column.name for column in source_table.columns}
    if existing_columns != model_columns:
        raise RuntimeError("Cannot safely migrate vulnerability_scans because database columns differ from the model.")

    backup_name = "_vulnerability_scans_before_nullable_migration"
    if inspector.has_table(backup_name):
        raise RuntimeError(f"Refusing migration because temporary table {backup_name} already exists.")

    preparer = engine.dialect.identifier_preparer
    quoted_table = preparer.quote(table_name)
    quoted_backup = preparer.quote(backup_name)
    index_names = [item["name"] for item in inspector.get_indexes(table_name) if item.get("name")]
    column_names = [column.name for column in source_table.columns]
    quoted_columns = ", ".join(preparer.quote(name) for name in column_names)

    with engine.connect() as connection:
        connection.exec_driver_sql("PRAGMA foreign_keys=OFF")
        connection.commit()
        try:
            triggers = connection.exec_driver_sql(
                "SELECT name FROM sqlite_master WHERE type='trigger' AND tbl_name = ?",
                (table_name,),
            ).fetchall()
            connection.commit()
            if triggers:
                raise RuntimeError("Cannot safely migrate vulnerability_scans because table triggers exist.")
            with connection.begin():
                connection.exec_driver_sql(f"ALTER TABLE {quoted_table} RENAME TO {quoted_backup}")
                for index_name in index_names:
                    connection.exec_driver_sql(f"DROP INDEX {preparer.quote(index_name)}")
                source_table.create(connection, checkfirst=False)
                connection.exec_driver_sql(
                    f"INSERT INTO {quoted_table} ({quoted_columns}) SELECT {quoted_columns} FROM {quoted_backup}"
                )
                connection.exec_driver_sql(f"DROP TABLE {quoted_backup}")
        finally:
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")
            connection.commit()

    if not inspect(engine).get_columns(table_name):
        raise RuntimeError("Vulnerability scan migration did not recreate the table.")
