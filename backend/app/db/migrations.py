"""Small additive schema upgrades required by existing installations."""
import time

from sqlalchemy import CheckConstraint, MetaData, String, UniqueConstraint, event, func, inspect, select
from sqlalchemy.engine import Engine
from sqlalchemy.exc import SQLAlchemyError


_ENFORCEMENT_SUPPORTED_DIALECTS = {"sqlite", "postgresql"}


def _enable_sqlite_foreign_keys(dbapi_connection, _connection_record) -> None:
    cursor = dbapi_connection.cursor()
    cursor.execute("PRAGMA foreign_keys=ON")
    cursor.close()


def _enforcement_tables():
    # Imported lazily so the ordinary Base.metadata.create_all call does not
    # create these tables. The named migration below owns their lifecycle.
    from app.models.enforcement import (
        EnforcementApprovalRecord,
        EnforcementAuditEvent,
        EnforcementLeaseHandoffRecord,
        EnforcementOperationRecord,
        EnforcementPreviewRecord,
    )

    return (
        EnforcementPreviewRecord.__table__,
        EnforcementApprovalRecord.__table__,
        EnforcementOperationRecord.__table__,
        EnforcementAuditEvent.__table__,
        EnforcementLeaseHandoffRecord.__table__,
    )


def ensure_local_enforcement_persistence(engine: Engine) -> None:
    """Explicit additive migration for enforcement records, never Base.create_all."""
    if engine.dialect.name not in _ENFORCEMENT_SUPPORTED_DIALECTS:
        raise RuntimeError(
            f"Local enforcement persistence is unsupported for database dialect {engine.dialect.name}."
        )
    if not inspect(engine).has_table("users"):
        raise RuntimeError("Cannot create enforcement records before the users table exists.")
    if engine.dialect.name == "sqlite":
        if not event.contains(engine, "connect", _enable_sqlite_foreign_keys):
            event.listen(engine, "connect", _enable_sqlite_foreign_keys)
        # A connection may have been pooled before this migration installed
        # the listener; enable enforcement on the migration connection too.
        with engine.connect() as connection:
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")
            connection.commit()

    tables = _enforcement_tables()
    try:
        with engine.begin() as connection:
            for table in tables:
                table.create(bind=connection, checkfirst=True)
    except SQLAlchemyError:
        # Creation is idempotent. A concurrent startup may have created the
        # same table; accept only if all expected structures now exist.
        pass

    inspector = inspect(engine)
    for table in tables:
        if not inspector.has_table(table.name):
            raise RuntimeError(f"Enforcement schema migration did not create {table.name}.")
        actual_columns = {item["name"] for item in inspector.get_columns(table.name)}
        expected_columns = {column.name for column in table.columns}
        if not expected_columns.issubset(actual_columns):
            raise RuntimeError(f"Enforcement table {table.name} does not match the expected additive schema.")
        expected_fks = {
            (tuple(fk.parent.name for fk in constraint.elements), tuple(fk.target_fullname for fk in constraint.elements))
            for constraint in table.foreign_key_constraints
        }
        actual_fks = {
            (tuple(item["constrained_columns"]), tuple(f"{item['referred_table']}.{name}" for name in item["referred_columns"]))
            for item in inspector.get_foreign_keys(table.name)
        }
        if not expected_fks.issubset(actual_fks):
            raise RuntimeError(f"Enforcement table {table.name} is missing a required foreign key.")
        expected_uniques = {
            constraint.name for constraint in table.constraints
            if isinstance(constraint, UniqueConstraint) and constraint.name
        }
        actual_uniques = {item.get("name") for item in inspector.get_unique_constraints(table.name)}
        if not expected_uniques.issubset(actual_uniques):
            raise RuntimeError(f"Enforcement table {table.name} is missing a required unique constraint.")
        expected_checks = {
            constraint.name for constraint in table.constraints
            if isinstance(constraint, CheckConstraint) and constraint.name
        }
        actual_checks = {item.get("name") for item in inspector.get_check_constraints(table.name)}
        if not expected_checks.issubset(actual_checks):
            raise RuntimeError(f"Enforcement table {table.name} is missing a required check constraint.")
        expected_indexes = {index.name for index in table.indexes}
        actual_indexes = {item["name"] for item in inspector.get_indexes(table.name)}
        if not expected_indexes.issubset(actual_indexes):
            raise RuntimeError(f"Enforcement table {table.name} is missing a required index.")


def downgrade_local_enforcement_persistence(engine: Engine, *, allow_data_loss: bool = False) -> None:
    """Remove only Phase 3 tables; refuses non-empty tables by default."""
    if engine.dialect.name not in _ENFORCEMENT_SUPPORTED_DIALECTS:
        raise RuntimeError(
            f"Local enforcement persistence is unsupported for database dialect {engine.dialect.name}."
        )
    tables = _enforcement_tables()
    inspector = inspect(engine)
    present = [table for table in tables if inspector.has_table(table.name)]
    if not allow_data_loss:
        with engine.connect() as connection:
            non_empty = []
            for table in present:
                count = connection.execute(select(func.count()).select_from(table)).scalar_one()
                if count:
                    non_empty.append(table.name)
        if non_empty:
            raise RuntimeError(
                "Refusing to remove non-empty enforcement tables: " + ", ".join(non_empty)
            )
    with engine.begin() as connection:
        for table in reversed(present):
            table.drop(bind=connection, checkfirst=True)


def mark_persisted_enforcement_operations_unverified(engine: Engine, session_factory) -> int:
    """Fail safe after restart when the separately migrated schema exists."""
    if not inspect(engine).has_table("enforcement_operations"):
        return 0
    from app.services.enforcement.audit import SQLAlchemyEnforcementAuditStore

    with session_factory() as session:
        return SQLAlchemyEnforcementAuditStore(session).mark_interrupted_operations_unverified()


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


def ensure_unidirectional_flow_duration_nullable(engine: Engine) -> None:
    """Allow unavailable flow duration without changing existing measurements."""
    table_name = "unidirectional_flows"
    column_name = "duration_seconds"
    inspector = inspect(engine)
    if not inspector.has_table(table_name):
        return
    duration = next(
        (column for column in inspector.get_columns(table_name) if column["name"] == column_name),
        None,
    )
    if duration is None:
        raise RuntimeError("Cannot migrate unidirectional_flows without duration_seconds.")
    if duration["nullable"]:
        return

    if engine.dialect.name == "postgresql":
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE unidirectional_flows ALTER COLUMN duration_seconds DROP NOT NULL"
            )
    elif engine.dialect.name == "sqlite":
        from app.db.session import Base

        source_table = Base.metadata.tables.get(table_name)
        if source_table is None or source_table.c.duration_seconds.nullable is not True:
            raise RuntimeError(
                "UnidirectionalFlow metadata must declare duration_seconds nullable before migration."
            )
        existing_columns = {column["name"] for column in inspector.get_columns(table_name)}
        model_columns = {column.name for column in source_table.columns}
        if existing_columns != model_columns:
            raise RuntimeError(
                "Cannot safely migrate unidirectional_flows because database columns differ from the model."
            )

        backup_name = "_unidirectional_flows_before_nullable_migration"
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
                    raise RuntimeError(
                        "Cannot safely migrate unidirectional_flows because table triggers exist."
                    )
                with connection.begin():
                    connection.exec_driver_sql(f"ALTER TABLE {quoted_table} RENAME TO {quoted_backup}")
                    for index_name in index_names:
                        connection.exec_driver_sql(f"DROP INDEX {preparer.quote(index_name)}")
                    source_table.create(connection, checkfirst=False)
                    connection.exec_driver_sql(
                        f"INSERT INTO {quoted_table} ({quoted_columns}) "
                        f"SELECT {quoted_columns} FROM {quoted_backup}"
                    )
                    connection.exec_driver_sql(f"DROP TABLE {quoted_backup}")
            finally:
                connection.exec_driver_sql("PRAGMA foreign_keys=ON")
                connection.commit()
    else:
        raise RuntimeError(
            f"Cannot safely migrate {table_name}.{column_name} for database dialect {engine.dialect.name}."
        )

    migrated = next(
        (column for column in inspect(engine).get_columns(table_name) if column["name"] == column_name),
        None,
    )
    if migrated is None or not migrated["nullable"]:
        raise RuntimeError("Unidirectional flow duration migration did not make the field nullable.")


def downgrade_unidirectional_flow_duration_nullable(engine: Engine) -> None:
    """Restore the old constraint only when no unavailable values would be lost."""
    table_name = "unidirectional_flows"
    column_name = "duration_seconds"
    inspector = inspect(engine)
    if not inspector.has_table(table_name):
        return
    duration = next(
        (column for column in inspector.get_columns(table_name) if column["name"] == column_name),
        None,
    )
    if duration is None:
        raise RuntimeError("Cannot downgrade unidirectional_flows without duration_seconds.")
    if not duration["nullable"]:
        return
    with engine.connect() as connection:
        unavailable_count = connection.exec_driver_sql(
            "SELECT COUNT(*) FROM unidirectional_flows WHERE duration_seconds IS NULL"
        ).scalar_one()
    if unavailable_count:
        raise RuntimeError(
            "Cannot restore NOT NULL while unidirectional flow rows contain unavailable duration measurements."
        )

    if engine.dialect.name == "postgresql":
        with engine.begin() as connection:
            connection.exec_driver_sql(
                "ALTER TABLE unidirectional_flows ALTER COLUMN duration_seconds SET NOT NULL"
            )
        return
    if engine.dialect.name != "sqlite":
        raise RuntimeError(
            f"Cannot safely downgrade unidirectional_flows.duration_seconds for database dialect {engine.dialect.name}."
        )

    from app.db.session import Base

    source_table = Base.metadata.tables.get(table_name)
    if source_table is None:
        raise RuntimeError("UnidirectionalFlow metadata is unavailable for the guarded downgrade.")
    backup_name = "_unidirectional_flows_before_not_null_downgrade"
    if inspector.has_table(backup_name):
        raise RuntimeError(f"Refusing downgrade because temporary table {backup_name} already exists.")

    preparer = engine.dialect.identifier_preparer
    quoted_table = preparer.quote(table_name)
    quoted_backup = preparer.quote(backup_name)
    index_names = [item["name"] for item in inspector.get_indexes(table_name) if item.get("name")]
    column_names = [column.name for column in source_table.columns]
    quoted_columns = ", ".join(preparer.quote(name) for name in column_names)
    legacy_table = source_table.to_metadata(MetaData())
    legacy_table.c.duration_seconds.nullable = False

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
                raise RuntimeError(
                    "Cannot safely downgrade unidirectional_flows because table triggers exist."
                )
            with connection.begin():
                connection.exec_driver_sql(f"ALTER TABLE {quoted_table} RENAME TO {quoted_backup}")
                for index_name in index_names:
                    connection.exec_driver_sql(f"DROP INDEX {preparer.quote(index_name)}")
                legacy_table.create(connection, checkfirst=False)
                connection.exec_driver_sql(
                    f"INSERT INTO {quoted_table} ({quoted_columns}) "
                    f"SELECT {quoted_columns} FROM {quoted_backup}"
                )
                connection.exec_driver_sql(f"DROP TABLE {quoted_backup}")
        finally:
            connection.exec_driver_sql("PRAGMA foreign_keys=ON")
            connection.commit()

    migrated = next(
        (column for column in inspect(engine).get_columns(table_name) if column["name"] == column_name),
        None,
    )
    if migrated is None or migrated["nullable"]:
        raise RuntimeError("Unidirectional flow duration downgrade did not restore NOT NULL.")


def ensure_unidirectional_flow_id_width(engine: Engine) -> None:
    """Widen stored flow references so replay window suffixes fit in PostgreSQL."""
    from app.db.session import Base

    table_names = ("unidirectional_flows", "unidirectional_alerts")
    inspector = inspect(engine)
    pending: list[str] = []
    for table_name in table_names:
        if not inspector.has_table(table_name):
            continue
        column = next(
            (item for item in inspector.get_columns(table_name) if item["name"] == "flow_id"),
            None,
        )
        if column is None:
            raise RuntimeError(f"Cannot migrate {table_name} without flow_id.")
        if (getattr(column["type"], "length", None) or 0) < 128:
            pending.append(table_name)
    if not pending:
        return

    if engine.dialect.name == "postgresql":
        preparer = engine.dialect.identifier_preparer
        with engine.begin() as connection:
            for table_name in pending:
                connection.exec_driver_sql(
                    f"ALTER TABLE {preparer.quote(table_name)} "
                    f"ALTER COLUMN {preparer.quote('flow_id')} TYPE VARCHAR(128)"
                )
    elif engine.dialect.name == "sqlite":
        preparer = engine.dialect.identifier_preparer
        for table_name in pending:
            source_table = Base.metadata.tables.get(table_name)
            if source_table is None or getattr(source_table.c.flow_id.type, "length", None) != 128:
                raise RuntimeError(f"Model metadata must declare {table_name}.flow_id as VARCHAR(128).")
            existing_columns = {column["name"] for column in inspect(engine).get_columns(table_name)}
            model_columns = {column.name for column in source_table.columns}
            if existing_columns != model_columns:
                raise RuntimeError(f"Cannot safely migrate {table_name} because its columns differ from the model.")
            backup_name = f"_{table_name}_before_flow_id_width_migration"
            if inspect(engine).has_table(backup_name):
                raise RuntimeError(f"Refusing migration because temporary table {backup_name} already exists.")
            quoted_table = preparer.quote(table_name)
            quoted_backup = preparer.quote(backup_name)
            indexes = [item["name"] for item in inspect(engine).get_indexes(table_name) if item.get("name")]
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
                        raise RuntimeError(f"Cannot safely migrate {table_name} because table triggers exist.")
                    with connection.begin():
                        connection.exec_driver_sql(f"ALTER TABLE {quoted_table} RENAME TO {quoted_backup}")
                        for index_name in indexes:
                            connection.exec_driver_sql(f"DROP INDEX {preparer.quote(index_name)}")
                        source_table.create(connection, checkfirst=False)
                        connection.exec_driver_sql(
                            f"INSERT INTO {quoted_table} ({quoted_columns}) "
                            f"SELECT {quoted_columns} FROM {quoted_backup}"
                        )
                        connection.exec_driver_sql(f"DROP TABLE {quoted_backup}")
                finally:
                    connection.exec_driver_sql("PRAGMA foreign_keys=ON")
                    connection.commit()
    else:
        raise RuntimeError(f"Flow ID width migration is unsupported for database dialect {engine.dialect.name}.")

    refreshed = inspect(engine)
    for table_name in pending:
        column = next(
            (item for item in refreshed.get_columns(table_name) if item["name"] == "flow_id"),
            None,
        )
        if column is None or (getattr(column["type"], "length", None) or 0) < 128:
            raise RuntimeError(f"Flow ID width migration did not widen {table_name}.flow_id.")


def downgrade_unidirectional_flow_id_width(engine: Engine) -> None:
    """Restore 64-character columns only when no stored flow ID would be truncated."""
    from app.db.session import Base

    table_names = ("unidirectional_flows", "unidirectional_alerts")
    inspector = inspect(engine)
    pending: list[str] = []
    for table_name in table_names:
        if not inspector.has_table(table_name):
            continue
        column = next(
            (item for item in inspector.get_columns(table_name) if item["name"] == "flow_id"),
            None,
        )
        if column is None:
            raise RuntimeError(f"Cannot downgrade {table_name} without flow_id.")
        if (getattr(column["type"], "length", None) or 0) > 64:
            pending.append(table_name)
    if not pending:
        return

    with engine.connect() as connection:
        for table_name in pending:
            too_long = connection.exec_driver_sql(
                f"SELECT COUNT(*) FROM {engine.dialect.identifier_preparer.quote(table_name)} "
                "WHERE LENGTH(flow_id) > 64"
            ).scalar_one()
            if too_long:
                raise RuntimeError(
                    f"Cannot restore VARCHAR(64) while {table_name} contains flow IDs longer than 64 characters."
                )

    if engine.dialect.name == "postgresql":
        preparer = engine.dialect.identifier_preparer
        with engine.begin() as connection:
            for table_name in pending:
                connection.exec_driver_sql(
                    f"ALTER TABLE {preparer.quote(table_name)} "
                    f"ALTER COLUMN {preparer.quote('flow_id')} TYPE VARCHAR(64)"
                )
        return
    if engine.dialect.name != "sqlite":
        raise RuntimeError(f"Flow ID width downgrade is unsupported for database dialect {engine.dialect.name}.")

    preparer = engine.dialect.identifier_preparer
    for table_name in pending:
        source_table = Base.metadata.tables.get(table_name)
        if source_table is None:
            raise RuntimeError(f"Model metadata is unavailable for {table_name} flow ID downgrade.")
        backup_name = f"_{table_name}_before_flow_id_width_downgrade"
        if inspect(engine).has_table(backup_name):
            raise RuntimeError(f"Refusing downgrade because temporary table {backup_name} already exists.")
        legacy_table = source_table.to_metadata(MetaData())
        legacy_table.c.flow_id.type = String(64)
        quoted_table = preparer.quote(table_name)
        quoted_backup = preparer.quote(backup_name)
        indexes = [item["name"] for item in inspect(engine).get_indexes(table_name) if item.get("name")]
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
                    raise RuntimeError(f"Cannot safely downgrade {table_name} because table triggers exist.")
                with connection.begin():
                    connection.exec_driver_sql(f"ALTER TABLE {quoted_table} RENAME TO {quoted_backup}")
                    for index_name in indexes:
                        connection.exec_driver_sql(f"DROP INDEX {preparer.quote(index_name)}")
                    legacy_table.create(connection, checkfirst=False)
                    connection.exec_driver_sql(
                        f"INSERT INTO {quoted_table} ({quoted_columns}) "
                        f"SELECT {quoted_columns} FROM {quoted_backup}"
                    )
                    connection.exec_driver_sql(f"DROP TABLE {quoted_backup}")
            finally:
                connection.exec_driver_sql("PRAGMA foreign_keys=ON")
                connection.commit()

    refreshed = inspect(engine)
    for table_name in pending:
        column = next(item for item in refreshed.get_columns(table_name) if item["name"] == "flow_id")
        if (getattr(column["type"], "length", None) or 0) > 64:
            raise RuntimeError(f"Flow ID width downgrade did not restore {table_name}.flow_id.")


def _threat_intelligence_reliability_tables():
    from app.models.threat_intelligence_ioc import (
        ThreatIntelCorrelationJobEvent,
        ThreatIntelCorrelationJobMetadata,
        ThreatIntelProviderRateWindow,
    )

    return (
        ThreatIntelProviderRateWindow.__table__,
        ThreatIntelCorrelationJobMetadata.__table__,
        ThreatIntelCorrelationJobEvent.__table__,
    )


def ensure_threat_intelligence_reliability_persistence(engine: Engine) -> None:
    """Add Feature 10 shared-rate and durable-job tables without replacing data."""
    if engine.dialect.name not in _ENFORCEMENT_SUPPORTED_DIALECTS:
        raise RuntimeError(
            f"Threat intelligence reliability persistence is unsupported for database dialect {engine.dialect.name}."
        )
    if not inspect(engine).has_table("sih_threat_intel_correlation_jobs"):
        raise RuntimeError("Feature 10 core correlation jobs must exist before the reliability migration.")

    tables = _threat_intelligence_reliability_tables()
    try:
        with engine.begin() as connection:
            for table in tables:
                table.create(bind=connection, checkfirst=True)
    except SQLAlchemyError:
        # Worker startups may race through checkfirst. Accept a DDL conflict
        # only when another worker completed the full compatible migration.
        expected_names = {table.name for table in tables}
        for _ in range(20):
            if expected_names.issubset(set(inspect(engine).get_table_names())):
                break
            time.sleep(0.05)
        else:
            raise

    # The first Phase 8.1 deployment may already have created the durable
    # metadata table. Add worker lease columns in place so that upgrade does
    # not replace the table or discard stored job progress.
    metadata_table = next(table for table in tables
                          if table.name == "sih_threat_intel_correlation_job_metadata")
    preparer = engine.dialect.identifier_preparer
    quoted_table = preparer.quote(metadata_table.name)
    for column_name in ("worker_id", "worker_heartbeat_at"):
        with engine.begin() as connection:
            existing_columns = {item["name"] for item in inspect(connection).get_columns(metadata_table.name)}
            if column_name in existing_columns:
                continue
            column = metadata_table.c[column_name]
            quoted_column = preparer.quote(column_name)
            sql_type = column.type.compile(dialect=engine.dialect)
            if engine.dialect.name == "postgresql":
                connection.exec_driver_sql(
                    f"ALTER TABLE {quoted_table} ADD COLUMN IF NOT EXISTS {quoted_column} {sql_type}"
                )
            else:
                try:
                    connection.exec_driver_sql(
                        f"ALTER TABLE {quoted_table} ADD COLUMN {quoted_column} {sql_type}"
                    )
                except SQLAlchemyError:
                    # SQLite startup can race with another migration worker.
                    actual = {item["name"] for item in inspect(connection).get_columns(metadata_table.name)}
                    if column_name not in actual:
                        raise

    # A missing bucket is a startup/migration error at lookup time, so create
    # one durable provider-account scope for each supported provider.
    from app.models.threat_intelligence_ioc import ThreatIntelProviderRateWindow
    from datetime import datetime, timezone

    seed = [{"provider": provider, "window_started_at": datetime.now(timezone.utc).replace(tzinfo=None),
             "request_count": 0, "updated_at": datetime.now(timezone.utc).replace(tzinfo=None)}
            for provider in ("threatfox", "virustotal", "abuseipdb", "shodan")]
    if engine.dialect.name == "sqlite":
        from sqlalchemy.dialects.sqlite import insert
    else:
        from sqlalchemy.dialects.postgresql import insert
    with engine.begin() as connection:
        statement = insert(ThreatIntelProviderRateWindow.__table__).values(seed).on_conflict_do_nothing(
            index_elements=["provider"],
        )
        connection.execute(statement)

    inspector = inspect(engine)
    for table in tables:
        if not inspector.has_table(table.name):
            raise RuntimeError(f"Feature 10 reliability migration did not create {table.name}.")
        actual_columns = {item["name"] for item in inspector.get_columns(table.name)}
        if not {column.name for column in table.columns}.issubset(actual_columns):
            raise RuntimeError(f"Feature 10 reliability table {table.name} is missing expected columns.")
        expected_fks = {
            (tuple(element.parent.name for element in constraint.elements),
             tuple(element.target_fullname for element in constraint.elements))
            for constraint in table.foreign_key_constraints
        }
        actual_fks = {
            (tuple(item["constrained_columns"]),
             tuple(f"{item['referred_table']}.{name}" for name in item["referred_columns"]))
            for item in inspector.get_foreign_keys(table.name)
        }
        if not expected_fks.issubset(actual_fks):
            raise RuntimeError(f"Feature 10 reliability table {table.name} is missing a required foreign key.")
        expected_primary_key = tuple(column.name for column in table.primary_key.columns)
        actual_primary_key = tuple(inspector.get_pk_constraint(table.name).get("constrained_columns") or ())
        if expected_primary_key != actual_primary_key:
            raise RuntimeError(f"Feature 10 reliability table {table.name} is missing its primary key constraint.")
        expected_uniques = {
            tuple(column.name for column in constraint.columns)
            for constraint in table.constraints if isinstance(constraint, UniqueConstraint)
        }
        actual_uniques = {
            tuple(item.get("column_names") or ()) for item in inspector.get_unique_constraints(table.name)
        }
        if not expected_uniques.issubset(actual_uniques):
            raise RuntimeError(f"Feature 10 reliability table {table.name} is missing a required unique constraint.")
        expected_checks = {
            constraint.name for constraint in table.constraints
            if isinstance(constraint, CheckConstraint) and constraint.name
        }
        actual_checks = {item.get("name") for item in inspector.get_check_constraints(table.name)}
        if not expected_checks.issubset(actual_checks):
            raise RuntimeError(f"Feature 10 reliability table {table.name} is missing a required check constraint.")
        expected_indexes = {index.name for index in table.indexes}
        actual_indexes = {item["name"] for item in inspector.get_indexes(table.name)}
        if not expected_indexes.issubset(actual_indexes):
            raise RuntimeError(f"Feature 10 reliability table {table.name} is missing a required index.")

    from sqlalchemy import select
    from app.models.threat_intelligence_ioc import ThreatIntelProviderRateWindow
    with engine.connect() as connection:
        providers = set(connection.execute(select(ThreatIntelProviderRateWindow.provider)).scalars())
    if providers != {"threatfox", "virustotal", "abuseipdb", "shodan"}:
        raise RuntimeError("Feature 10 provider rate-limit buckets are incomplete.")


def downgrade_threat_intelligence_reliability_persistence(
    engine: Engine, *, allow_data_loss: bool = False,
) -> None:
    """Drop only the additive Phase 8.1 tables; protect correlation audit data."""
    if engine.dialect.name not in _ENFORCEMENT_SUPPORTED_DIALECTS:
        raise RuntimeError(
            f"Threat intelligence reliability persistence is unsupported for database dialect {engine.dialect.name}."
        )
    tables = _threat_intelligence_reliability_tables()
    inspector = inspect(engine)
    present = [table for table in tables if inspector.has_table(table.name)]
    protected = [table for table in present if table.name != "sih_threat_intel_provider_rate_windows"]
    if not allow_data_loss:
        with engine.connect() as connection:
            nonempty = [table.name for table in protected
                        if connection.execute(select(func.count()).select_from(table)).scalar_one()]
        if nonempty:
            raise RuntimeError("Refusing to remove non-empty Feature 10 reliability tables: " + ", ".join(nonempty))
    with engine.begin() as connection:
        # Child event rows first, then job metadata, then ephemeral limiter state.
        for table in reversed(present):
            table.drop(bind=connection, checkfirst=True)
