from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from app.db.migrations import (
    downgrade_threat_intelligence_reliability_persistence,
    ensure_threat_intelligence_reliability_persistence,
)
from app.models.threat_intelligence_ioc import (
    ThreatIntelCorrelationJob,
    ThreatIntelCorrelationJobEvent,
    ThreatIntelCorrelationJobMetadata,
    ThreatIntelProviderRateWindow,
)
from app.services.sih_threat_intelligence import SihThreatIntelligence
from app.services.threat_intel_providers import ProviderLookupError, ThreatIntelProviderService


def _engine(tmp_path):
    engine = create_engine(
        "sqlite:///" + str(tmp_path / "feature10-reliability.sqlite").replace("\\", "/"),
        connect_args={"check_same_thread": False, "timeout": 10},
    )
    ThreatIntelCorrelationJob.__table__.create(engine, checkfirst=True)
    return engine


def test_additive_upgrade_is_idempotent_and_reconciles_legacy_jobs(tmp_path):
    engine = _engine(tmp_path)
    factory = sessionmaker(bind=engine)
    try:
        with factory() as db:
            db.add(ThreatIntelCorrelationJob(
                job_id="legacy-running", capture_id="capture-legacy", state="RUNNING",
                requested_by="admin@example.test",
                started_at=datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=10),
            ))
            db.commit()

        ensure_threat_intelligence_reliability_persistence(engine)
        ensure_threat_intelligence_reliability_persistence(engine)
        schema = inspect(engine)
        assert schema.has_table("sih_threat_intel_provider_rate_windows")
        assert schema.has_table("sih_threat_intel_correlation_job_metadata")
        assert schema.has_table("sih_threat_intel_correlation_job_events")
        assert {"worker_id", "worker_heartbeat_at"}.issubset(
            {item["name"] for item in schema.get_columns("sih_threat_intel_correlation_job_metadata")}
        )
        assert schema.get_foreign_keys("sih_threat_intel_correlation_job_metadata")[0]["referred_table"] == "sih_threat_intel_correlation_jobs"
        assert "ix_sih_ti_job_meta_source_state" in {item["name"] for item in schema.get_indexes("sih_threat_intel_correlation_job_metadata")}
        assert schema.get_pk_constraint("sih_threat_intel_provider_rate_windows")["constrained_columns"] == ["provider"]
        assert "ck_sih_ti_rate_count_nonnegative" in {item["name"] for item in schema.get_check_constraints("sih_threat_intel_provider_rate_windows")}

        with factory() as db:
            assert db.query(ThreatIntelProviderRateWindow).count() == 4
            assert db.query(ThreatIntelCorrelationJobMetadata).count() == 0
            listing = SihThreatIntelligence().list_jobs(db, limit=10, offset=0)["items"][0]
            assert listing["source_mode"] == "LEGACY_UNKNOWN"
            assert listing["state"] == "INTERRUPTED"
            assert SihThreatIntelligence.reconcile_interrupted_jobs(db) == 0
            assert db.get(ThreatIntelCorrelationJob, "legacy-running").state == "INTERRUPTED"
            events = db.query(ThreatIntelCorrelationJobEvent).filter_by(job_id="legacy-running").all()
            assert len(events) == 1 and events[0].event_type == "JOB_INTERRUPTED"
    finally:
        engine.dispose()


def test_migration_adds_worker_lease_columns_to_existing_metadata_table(tmp_path):
    engine = _engine(tmp_path)
    try:
        ensure_threat_intelligence_reliability_persistence(engine)
        # Simulate a database created by the first Phase 8.1 migration. SQLite
        # column drops are supported by the SQLite versions used by the app.
        with engine.begin() as connection:
            connection.exec_driver_sql(
                'ALTER TABLE "sih_threat_intel_correlation_job_metadata" DROP COLUMN "worker_heartbeat_at"'
            )
            connection.exec_driver_sql(
                'ALTER TABLE "sih_threat_intel_correlation_job_metadata" DROP COLUMN "worker_id"'
            )
        ensure_threat_intelligence_reliability_persistence(engine)
        columns = {item["name"] for item in inspect(engine).get_columns("sih_threat_intel_correlation_job_metadata")}
        assert {"worker_id", "worker_heartbeat_at"}.issubset(columns)
    finally:
        engine.dispose()


def test_reconciliation_skips_fresh_peer_worker_and_interrupts_stale_job(tmp_path):
    engine = _engine(tmp_path)
    factory = sessionmaker(bind=engine)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    try:
        ensure_threat_intelligence_reliability_persistence(engine)
        with factory() as db:
            for job_id, heartbeat in (
                ("fresh-peer", now), ("stale-peer", now - timedelta(minutes=10)),
            ):
                db.add(ThreatIntelCorrelationJob(
                    job_id=job_id, capture_id="capture-shared", state="RUNNING",
                    requested_by="admin@example.test", started_at=heartbeat,
                ))
                db.flush()
                db.add(ThreatIntelCorrelationJobMetadata(
                    job_id=job_id, source_mode="PCAP_REPLAY", capture_reference="capture-shared",
                    worker_id="other-api-process", worker_heartbeat_at=heartbeat,
                    created_at=heartbeat, updated_at=heartbeat,
                    processing_stage="CORRELATING", result_state="RECOVERING",
                ))
            db.commit()
            assert SihThreatIntelligence.reconcile_interrupted_jobs(db) == 1
            assert db.get(ThreatIntelCorrelationJob, "fresh-peer").state == "RUNNING"
            assert db.get(ThreatIntelCorrelationJob, "stale-peer").state == "INTERRUPTED"
    finally:
        engine.dispose()


def test_downgrade_preserves_legacy_core_job_and_refuses_durable_job_history(tmp_path):
    engine = _engine(tmp_path)
    factory = sessionmaker(bind=engine)
    try:
        with factory() as db:
            db.add(ThreatIntelCorrelationJob(
                job_id="legacy-complete", capture_id="capture-legacy", state="COMPLETED",
                requested_by="admin@example.test",
            ))
            db.commit()
        ensure_threat_intelligence_reliability_persistence(engine)
        with factory() as db:
            db.add(ThreatIntelCorrelationJobMetadata(
                job_id="legacy-complete", source_mode="PCAP_REPLAY", capture_reference="capture-legacy",
                processing_stage="COMPLETED", result_state="NO_MATCHES",
            ))
            db.commit()
        with pytest.raises(RuntimeError, match="Refusing to remove non-empty"):
            downgrade_threat_intelligence_reliability_persistence(engine)
        with factory() as db:
            db.query(ThreatIntelCorrelationJobMetadata).delete()
            db.commit()
        downgrade_threat_intelligence_reliability_persistence(engine)
        schema = inspect(engine)
        assert schema.has_table("sih_threat_intel_correlation_jobs")
        assert not schema.has_table("sih_threat_intel_provider_rate_windows")
        assert not schema.has_table("sih_threat_intel_correlation_job_metadata")
        assert not schema.has_table("sih_threat_intel_correlation_job_events")
        with factory() as db:
            assert db.get(ThreatIntelCorrelationJob, "legacy-complete") is not None
    finally:
        engine.dispose()


def test_shared_rate_limit_is_atomic_across_independent_worker_instances(tmp_path):
    engine = _engine(tmp_path)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    try:
        ensure_threat_intelligence_reliability_persistence(engine)
        services = [ThreatIntelProviderService(), ThreatIntelProviderService()]

        def claim(index):
            with factory() as db:
                try:
                    services[index % len(services)]._take_rate_slot(db, "virustotal", 5)
                    return "CLAIMED"
                except ProviderLookupError as exc:
                    return exc.code

        with ThreadPoolExecutor(max_workers=10) as pool:
            results = list(pool.map(claim, range(10)))
        assert results.count("CLAIMED") == 5
        assert all(item in {"CLAIMED", "PROVIDER_RATE_LIMIT"} for item in results)
        with factory() as db:
            bucket = db.get(ThreatIntelProviderRateWindow, "virustotal")
            assert bucket.request_count == 5

            expired_at = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(seconds=61)
            bucket.window_started_at = expired_at
            bucket.request_count = 5
            db.commit()
        with factory() as db:
            services[1]._take_rate_slot(db, "virustotal", 5)
            assert db.get(ThreatIntelProviderRateWindow, "virustotal").request_count == 1
            # Provider-specific buckets are independent and use the same
            # administrator limit in their own account scope.
            services[0]._take_rate_slot(db, "threatfox", 1)
            assert db.get(ThreatIntelProviderRateWindow, "threatfox").request_count == 1
    finally:
        engine.dispose()


def test_missing_shared_rate_state_fails_closed(tmp_path):
    engine = _engine(tmp_path)
    factory = sessionmaker(bind=engine)
    try:
        ensure_threat_intelligence_reliability_persistence(engine)
        with engine.begin() as connection:
            ThreatIntelProviderRateWindow.__table__.drop(connection)
        with factory() as db:
            with pytest.raises(ProviderLookupError) as raised:
                ThreatIntelProviderService._take_rate_slot(db, "virustotal", 1)
        assert raised.value.code == "RATE_STATE_UNAVAILABLE"
    finally:
        engine.dispose()
