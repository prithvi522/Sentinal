from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.db.migrations import ensure_local_enforcement_persistence
from app.models.enforcement import EnforcementApprovalRecord, EnforcementOperationRecord
from app.models.user import User
from app.services.enforcement.audit import (
    ApprovalClaim,
    ApprovalRejected,
    SQLAlchemyEnforcementAuditStore,
    canonical_digest,
)
from app.services.enforcement.authorization_proof import (
    AuthorizationProofIssuer,
    AuthorizationProofVerifier,
)
from app.services.enforcement.lease_handoff import (
    LeaseHandoffBinding,
    LeaseHandoffCoordinator,
    LeaseHandoffState,
    LeaseHandoffUnavailable,
)
from app.services.enforcement.phase4_helper import (
    HelperAuditEvent,
    SqliteHelperAuditSink,
    SqliteHelperReplayStore,
)
from app.services.enforcement.rollback_watchdog import (
    IndependentRollbackWatchdog,
    SqliteWatchdogStore,
    WatchdogState,
    WatchdogStateError,
)


class TestKey:
    def get_key(self) -> bytes:
        return b"phase42-test-key-material-longer-than-32-bytes"


def make_binding(operation_id=None, now=None):
    now = now or datetime.now(timezone.utc)
    operation_id = operation_id or uuid4()
    return LeaseHandoffBinding(
        handoff_id=uuid4(),
        idempotency_request_id=uuid4(),
        approval_id=uuid4(),
        operation_id=operation_id,
        claim_request_id=uuid4(),
        requesting_admin_user_id=1,
        policy_digest_sha256="b" * 64,
        preview_digest_sha256="c" * 64,
        target_host_identity="test-host-1",
        target_scope_id="test-scope",
        requested_at=now,
        approval_expires_at=now + timedelta(seconds=50),
        rollback_deadline=now + timedelta(seconds=40),
        owned_rule_names=(f"SentinelAI-{operation_id.hex}-00",),
    )


def make_claimed_operation(tmp_path):
    engine = create_engine(
        f"sqlite:///{tmp_path / 'phase42-app.sqlite3'}",
        connect_args={"check_same_thread": False, "timeout": 10},
        poolclass=NullPool,
    )
    User.__table__.create(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    now = datetime.now(timezone.utc)
    with factory.begin() as db:
        db.add(User(
            id=1, email="phase42-admin@example.test", full_name="Admin", password_hash="test-only",
            role="admin", is_active=True, created_at=now.replace(tzinfo=None),
        ))
    ensure_local_enforcement_persistence(engine)
    policy = {"policy_id": "phase42-policy", "target_id": "test-host-1", "scope_id": "test-scope", "lease_seconds": 45}
    preview_id, operation_id, request_id, approval_id = uuid4(), uuid4(), uuid4(), uuid4()
    preview = {
        "preview_id": str(preview_id),
        "operation_id": str(operation_id),
        "policy": policy,
        "target": {"target_id": policy["target_id"]},
        "generated_at": now.isoformat(),
        "expires_at": (now + timedelta(minutes=2)).isoformat(),
        "policy_digest_sha256": canonical_digest(policy),
    }
    with factory() as db:
        store = SQLAlchemyEnforcementAuditStore(db)
        store.save_preview(preview_id, 1, "127.0.0.1", preview)
        approval = store.create_approval(
            preview_id, request_id, approval_id, 1, now=now,
            confirmation_reference="APPROVE LOCAL FIREWALL REQUEST",
        )
        outcome = store.claim_approval(ApprovalClaim(
            approval_id=approval_id,
            requesting_admin_user_id=1,
            operation_id=operation_id,
            policy_digest_sha256=approval["policy_digest_sha256"],
            preview_digest_sha256=approval["preview_digest_sha256"],
            target_host_identity=approval["target_host_identity"],
            target_scope_id=approval["target_scope_id"],
            claim_request_id=uuid4(),
            claimed_at=now + timedelta(seconds=1),
            client_address="127.0.0.1",
        ))
        assert outcome.claimed
        approval = store.get_approval(approval_id)
        operation = store.get_operation(operation_id)
        binding = LeaseHandoffBinding(
            handoff_id=uuid4(),
            idempotency_request_id=uuid4(),
            approval_id=approval_id,
            operation_id=operation_id,
            claim_request_id=uuid4(),
            requesting_admin_user_id=1,
            policy_digest_sha256=approval["policy_digest_sha256"],
            preview_digest_sha256=approval["preview_digest_sha256"],
            target_host_identity=approval["target_host_identity"],
            target_scope_id=approval["target_scope_id"],
            requested_at=now + timedelta(seconds=2),
            approval_expires_at=datetime.fromisoformat(approval["expires_at"]),
            rollback_deadline=now + timedelta(seconds=20),
            owned_rule_names=(f"SentinelAI-{operation_id.hex}-00",),
        )
        # Use the exact single-use claim request ID persisted in the claimed approval.
        binding_values = binding.model_dump(mode="python")
        binding_values["claim_request_id"] = operation["claim_request_id"]
        binding = LeaseHandoffBinding.model_validate(binding_values)
        return engine, factory, binding


def test_lease_handoff_is_idempotent_bound_and_authorization_requires_ack(tmp_path):
    engine, factory, binding = make_claimed_operation(tmp_path)
    watchdog_store = SqliteWatchdogStore.provision(str(tmp_path / "watchdog.sqlite3"))
    with factory() as db:
        store = SQLAlchemyEnforcementAuditStore(db)
        coordinator = LeaseHandoffCoordinator(store, watchdog_store)
        first = coordinator.request(binding)
        second = coordinator.request(binding)
        assert first.state == LeaseHandoffState.ACKNOWLEDGED
        assert second.acknowledgement == first.acknowledgement
        assert not store.pending_lease_handoffs()

        helper_request_id = uuid4()
        source = store
        issuer = AuthorizationProofIssuer(source, TestKey())
        proof = issuer.issue(binding.approval_id, helper_request_id, datetime.now(timezone.utc))
        verifier = AuthorizationProofVerifier(TestKey(), watchdog_store)
        assert verifier.verify(
            proof, request_id=helper_request_id, operation_id=binding.operation_id,
            policy_digest_sha256=binding.policy_digest_sha256,
            target_host_identity=binding.target_host_identity, now=datetime.now(timezone.utc),
        )
        assert not verifier.verify(
            proof, request_id=uuid4(), operation_id=binding.operation_id,
            policy_digest_sha256=binding.policy_digest_sha256,
            target_host_identity=binding.target_host_identity, now=datetime.now(timezone.utc),
        )
        with pytest.raises(ApprovalRejected, match="different helper request"):
            issuer.issue(binding.approval_id, uuid4(), datetime.now(timezone.utc))
    engine.dispose()


def test_handoff_failure_is_recoverable_and_never_acknowledged_by_request_alone(tmp_path):
    engine, factory, binding = make_claimed_operation(tmp_path)

    class FailedWatchdog:
        def ensure_lease(self, _binding):
            raise OSError("watchdog unavailable")

    with factory() as db:
        store = SQLAlchemyEnforcementAuditStore(db)
        failed = LeaseHandoffCoordinator(store, FailedWatchdog())
        with pytest.raises(LeaseHandoffUnavailable, match="OSERROR"):
            failed.request(binding)
        pending = store.get_lease_handoff(binding.handoff_id)
        assert pending.state == LeaseHandoffState.RECONCILIATION_REQUIRED
        with pytest.raises(ApprovalRejected, match="acknowledged watchdog lease"):
            store.claim_helper_authorization(binding.approval_id, uuid4(), datetime.now(timezone.utc))

        watchdog_store = SqliteWatchdogStore.provision(str(tmp_path / "recovery-watchdog.sqlite3"))
        recovered = LeaseHandoffCoordinator(store, watchdog_store).reconcile_pending()
        assert len(recovered) == 1
        assert recovered[0].state == LeaseHandoffState.ACKNOWLEDGED
        assert watchdog_store.get(binding.operation_id).state == WatchdogState.SCHEDULED
    engine.dispose()


@pytest.mark.parametrize("mismatch", ("target", "policy_digest", "expired"))
def test_authorization_claim_rechecks_live_approval_and_operation_binding(tmp_path, mismatch):
    engine, factory, binding = make_claimed_operation(tmp_path)
    watchdog_store = SqliteWatchdogStore.provision(str(tmp_path / "watchdog.sqlite3"))
    with factory() as db:
        SQLAlchemyEnforcementAuditStore(db).begin_lease_handoff(binding)
    with factory() as db:
        LeaseHandoffCoordinator(SQLAlchemyEnforcementAuditStore(db), watchdog_store).request(binding)

    issue_at = datetime.now(timezone.utc)
    if mismatch != "expired":
        with factory.begin() as db:
            approval = db.get(EnforcementApprovalRecord, str(binding.approval_id))
            operation = db.get(EnforcementOperationRecord, str(binding.operation_id))
            assert approval is not None and operation is not None
            if mismatch == "target":
                operation.target_host_identity = "substituted-host"
            else:
                operation.policy_digest_sha256 = "d" * 64
    else:
        issue_at = binding.approval_expires_at + timedelta(seconds=1)

    with factory() as db:
        issuer = AuthorizationProofIssuer(SQLAlchemyEnforcementAuditStore(db), TestKey())
        with pytest.raises(ApprovalRejected):
            issuer.issue(binding.approval_id, uuid4(), issue_at)
    engine.dispose()


def test_watchdog_store_requires_provisioning_and_rejects_missing_corrupt_and_wrong_schema(tmp_path):
    missing = tmp_path / "missing.sqlite3"
    with pytest.raises(WatchdogStateError, match="explicit provisioning"):
        SqliteWatchdogStore(str(missing))
    assert not missing.exists()
    provisioned = SqliteWatchdogStore.provision(str(tmp_path / "watchdog.sqlite3"))
    store_id = provisioned.store_id
    with pytest.raises(WatchdogStateError, match="refusing to provision"):
        SqliteWatchdogStore.provision(str(tmp_path / "watchdog.sqlite3"))
    assert SqliteWatchdogStore(str(tmp_path / "watchdog.sqlite3")).store_id == store_id

    corrupt = tmp_path / "corrupt.sqlite3"
    corrupt.write_bytes(b"not a sqlite database")
    with pytest.raises(WatchdogStateError, match="corrupted"):
        SqliteWatchdogStore(str(corrupt))

    incompatible = tmp_path / "incompatible.sqlite3"
    SqliteWatchdogStore.provision(str(incompatible))
    with sqlite3.connect(incompatible) as connection:
        connection.execute("PRAGMA user_version=99")
    with pytest.raises(WatchdogStateError, match="incompatible"):
        SqliteWatchdogStore(str(incompatible))


def test_watchdog_atomic_lease_duplicate_conflict_and_interrupted_sqlite_write(tmp_path):
    store = SqliteWatchdogStore.provision(str(tmp_path / "watchdog.sqlite3"))
    binding = make_binding()
    first = store.ensure_lease(binding)
    second = store.ensure_lease(binding)
    assert first == second
    with pytest.raises(WatchdogStateError, match="conflicting"):
        store.ensure_lease(binding.model_copy(update={"policy_digest_sha256": "d" * 64}))

    operation = store.get(binding.operation_id)
    assert operation.state == WatchdogState.SCHEDULED
    with store._connect() as connection:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute(
            "UPDATE watchdog_operations SET state=? WHERE operation_id=?",
            (WatchdogState.UNVERIFIED.value, str(binding.operation_id)),
        )
        connection.rollback()
    assert store.get(binding.operation_id).state == WatchdogState.SCHEDULED

    claim_time = binding.rollback_deadline + timedelta(seconds=1)
    claim_a, claim_b = uuid4(), uuid4()
    assert store.claim_rollback(binding.operation_id, claim_a, claim_time)
    assert not store.claim_rollback(binding.operation_id, claim_b, claim_time)
    assert store.release_rollback_claim(binding.operation_id, claim_a, "test interruption")
    assert store.claim_rollback(binding.operation_id, claim_b, claim_time)


def test_helper_durable_audit_provisioning_and_write_are_idempotent(tmp_path):
    path = tmp_path / "helper-audit.sqlite3"
    with pytest.raises(RuntimeError, match="missing"):
        SqliteHelperAuditSink(str(path))
    sink = SqliteHelperAuditSink.provision(str(path))
    event = HelperAuditEvent(
        event_id=uuid4(), event_type="HELPER_REQUEST", occurred_at=datetime.now(timezone.utc),
        request_id=str(uuid4()), operation_id=str(uuid4()), operation="STATUS", result_code="REQUEST_ACCEPTED",
        caller_authorized=True, policy_digest_sha256="a" * 64,
    )
    sink.record(event)
    sink.record(event)
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM helper_audit_events").fetchone()[0] == 1

    replay_path = tmp_path / "helper-replay.sqlite3"
    with pytest.raises(RuntimeError, match="missing"):
        SqliteHelperReplayStore(str(replay_path))
    assert SqliteHelperReplayStore.provision(str(replay_path))

