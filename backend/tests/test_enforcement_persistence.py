from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import NullPool

from app.db.migrations import downgrade_local_enforcement_persistence, ensure_local_enforcement_persistence
from app.models.audit_log import AuditLog
from app.models.enforcement import (
    EnforcementApprovalRecord,
    EnforcementAuditEvent,
    EnforcementOperationRecord,
    EnforcementPreviewRecord,
)
from app.models.user import User
from app.api.deps import get_current_user
from app.api.v1.endpoints.local_firewall_enforcement import get_local_firewall_provider, router
from app.services.enforcement.audit import (
    ApprovalClaim,
    ApprovalPersistenceError,
    ApprovalRejected,
    SQLAlchemyEnforcementAuditStore,
    UnsupportedDatabaseAtomicity,
    canonical_digest,
)
from app.services.enforcement.contracts import AllowedOperation, EnforcementTarget, TargetType
from app.services.enforcement.windows_firewall import (
    FirewallDirection,
    FirewallProfile,
    FirewallProtocol,
    FirewallRulePreview,
    FirewallRuleSpec,
    WindowsFirewallPreview,
    WindowsLocalFirewallPolicy,
    WindowsLocalFirewallEnforcer,
)


def _db(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    engine = create_engine(
        f"sqlite:///{tmp_path / 'phase3.sqlite'}",
        connect_args={"check_same_thread": False, "timeout": 10},
        poolclass=NullPool,
    )
    User.__table__.create(engine)
    AuditLog.__table__.create(engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    with factory.begin() as db:
        db.add_all((
            User(id=1, email="admin@example.test", full_name="Admin", password_hash="hash", role="admin", is_active=True, created_at=datetime.now(timezone.utc).replace(tzinfo=None)),
            User(id=2, email="analyst@example.test", full_name="Analyst", password_hash="hash", role="analyst", is_active=True, created_at=datetime.now(timezone.utc).replace(tzinfo=None)),
        ))
        db.add(AuditLog(
            user_id=1, request_path="/legacy", request_method="POST", status_code=200,
            ip_address="127.0.0.1", role="admin", action="legacy_event",
            event_metadata={"retained": True}, detail="Existing audit row",
            created_at=datetime.now(timezone.utc).replace(tzinfo=None),
        ))
    ensure_local_enforcement_persistence(engine)
    return engine, factory


def _policy():
    return WindowsLocalFirewallPolicy(
        policy_id="phase3-test-policy",
        policy_version=1,
        operation=AllowedOperation.TEMPORARY_LOCAL_HOST_ISOLATION,
        target_id="host-test-1",
        scope_id="local-egress-test",
        lease_seconds=60,
        recovery_path_id="recovery-test",
        rules=(FirewallRuleSpec(
            direction=FirewallDirection.OUTBOUND,
            protocol=FirewallProtocol.TCP,
            remote_networks=("198.51.100.10/32",),
            destination_ports=(443,),
            profiles=(FirewallProfile.PRIVATE,),
            interface_aliases=("TestNIC",),
        ),),
    )


def _preview(*, expires_at=None):
    now = datetime.now(timezone.utc)
    policy = _policy()
    target = EnforcementTarget(
        target_id=policy.target_id,
        target_type=TargetType.LOCAL_WINDOWS_HOST,
        provider_id="windows-local-host",
        display_name="Test host; no host inspection performed",
    )
    operation_id = uuid4()
    rules = tuple(FirewallRulePreview(
        rule_name=f"SentinelAI-{operation_id.hex}-{index:02d}",
        direction=rule.direction,
        protocol=rule.protocol,
        remote_networks=rule.remote_networks,
        destination_ports=rule.destination_ports,
        port_interpretation="remote destination ports",
        profiles=rule.profiles,
        interface_aliases=rule.interface_aliases,
        expected_impact="Test fixture only; no host state was inspected.",
    ) for index, rule in enumerate(policy.rules, start=1))
    return WindowsFirewallPreview(
        preview_id=uuid4(),
        operation_id=operation_id,
        provider_id="windows-local-host",
        target=target,
        policy=policy,
        policy_digest_sha256=canonical_digest(policy.model_dump(mode="json")),
        generated_at=now,
        expires_at=expires_at or now + timedelta(minutes=2),
        impact_summary="Test fixture only; no host state was inspected.",
        recovery_path_id=policy.recovery_path_id,
        recovery_path_preserved=True,
        rollback_available=True,
        evidence=(),
        rules=rules,
        firewall_state_digest_sha256="a" * 64,
        helper_protocol_version=1,
        rollback_mechanism="test fixture only",
        protected_management_peer="203.0.113.55",
        current_profiles=("PRIVATE",),
    )


def _persist_preview(factory, preview=None):
    preview = preview or _preview()
    with factory() as db:
        SQLAlchemyEnforcementAuditStore(db).save_preview(
            preview.preview_id, 1, "127.0.0.1", preview.model_dump(mode="json"),
        )
    return preview


def _create_approval(factory, preview=None, *, now=None, request_id=None):
    preview = _persist_preview(factory, preview)
    store_session = factory()
    try:
        approval = SQLAlchemyEnforcementAuditStore(store_session).create_approval(
            preview.preview_id, request_id or uuid4(), uuid4(), 1,
            client_ip="127.0.0.1", now=now,
            confirmation_reference="APPROVE LOCAL FIREWALL REQUEST",
        )
        return preview, approval
    finally:
        store_session.close()


def _claim(approval, *, admin_id=1, claim_request_id=None, target=None, policy_digest=None, preview_digest=None):
    return ApprovalClaim(
        approval_id=UUID(approval["approval_id"]),
        requesting_admin_user_id=admin_id,
        operation_id=UUID(approval["operation_id"]),
        policy_digest_sha256=policy_digest or approval["policy_digest_sha256"],
        preview_digest_sha256=preview_digest or approval["preview_digest_sha256"],
        target_host_identity=target or approval["target_host_identity"],
        target_scope_id=approval["target_scope_id"],
        claim_request_id=claim_request_id or uuid4(),
        claimed_at=datetime.now(timezone.utc),
        client_address="127.0.0.1",
    )


def test_upgrade_is_additive_idempotent_and_enforces_constraints(tmp_path):
    from app.db.session import Base
    assert "enforcement_previews" not in Base.metadata.tables
    engine, factory = _db(tmp_path)
    ensure_local_enforcement_persistence(engine)
    tables = inspect(engine)
    expected = {
        "enforcement_previews", "enforcement_approvals",
        "enforcement_operations", "enforcement_audit_events",
    }
    assert expected.issubset(set(tables.get_table_names()))
    assert {
        "policy_digest_sha256", "preview_digest_sha256", "preview_json",
    }.issubset({column["name"] for column in tables.get_columns("enforcement_previews")})
    for table in expected:
        assert tables.get_foreign_keys(table)
    assert tables.get_unique_constraints("enforcement_approvals")
    assert tables.get_check_constraints("enforcement_approvals")
    assert tables.get_indexes("enforcement_operations")
    with engine.connect() as connection:
        assert connection.exec_driver_sql("PRAGMA foreign_keys").scalar_one() == 1
    with factory() as db:
        assert db.query(User).count() == 2
        assert db.query(AuditLog).one().event_metadata == {"retained": True}
        with pytest.raises(IntegrityError):
            db.add(EnforcementPreviewRecord(
                preview_id=str(uuid4()), operation_id=str(uuid4()), created_by_user_id=999,
                policy_digest_sha256="a" * 64, preview_digest_sha256="b" * 64,
                target_host_identity="host", target_scope_id="scope",
                created_at=datetime.now(timezone.utc), expires_at=datetime.now(timezone.utc) + timedelta(minutes=1),
                status="PREVIEW_READY", preview_json={},
            ))
            db.commit()
        db.rollback()
    engine.dispose()


def test_downgrade_refuses_data_loss_then_drops_only_phase3_tables(tmp_path):
    engine, factory = _db(tmp_path)
    _persist_preview(factory)
    with pytest.raises(RuntimeError, match="Refusing to remove non-empty"):
        downgrade_local_enforcement_persistence(engine)
    downgrade_local_enforcement_persistence(engine, allow_data_loss=True)
    names = set(inspect(engine).get_table_names())
    assert not names.intersection({
        "enforcement_previews", "enforcement_approvals",
        "enforcement_operations", "enforcement_audit_events",
    })
    assert {"users", "audit_logs"}.issubset(names)
    with factory() as db:
        assert db.query(User).count() == 2
        assert db.query(AuditLog).count() == 1
    engine.dispose()


def test_preview_and_approval_are_bound_to_exact_data_and_current_admin(tmp_path):
    _, factory = _db(tmp_path)
    preview, approval = _create_approval(factory)
    assert approval["preview_id"] == str(preview.preview_id)
    assert approval["requesting_admin_user_id"] == 1
    assert len(approval["policy_digest_sha256"]) == 64
    with factory() as db:
        row = db.get(EnforcementPreviewRecord, str(preview.preview_id))
        changed_preview = dict(row.preview_json)
        changed_preview["impact_summary"] = "tampered after persistence"
        row.preview_json = changed_preview
        db.commit()
    with factory() as db:
        outcome = SQLAlchemyEnforcementAuditStore(db).claim_approval(_claim(approval))
    assert not outcome.claimed
    assert outcome.approval_status == "REJECTED"
    assert "preview binding" in outcome.reason.lower()


def test_preview_audit_event_persists_with_autoflush_disabled_and_foreign_keys_enabled(tmp_path):
    engine, _ = _db(tmp_path)

    @event.listens_for(engine, "connect")
    def _enable_sqlite_foreign_keys(connection, _record):
        cursor = connection.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    factory = sessionmaker(bind=engine, expire_on_commit=False, autoflush=False)
    preview = _preview()
    with factory() as db:
        store = SQLAlchemyEnforcementAuditStore(db)
        store.save_preview(
            preview.preview_id, 1, "127.0.0.1", preview.model_dump(mode="json"),
        )
        approval = store.create_approval(
            preview.preview_id, uuid4(), uuid4(), 1,
            client_ip="127.0.0.1", confirmation_reference="TEST ONLY",
        )

    with factory() as db:
        assert db.get(EnforcementPreviewRecord, str(preview.preview_id)) is not None
        preview_event = db.query(EnforcementAuditEvent).filter_by(
            event_type="PREVIEW_CREATED", preview_id=str(preview.preview_id),
        ).one()
        approval_event = db.query(EnforcementAuditEvent).filter_by(
            event_type="APPROVAL_CREATED", approval_id=approval["approval_id"],
        ).one()
        operation_event = db.query(EnforcementAuditEvent).filter_by(
            event_type="OPERATION_CREATED", operation_id=approval["operation_id"],
        ).one()
        assert preview_event.actor_user_id == approval_event.actor_user_id == operation_event.actor_user_id == 1

    engine.dispose()


def test_preview_policy_digest_and_target_mismatches_are_rejected_before_persist(tmp_path):
    _, factory = _db(tmp_path)
    preview = _preview()
    payload = preview.model_dump(mode="json")
    payload["policy"]["scope_id"] = "tampered-scope"
    with factory() as db:
        with pytest.raises(Exception, match="Policy digest"):
            SQLAlchemyEnforcementAuditStore(db).save_preview(preview.preview_id, 1, "127.0.0.1", payload)

    preview, approval = _create_approval(factory)
    with factory() as db:
        outcome = SQLAlchemyEnforcementAuditStore(db).claim_approval(
            _claim(approval, target="different-host")
        )
    assert not outcome.claimed
    assert outcome.approval_status == "APPROVED"
    assert outcome.operation["state"] == "AWAITING_APPROVAL"


def test_expired_preview_persists_expiry_and_audit_without_approval(tmp_path):
    _, factory = _db(tmp_path)
    preview = _persist_preview(factory, _preview(expires_at=datetime.now(timezone.utc) + timedelta(seconds=3)))
    with factory() as db:
        result = SQLAlchemyEnforcementAuditStore(db).create_approval(
            preview.preview_id, uuid4(), uuid4(), 1,
            now=preview.expires_at + timedelta(seconds=1),
        )
    assert result["status"] == "EXPIRED"
    with factory() as db:
        assert db.get(EnforcementPreviewRecord, str(preview.preview_id)).status == "EXPIRED"
        assert db.query(EnforcementApprovalRecord).count() == 0
        assert db.query(EnforcementAuditEvent).filter_by(event_type="PREVIEW_EXPIRED").count() == 1


def test_approval_expiry_cancellation_and_request_idempotency(tmp_path):
    _, factory = _db(tmp_path)
    preview = _preview(expires_at=datetime.now(timezone.utc) + timedelta(seconds=3))
    preview, approval = _create_approval(factory, preview)
    request_id = UUID(approval["request_id"])
    with factory() as db:
        repeated = SQLAlchemyEnforcementAuditStore(db).create_approval(
            preview.preview_id, request_id, uuid4(), 1,
        )
    assert repeated["approval_id"] == approval["approval_id"]
    with factory() as db:
        store = SQLAlchemyEnforcementAuditStore(db)
        assert store.cancel_approval(UUID(approval["approval_id"]), 1, "operator cancelled")
        saved = store.get_approval(UUID(approval["approval_id"]))
    assert saved["status"] == "CANCELLED"
    assert saved["cancellation_reason"] == "operator cancelled"


def test_atomic_claim_is_single_use_idempotent_and_audited(tmp_path):
    _, factory = _db(tmp_path)
    _, approval = _create_approval(factory)
    claim = _claim(approval, claim_request_id=uuid4())
    with factory() as db:
        first = SQLAlchemyEnforcementAuditStore(db).claim_approval(claim)
    with factory() as db:
        retry = SQLAlchemyEnforcementAuditStore(db).claim_approval(claim)
    assert first.claimed and not first.duplicate
    assert first.operation["state"] == "REQUESTED"
    assert first.operation["last_failure_reason"]
    assert retry.duplicate and not retry.claimed
    with factory() as db:
        assert db.query(EnforcementApprovalRecord).one().status == "CLAIMED"
        assert db.query(EnforcementOperationRecord).one().state == "REQUESTED"
        assert db.query(EnforcementAuditEvent).filter_by(event_type="PHASE3_OPERATIONAL_GUARD").count() == 1
        event_types = [event.event_type for event in db.query(EnforcementAuditEvent).order_by(EnforcementAuditEvent.id)]
        assert event_types.index("APPROVAL_CREATED") < event_types.index("APPROVAL_CLAIMED")
        assert event_types.index("APPROVAL_CLAIMED") < event_types.index("ENFORCEMENT_REQUEST_CREATED")
        approval_event = db.query(EnforcementAuditEvent).filter_by(event_type="APPROVAL_CREATED").one()
        assert approval_event.event_metadata["confirmation_reference"] == "APPROVE LOCAL FIREWALL REQUEST"


def test_expired_approval_is_not_claimed_and_operation_expires(tmp_path):
    _, factory = _db(tmp_path)
    _, approval = _create_approval(factory)
    claim = _claim(approval)
    expired_at = datetime.fromisoformat(approval["expires_at"]) + timedelta(seconds=1)
    claim = ApprovalClaim(**{**claim.__dict__, "claimed_at": expired_at})
    with factory() as db:
        outcome = SQLAlchemyEnforcementAuditStore(db).claim_approval(claim)
    assert not outcome.claimed
    assert outcome.approval_status == "EXPIRED"
    assert outcome.operation["state"] == "EXPIRED"
    with factory() as db:
        assert db.query(EnforcementAuditEvent).filter_by(event_type="APPROVAL_EXPIRED").count() == 1


def test_two_independent_connections_cannot_claim_same_approval(tmp_path):
    _, factory = _db(tmp_path)
    _, approval = _create_approval(factory)
    claims = (_claim(approval), _claim(approval))

    def run_claim(claim):
        with factory() as db:
            return SQLAlchemyEnforcementAuditStore(db).claim_approval(claim)

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(run_claim, claims))
    assert sum(outcome.claimed for outcome in results) == 1
    assert sum(outcome.duplicate for outcome in results) == 0
    assert all(outcome.operation is not None for outcome in results)
    assert {outcome.operation["state"] for outcome in results} == {"REQUESTED"}


def test_analyst_cannot_create_or_claim_approval(tmp_path):
    _, factory = _db(tmp_path)
    preview = _persist_preview(factory)
    with factory() as db:
        with pytest.raises(ApprovalRejected, match="active administrator"):
            SQLAlchemyEnforcementAuditStore(db).create_approval(preview.preview_id, uuid4(), uuid4(), 2)
    _, approval = _create_approval(factory)
    with factory() as db:
        outcome = SQLAlchemyEnforcementAuditStore(db).claim_approval(_claim(approval, admin_id=2))
    assert not outcome.claimed


def test_transaction_failure_rolls_back_approval_operation_and_audit(monkeypatch, tmp_path):
    _, factory = _db(tmp_path)
    _, approval = _create_approval(factory)
    import app.services.enforcement.audit as audit_module

    real_event_row = audit_module._event_row

    def fail_request_event(session, event_type, *args, **kwargs):
        if event_type == "ENFORCEMENT_REQUEST_CREATED":
            raise RuntimeError("injected audit failure")
        return real_event_row(session, event_type, *args, **kwargs)

    monkeypatch.setattr(audit_module, "_event_row", fail_request_event)
    with factory() as db:
        with pytest.raises(RuntimeError, match="injected audit failure"):
            SQLAlchemyEnforcementAuditStore(db).claim_approval(_claim(approval))
    with factory() as db:
        assert db.query(EnforcementApprovalRecord).one().status == "APPROVED"
        assert db.query(EnforcementOperationRecord).one().state == "AWAITING_APPROVAL"
        assert db.query(EnforcementAuditEvent).filter_by(event_type="APPROVAL_CLAIMED").count() == 0


def test_duplicate_event_retry_and_restart_mark_operation_unverified(tmp_path):
    _, factory = _db(tmp_path)
    preview, approval = _create_approval(factory)
    claim = _claim(approval)
    with factory() as db:
        SQLAlchemyEnforcementAuditStore(db).claim_approval(claim)
    with factory() as db:
        store = SQLAlchemyEnforcementAuditStore(db)
        store.append_event("OPERATOR_NOTE", 1, "127.0.0.1", {"note": "kept"}, event_id=uuid4())
        event_id = db.query(EnforcementAuditEvent).filter_by(event_type="OPERATOR_NOTE").one().event_uuid
        store.append_event("OPERATOR_NOTE", 1, "127.0.0.1", {"note": "duplicate"}, event_id=UUID(event_id))
    with factory() as db:
        assert db.query(EnforcementAuditEvent).filter_by(event_type="OPERATOR_NOTE").count() == 1
        store = SQLAlchemyEnforcementAuditStore(db)
        assert store.mark_interrupted_operations_unverified() == 1
        operation_id = UUID(approval["operation_id"])
        assert store.get_operation(operation_id)["state"] == "UNVERIFIED"
    with factory() as db:
        assert db.query(EnforcementAuditEvent).filter_by(event_type="OPERATION_UNVERIFIED_AFTER_RESTART").count() == 1


def test_admin_api_persists_approval_and_claim_without_helper_or_firewall_calls(tmp_path):
    _, factory = _db(tmp_path)
    preview = _persist_preview(factory)
    with factory() as db:
        admin = db.get(User, 1)
        analyst = db.get(User, 2)
        db.expunge(admin)
        db.expunge(analyst)

    class NoHelper:
        def __getattr__(self, _name):
            raise AssertionError("Phase 3 must not call the helper.")

    app = FastAPI()
    app.include_router(router, prefix="/api/v1/enforcement/local-firewall")
    current_user = {"value": admin}
    app.dependency_overrides[get_current_user] = lambda: current_user["value"]

    def provider_dependency(_request: Request):
        db = factory()
        try:
            yield WindowsLocalFirewallEnforcer(
                helper=NoHelper(),
                audit_store=SQLAlchemyEnforcementAuditStore(db),
                client_ip="127.0.0.1",
            )
        finally:
            db.close()

    app.dependency_overrides[get_local_firewall_provider] = provider_dependency
    client = TestClient(app)
    prefix = "/api/v1/enforcement/local-firewall"
    request_id = uuid4()
    approved = client.post(f"{prefix}/approvals", json={
        "preview_id": str(preview.preview_id),
        "request_id": str(request_id),
        "confirmation": "APPROVE LOCAL FIREWALL REQUEST",
    })
    assert approved.status_code == 201
    approval = approved.json()["approval"]

    claim_request_id = uuid4()
    requested = client.post(f"{prefix}/request", json={
        "approval_id": approval["approval_id"],
        "claim_request_id": str(claim_request_id),
        "confirmation": "SUBMIT APPROVED LOCAL FIREWALL REQUEST",
    })
    assert requested.status_code == 202
    assert requested.json()["state"] == "REQUESTED"
    assert requested.json()["operational"] is False
    operation_id = requested.json()["operation"]["operation_id"]
    assert client.get(f"{prefix}/operations/{operation_id}").json()["operation"]["state"] == "REQUESTED"
    assert client.post(f"{prefix}/verify/{operation_id}").status_code == 503

    current_user["value"] = analyst
    assert client.get(f"{prefix}/approvals/{approval['approval_id']}").status_code == 403
    assert client.post(f"{prefix}/request", json={
        "approval_id": approval["approval_id"],
        "claim_request_id": str(uuid4()),
        "confirmation": "SUBMIT APPROVED LOCAL FIREWALL REQUEST",
    }).status_code == 403
    client.close()


def test_database_unavailable_and_unsupported_dialect_fail_closed(tmp_path, monkeypatch):
    missing_parent_engine = create_engine(f"sqlite:///{tmp_path / 'missing' / 'db.sqlite'}")
    missing_session = sessionmaker(bind=missing_parent_engine)()
    store = SQLAlchemyEnforcementAuditStore(missing_session)
    with pytest.raises(ApprovalPersistenceError):
        store.create_approval(uuid4(), uuid4(), uuid4(), 1)
    missing_session.close()
    missing_parent_engine.dispose()

    _, factory = _db(tmp_path / "other")
    with factory() as db:
        store = SQLAlchemyEnforcementAuditStore(db)
        monkeypatch.setattr(type(store), "dialect_name", property(lambda _self: "mysql"))
        assert not store.atomic_approval_claims
        with pytest.raises(UnsupportedDatabaseAtomicity):
            store.claim_approval(_claim({
                "approval_id": str(uuid4()), "operation_id": str(uuid4()),
                "policy_digest_sha256": "a" * 64, "preview_digest_sha256": "b" * 64,
                "target_host_identity": "host", "target_scope_id": "scope",
            }))
