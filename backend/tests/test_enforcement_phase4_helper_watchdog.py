from __future__ import annotations

import json
import ast
from pathlib import Path
import sqlite3
from datetime import datetime, timedelta, timezone
from uuid import uuid4

import pytest
from pydantic import ValidationError

from app.services.enforcement.local_firewall_helper import HelperApproval
from app.services.enforcement.phase4_helper import (
    DisabledHelperAdapter,
    HelperAuditEvent,
    HelperMac,
    HelperOperation,
    HelperProtocolError,
    HelperRequest,
    HelperResponse,
    HelperResultCode,
    Phase4HelperDispatcher,
    SqliteHelperReplayStore,
)
from app.services.enforcement.rollback_watchdog import (
    ApplyReadback,
    DisabledOwnedFirewallRollbackAdapter,
    IndependentRollbackWatchdog,
    RollbackReadback,
    SqliteWatchdogStore,
    WatchdogState,
    WatchdogStateError,
)
from app.services.enforcement.windows_firewall import (
    AllowedOperation,
    FirewallDirection,
    FirewallProfile,
    FirewallProtocol,
    FirewallRuleSpec,
    WindowsLocalFirewallPolicy,
)
from app.services.enforcement.windows_named_pipe import PIPE_NAME, WindowsNamedPipeClient, WindowsNamedPipeServer

CALLER_SID = "S-1-5-21-100-200-300-1001"
HELPER_SID = "S-1-5-80-12345-23456-34567-45678-56789"
KEY = b"test-only-key-material-with-more-than-32-bytes"
NOW = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)


class TestKey:
    def get_key(self) -> bytes:
        return KEY


class FakeAdapter:
    def __init__(self):
        self.calls = []

    def status(self):
        self.calls.append(("STATUS",))
        return {"configured": False}

    def validate(self, policy):
        self.calls.append(("VALIDATE", policy.target_id))
        return {"valid": True, "issues": []}

    def preview(self, operation_id, policy):
        self.calls.append(("PREVIEW", operation_id))
        return {"available": False}

    def apply_approved(self, operation_id, policy, approval):
        self.calls.append(("APPLY_APPROVED", operation_id))
        return {"applied": False}

    def verify(self, operation_id):
        self.calls.append(("VERIFY", operation_id))
        return {"verified": False}

    def rollback(self, operation_id):
        self.calls.append(("ROLLBACK", operation_id))
        return {"verified": False}


class AllowApproval:
    def verify(self, approval, operation_id, policy_digest, now):
        return True


class SingleUseApprovalVerifier:
    def __init__(self):
        self.claimed = set()

    def verify(self, approval, operation_id, policy_digest, now):
        if approval.approval_id in self.claimed:
            return False
        self.claimed.add(approval.approval_id)
        return True


class CaptureAudit:
    durable = True

    def __init__(self):
        self.events = []

    def record(self, event: HelperAuditEvent):
        self.events.append(event)


def make_policy(**overrides):
    values = {
        "policy_id": "test-policy",
        "policy_version": 1,
        "operation": AllowedOperation.TEMPORARY_LOCAL_HOST_ISOLATION,
        "target_id": "local-host-1",
        "scope_id": "test-scope",
        "lease_seconds": 90,
        "recovery_path_id": "management-vlan",
        "rules": (
            FirewallRuleSpec(
                direction=FirewallDirection.OUTBOUND,
                protocol=FirewallProtocol.TCP,
                remote_networks=("198.51.100.10/32",),
                destination_ports=(443,),
                profiles=(FirewallProfile.PRIVATE,),
                interface_aliases=("Ethernet",),
            ),
        ),
    }
    values.update(overrides)
    return WindowsLocalFirewallPolicy(**values)


def make_request(key, operation=HelperOperation.STATUS, payload=None, operation_id=None, **overrides):
    values = {
        "protocol_version": 2,
        "request_id": uuid4(),
        "operation_id": operation_id,
        "operation": operation,
        "issued_at": NOW,
        "expires_at": NOW + timedelta(seconds=10),
        "nonce": uuid4(),
        "payload": payload or {},
        "request_mac": "0" * 64,
    }
    values.update(overrides)
    mac = HelperMac(key)
    values["request_mac"] = mac.sign_request(values)
    return HelperRequest.model_validate(values)


def make_dispatcher(tmp_path, *, adapter=None, approval_verifier=None, audit_sink=None, clock=lambda: NOW):
    return Phase4HelperDispatcher(
        allowed_caller_sid=CALLER_SID,
        key_provider=TestKey(),
        replay_store=SqliteHelperReplayStore(str(tmp_path / "helper-replay.sqlite3")),
        adapter=adapter,
        approval_verifier=approval_verifier,
        audit_sink=audit_sink,
        clock=clock,
    )


def test_phase4_protocol_authenticates_identity_mac_and_response(tmp_path):
    adapter = FakeAdapter()
    audit = CaptureAudit()
    dispatcher = make_dispatcher(tmp_path, adapter=adapter, audit_sink=audit)
    request = make_request(TestKey(), payload={})
    response = HelperResponse.model_validate_json(dispatcher.handle(request.model_dump_json().encode(), CALLER_SID))
    assert response.result == HelperResultCode.OK
    assert response.payload == {"configured": False}
    assert HelperMac(TestKey()).verify_response(response.model_dump(mode="json"))
    assert adapter.calls == [("STATUS",)]
    assert [event.result_code for event in audit.events] == ["REQUEST_ACCEPTED", "RESULT_OK"]
    assert not hasattr(audit.events[0], "payload")


def test_phase4_rejects_wrong_identity_bad_mac_expiry_and_replay(tmp_path):
    dispatcher = make_dispatcher(tmp_path)
    request = make_request(TestKey())
    with pytest.raises(HelperProtocolError, match="not authorized"):
        dispatcher.handle(request.model_dump_json().encode(), "S-1-5-21-9")

    tampered = request.model_dump(mode="json")
    tampered["request_mac"] = "f" * 64
    with pytest.raises(HelperProtocolError, match="authentication failed"):
        dispatcher.handle(json.dumps(tampered).encode(), CALLER_SID)

    expired = make_request(
        TestKey(), request_id=uuid4(), nonce=uuid4(),
        issued_at=NOW - timedelta(seconds=20), expires_at=NOW,
    )
    with pytest.raises(HelperProtocolError, match="valid time window"):
        dispatcher.handle(expired.model_dump_json().encode(), CALLER_SID)

    dispatcher.handle(request.model_dump_json().encode(), CALLER_SID)
    with pytest.raises(HelperProtocolError, match="already been used"):
        dispatcher.handle(request.model_dump_json().encode(), CALLER_SID)
    nonce_replay = make_request(TestKey(), request_id=uuid4(), nonce=request.nonce)
    with pytest.raises(HelperProtocolError, match="already been used"):
        dispatcher.handle(nonce_replay.model_dump_json().encode(), CALLER_SID)


def test_phase4_rejects_versions_operations_unknown_fields_and_large_requests(tmp_path):
    dispatcher = make_dispatcher(tmp_path)
    base = make_request(TestKey()).model_dump(mode="json")
    for change in (
        {"protocol_version": 3},
        {"protocol_version": "2"},
        {"operation": "RUN_COMMAND"},
        {"extra": "forbidden"},
        {"payload": {"cmd": "powershell"}},
    ):
        with pytest.raises(HelperProtocolError, match="malformed"):
            dispatcher.handle(json.dumps({**base, **change}).encode(), CALLER_SID)
    with pytest.raises(HelperProtocolError, match="size limit"):
        dispatcher.handle(b"x" * (64 * 1024 + 1), CALLER_SID)


def test_phase4_nested_policy_validation_and_explicit_approval_gate(tmp_path):
    policy = make_policy()
    adapter = FakeAdapter()
    dispatcher = make_dispatcher(
        tmp_path, adapter=adapter, approval_verifier=AllowApproval(), audit_sink=CaptureAudit(),
    )
    invalid_request = make_request(TestKey(), HelperOperation.VALIDATE, {"policy": policy.model_dump(mode="json")})
    invalid_payload = invalid_request.model_dump(mode="json")
    invalid_payload["payload"]["policy"]["shell"] = "blocked"
    with pytest.raises(HelperProtocolError, match="malformed"):
        dispatcher.handle(json.dumps(invalid_payload).encode(), CALLER_SID)

    operation_id = uuid4()
    digest = __import__("app.services.enforcement.windows_firewall", fromlist=["canonical_sha256"]).canonical_sha256(
        policy.model_dump(mode="json")
    )
    approval = HelperApproval(
        approval_id=uuid4(), administrator_user_id=5, preview_id=uuid4(),
        policy_digest_sha256=digest, target_id=policy.target_id,
        expires_at=NOW + timedelta(minutes=1),
    )
    request = make_request(
        TestKey(), HelperOperation.APPLY_APPROVED,
        {"policy": policy.model_dump(mode="json"), "approval": approval.model_dump(mode="json")},
        operation_id,
    )
    response = HelperResponse.model_validate_json(dispatcher.handle(request.model_dump_json().encode(), CALLER_SID))
    assert response.result == HelperResultCode.UNAVAILABLE
    assert adapter.calls == [("APPLY_APPROVED", operation_id)]

    mismatched = approval.model_copy(update={"policy_digest_sha256": "e" * 64})
    bad_digest = make_request(
        TestKey(), HelperOperation.APPLY_APPROVED,
        {"policy": policy.model_dump(mode="json"), "approval": mismatched.model_dump(mode="json")},
        uuid4(),
    )
    rejected_digest = HelperResponse.model_validate_json(
        dispatcher.handle(bad_digest.model_dump_json().encode(), CALLER_SID)
    )
    assert rejected_digest.result == HelperResultCode.REJECTED
    assert adapter.calls == [("APPLY_APPROVED", operation_id)]

    no_durable_audit = make_dispatcher(
        tmp_path, adapter=adapter, approval_verifier=AllowApproval(),
    )
    request_without_audit = make_request(
        TestKey(), HelperOperation.APPLY_APPROVED,
        {"policy": policy.model_dump(mode="json"), "approval": approval.model_dump(mode="json")},
        uuid4(),
    )
    audit_rejected = HelperResponse.model_validate_json(
        no_durable_audit.handle(request_without_audit.model_dump_json().encode(), CALLER_SID)
    )
    assert audit_rejected.result == HelperResultCode.REJECTED
    assert adapter.calls == [("APPLY_APPROVED", operation_id)]

    deny_dir = tmp_path / "deny"
    deny_dir.mkdir()
    deny_dispatcher = make_dispatcher(deny_dir, adapter=adapter)
    denied = make_request(
        TestKey(), HelperOperation.APPLY_APPROVED,
        {"policy": policy.model_dump(mode="json"), "approval": approval.model_dump(mode="json")},
        uuid4(),
    )
    rejected = HelperResponse.model_validate_json(deny_dispatcher.handle(denied.model_dump_json().encode(), CALLER_SID))
    assert rejected.result == HelperResultCode.REJECTED
    assert adapter.calls == [("APPLY_APPROVED", operation_id)]


def test_phase4_requires_approval_payload_and_rejects_duplicate_approval_claim(tmp_path):
    policy = make_policy()
    policy_digest = __import__("app.services.enforcement.windows_firewall", fromlist=["canonical_sha256"]).canonical_sha256(
        policy.model_dump(mode="json")
    )
    approval = HelperApproval(
        approval_id=uuid4(), administrator_user_id=5, preview_id=uuid4(),
        policy_digest_sha256=policy_digest, target_id=policy.target_id,
        expires_at=NOW + timedelta(minutes=1),
    )
    invalid = make_request(TestKey()).model_dump(mode="json")
    invalid["operation"] = "APPLY_APPROVED"
    invalid["operation_id"] = str(uuid4())
    invalid["payload"] = {"policy": policy.model_dump(mode="json")}
    with pytest.raises(HelperProtocolError, match="malformed"):
        make_dispatcher(tmp_path).handle(json.dumps(invalid).encode(), CALLER_SID)

    adapter = FakeAdapter()
    verifier = SingleUseApprovalVerifier()
    (tmp_path / "once").mkdir()
    dispatcher = make_dispatcher(
        tmp_path / "once", adapter=adapter, approval_verifier=verifier, audit_sink=CaptureAudit(),
    )
    payload = {"policy": policy.model_dump(mode="json"), "approval": approval.model_dump(mode="json")}
    first = make_request(TestKey(), HelperOperation.APPLY_APPROVED, payload, uuid4())
    second = make_request(TestKey(), HelperOperation.APPLY_APPROVED, payload, uuid4())
    first_result = HelperResponse.model_validate_json(dispatcher.handle(first.model_dump_json().encode(), CALLER_SID))
    second_result = HelperResponse.model_validate_json(dispatcher.handle(second.model_dump_json().encode(), CALLER_SID))
    assert first_result.result == HelperResultCode.UNAVAILABLE
    assert second_result.result == HelperResultCode.REJECTED
    assert adapter.calls == [("APPLY_APPROVED", first.operation_id)]


def test_pipe_acl_is_sid_scoped_and_transport_is_not_started_by_provider(tmp_path):
    calls = []

    class FakeNativePipe:
        def serve_exchange(self, pipe_name, sddl, max_request_bytes, exchange):
            calls.append((pipe_name, sddl, max_request_bytes))
            request = make_request(TestKey())
            response = exchange(request.model_dump_json().encode(), CALLER_SID)
            assert HelperResponse.model_validate_json(response).result == HelperResultCode.OK

    dispatcher = make_dispatcher(tmp_path)
    server = WindowsNamedPipeServer(
        dispatcher,
        caller_service_sid=CALLER_SID,
        helper_service_sid=HELPER_SID,
        native_api=FakeNativePipe(),
    )
    server.serve_once()
    assert calls[0][0] == PIPE_NAME == r"\\.\pipe\SentinelAI.Enforcement.v2"
    assert f"(A;;GRGW;;;{CALLER_SID})" in calls[0][1]
    assert f"(A;;GA;;;{HELPER_SID})" in calls[0][1]
    assert "Authenticated Users" not in calls[0][1]
    assert calls[0][2] == 64 * 1024


def test_named_pipe_client_signs_requests_and_checks_authenticated_response():
    class FakeNativeClient:
        def __init__(self, *, corrupt_mac=False, wrong_id=False):
            self.corrupt_mac = corrupt_mac
            self.wrong_id = wrong_id

        def client_exchange(self, pipe_name, request_bytes, max_response_bytes):
            request = HelperRequest.model_validate_json(request_bytes)
            assert pipe_name == PIPE_NAME
            assert max_response_bytes == 64 * 1024
            values = {
                "protocol_version": 2,
                "request_id": uuid4() if self.wrong_id else request.request_id,
                "operation_id": request.operation_id,
                "result": HelperResultCode.OK,
                "completed_at": NOW,
                "payload": {"configured": False},
                "response_mac": "0" * 64,
            }
            values["response_mac"] = HelperMac(TestKey()).sign_response(values)
            if self.corrupt_mac:
                values["response_mac"] = "0" * 64
            return HelperResponse.model_validate(values).model_dump_json().encode()

    client = WindowsNamedPipeClient(TestKey(), native_api=FakeNativeClient())
    response = client.request(make_request(TestKey()))
    assert response.payload == {"configured": False}
    with pytest.raises(HelperProtocolError, match="authentication failed"):
        WindowsNamedPipeClient(TestKey(), native_api=FakeNativeClient(corrupt_mac=True)).request(make_request(TestKey()))
    with pytest.raises(HelperProtocolError, match="does not match"):
        WindowsNamedPipeClient(TestKey(), native_api=FakeNativeClient(wrong_id=True)).request(make_request(TestKey()))


class FakeRollbackAdapter:
    def __init__(self, *, fail_first=False, readback=None):
        self.calls = []
        self.fail_first = fail_first
        self.readback = readback or RollbackReadback(ownership_verified=True, evidence_digest_sha256="a" * 64)

    def remove_owned_rules(self, operation_id, expected_rule_names):
        self.calls.append((operation_id, expected_rule_names))
        if self.fail_first:
            self.fail_first = False
            raise OSError("simulated interrupted rollback")
        return self.readback


def test_watchdog_durable_restart_and_verified_idempotent_rollback(tmp_path):
    path = str(tmp_path / "watchdog.sqlite3")
    operation_id = uuid4()
    now = NOW
    rule_names = (f"SentinelAI-{operation_id.hex}-00",)
    store = SqliteWatchdogStore(path)
    first_adapter = FakeRollbackAdapter(fail_first=True)
    watchdog = IndependentRollbackWatchdog(store, first_adapter, clock=lambda: now + timedelta(seconds=90))
    assert watchdog.schedule(operation_id, "b" * 64, now, now + timedelta(seconds=90), rule_names)
    assert watchdog.mark_applying(operation_id)
    assert watchdog.run_once()[0].code == "ROLLBACK_INTERRUPTED"

    restarted_store = SqliteWatchdogStore(path)
    adapter_after_restart = FakeRollbackAdapter()
    restarted = IndependentRollbackWatchdog(restarted_store, adapter_after_restart, clock=lambda: now + timedelta(seconds=91))
    result = restarted.run_once()[0]
    assert result.state == WatchdogState.ROLLED_BACK
    assert result.evidence_digest_sha256 == "a" * 64
    assert adapter_after_restart.calls == [(operation_id, rule_names)]
    assert restarted.rollback_one(operation_id).code == "ALREADY_ROLLED_BACK"
    assert len(adapter_after_restart.calls) == 1


def test_watchdog_requires_bound_actual_apply_readback_before_active(tmp_path):
    store = SqliteWatchdogStore(str(tmp_path / "apply-readback.sqlite3"))
    watchdog = IndependentRollbackWatchdog(store)
    operation_id = uuid4()
    rule_names = (f"SentinelAI-{operation_id.hex}-00",)
    assert watchdog.schedule(operation_id, "f" * 64, NOW, NOW + timedelta(seconds=60), rule_names)
    assert watchdog.mark_applying(operation_id)
    wrong = ApplyReadback(
        ownership_verified=True,
        effective_rule_names=rule_names,
        policy_digest_sha256="e" * 64,
        observed_at=NOW,
        evidence_digest_sha256="1" * 64,
    )
    assert not watchdog.mark_active_after_verified_readback(operation_id, wrong)
    no_ownership = wrong.model_copy(update={"ownership_verified": False, "policy_digest_sha256": "f" * 64})
    assert not watchdog.mark_active_after_verified_readback(operation_id, no_ownership)
    verified = wrong.model_copy(update={"policy_digest_sha256": "f" * 64})
    assert watchdog.mark_active_after_verified_readback(operation_id, verified)
    stored = store.get(operation_id)
    assert stored.state == WatchdogState.ACTIVE
    assert stored.evidence_digest_sha256 == "1" * 64


def test_watchdog_rejects_missing_corrupt_metadata_and_ownership_mismatch(tmp_path):
    path = str(tmp_path / "watchdog.sqlite3")
    store = SqliteWatchdogStore(path)
    adapter = FakeRollbackAdapter()
    watchdog = IndependentRollbackWatchdog(store, adapter, clock=lambda: NOW + timedelta(minutes=10))
    missing = watchdog.rollback_one(uuid4())
    assert missing.code == "STATE_MISSING"
    assert not adapter.calls

    operation_id = uuid4()
    names = (f"SentinelAI-{operation_id.hex}-00",)
    assert watchdog.schedule(operation_id, "c" * 64, NOW, NOW + timedelta(seconds=10), names)
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE watchdog_operations SET owned_rule_names=? WHERE operation_id=?",
            ("not-json", str(operation_id)),
        )
    corrupt = watchdog.rollback_one(operation_id)
    assert corrupt.code == "STATE_CORRUPT"
    assert not adapter.calls

    second_id = uuid4()
    second_names = (f"SentinelAI-{second_id.hex}-00",)
    assert watchdog.schedule(second_id, "d" * 64, NOW, NOW + timedelta(seconds=10), second_names)
    expiring_health = watchdog.health()
    assert not expiring_health.available
    assert expiring_health.active_count == 1
    assert expiring_health.expired_count == 1
    assert expiring_health.corrupt_record_count == 1
    mismatch_adapter = FakeRollbackAdapter(readback=RollbackReadback(
        ownership_verified=False,
        remaining_owned_rule_names=second_names,
        unowned_or_unexpected_rule_names=("unrelated-rule",),
    ))
    mismatch = IndependentRollbackWatchdog(store, mismatch_adapter, clock=lambda: NOW + timedelta(seconds=11))
    result = mismatch.rollback_one(second_id)
    assert result.state == WatchdogState.UNVERIFIED
    assert result.code == "ROLLBACK_READBACK_FAILED"
    assert mismatch_adapter.calls == [(second_id, second_names)]
    assert mismatch.health().unverified_count == 1


def test_watchdog_lease_and_operation_ownership_validation(tmp_path):
    watchdog = IndependentRollbackWatchdog(SqliteWatchdogStore(str(tmp_path / "watchdog.sqlite3")))
    operation_id = uuid4()
    with pytest.raises(ValueError, match="lease"):
        watchdog.schedule(operation_id, "a" * 64, NOW, NOW + timedelta(seconds=301), (f"SentinelAI-{operation_id.hex}-00",))
    with pytest.raises(ValueError, match="track"):
        watchdog.schedule(operation_id, "a" * 64, NOW, NOW + timedelta(seconds=5), ("SentinelAI-unrelated-00",))
    default_result = DisabledOwnedFirewallRollbackAdapter().remove_owned_rules(
        uuid4(), (f"SentinelAI-{uuid4().hex}-00",),
    )
    assert not default_result.ownership_verified


def test_defaults_do_not_execute_commands_or_connect_monitoring_to_enforcement():
    adapter = DisabledHelperAdapter()
    assert adapter.status()["configured"] is False
    default_result = DisabledOwnedFirewallRollbackAdapter().remove_owned_rules(
        uuid4(), (f"SentinelAI-{uuid4().hex}-00",),
    )
    assert not default_result.ownership_verified

    root = Path(__file__).resolve().parents[1] / "app"
    forbidden_modules = {"phase4_helper", "windows_named_pipe", "rollback_watchdog"}
    for path in root.rglob("*.py"):
        if "services\\enforcement" in str(path):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imported = {
            alias.name.rsplit(".", 1)[-1]
            for node in ast.walk(tree)
            if isinstance(node, (ast.Import, ast.ImportFrom))
            for alias in node.names
        }
        assert not (forbidden_modules & imported), f"monitoring/API module imports helper boundary: {path}"

    for name in ("phase4_helper.py", "windows_named_pipe.py", "rollback_watchdog.py"):
        path = Path(__file__).resolve().parents[1] / "app" / "services" / "enforcement" / name
        tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
        imports = {
            alias.name
            for node in ast.walk(tree)
            if isinstance(node, ast.Import)
            for alias in node.names
        }
        assert "subprocess" not in imports
        assert "os.system" not in path.read_text(encoding="utf-8")

