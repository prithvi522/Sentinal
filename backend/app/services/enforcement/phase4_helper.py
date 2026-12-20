"""Phase 4 helper protocol and fail-closed operation dispatcher.

This module is deliberately separate from the FastAPI provider. It contains no
firewall command implementation and the default adapter cannot change host
state. A separately installed Windows helper can host this dispatcher after a
reviewed IPC/key-provisioning step.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Protocol
from uuid import UUID, NAMESPACE_URL, uuid4, uuid5

from pydantic import Field, StrictInt, StrictStr, ValidationError, model_validator

from app.services.enforcement.contracts import StrictContract, ValidationIssue, ValidationResult
from app.services.enforcement.authorization_proof import (
    HelperAuthorizationProof,
)
from app.services.enforcement.windows_firewall import (
    WindowsLocalFirewallPolicy,
    canonical_sha256,
)

PHASE4_PROTOCOL_VERSION = 2
MAX_REQUEST_BYTES = 64 * 1024
MAX_REQUEST_LIFETIME_SECONDS = 30
MAX_CLOCK_SKEW_SECONDS = 5
_SID_PATTERN = re.compile(r"^S-1-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){1,14}$")
_BROAD_OR_PRIVILEGED_SIDS = {
    "S-1-1-0",       # Everyone
    "S-1-5-7",       # Anonymous
    "S-1-5-11",      # Authenticated Users
    "S-1-5-18",      # Local System
    "S-1-5-19",      # Local Service
    "S-1-5-20",      # Network Service
    "S-1-5-32-544",  # Builtin Administrators
    "S-1-5-32-545",  # Builtin Users
    "S-1-5-32-546",  # Builtin Guests
}
_audit_logger = logging.getLogger("sentinelai.enforcement.helper")


class HelperOperation(str, Enum):
    STATUS = "STATUS"
    VALIDATE = "VALIDATE"
    PREVIEW = "PREVIEW"
    APPLY_APPROVED = "APPLY_APPROVED"
    VERIFY = "VERIFY"
    ROLLBACK = "ROLLBACK"


class HelperResultCode(str, Enum):
    OK = "OK"
    REJECTED = "REJECTED"
    UNAVAILABLE = "UNAVAILABLE"
    FAILED = "FAILED"


class HelperAuditEvent(StrictContract):
    event_id: UUID
    event_type: str = Field(pattern=r"^[A-Z0-9_]{1,80}$")
    occurred_at: datetime
    request_id: str | None = Field(default=None, max_length=36)
    operation_id: str | None = Field(default=None, max_length=36)
    operation: HelperOperation | None = None
    result_code: str = Field(pattern=r"^[A-Z0-9_]{1,80}$")
    caller_authorized: bool
    approval_id: UUID | None = None
    policy_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    preview_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    handoff_id: UUID | None = None
    binding_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")
    rollback_claim_id: UUID | None = None
    evidence_digest_sha256: str | None = Field(default=None, pattern=r"^[a-fA-F0-9]{64}$")


class HelperAuditSink(Protocol):
    durable: bool

    def record(self, event: HelperAuditEvent) -> None: ...


class StructuredLoggerAuditSink:
    """Structured, secret-free audit emission; deployment may inject durable sink."""

    durable = False

    def record(self, event: HelperAuditEvent) -> None:
        _audit_logger.info("helper_audit %s", event.model_dump_json())


class SqliteHelperAuditSink:
    """Append-only, idempotent helper audit store requiring explicit provisioning.

    This is durable against ordinary process restart with SQLite FULL sync; it
    is not tamper-proof against a local administrator or storage compromise.
    """

    durable = True
    SCHEMA_VERSION = 1

    def __init__(self, path: str):
        self.path = str(Path(path).resolve())
        self._lock = threading.RLock()
        if not Path(self.path).is_file():
            raise RuntimeError("helper audit database is missing; explicit provisioning is required")
        try:
            with self._connect() as connection:
                self._validate_schema(connection)
        except sqlite3.DatabaseError as exc:
            raise RuntimeError("helper audit database is inaccessible or corrupted") from exc

    @classmethod
    def provision(cls, path: str) -> "SqliteHelperAuditSink":
        target = Path(path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with target.open("xb"):
                pass
        except FileExistsError as exc:
            raise RuntimeError("refusing to provision over an existing helper audit database") from exc
        try:
            with sqlite3.connect(str(target), timeout=5, isolation_level="IMMEDIATE") as connection:
                connection.execute("PRAGMA synchronous=FULL")
                connection.execute(
                    "CREATE TABLE helper_audit_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
                    "store_id TEXT NOT NULL, schema_version INTEGER NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE helper_audit_events (event_id TEXT PRIMARY KEY, payload_json TEXT NOT NULL)"
                )
                connection.execute(
                    "INSERT INTO helper_audit_meta(singleton, store_id, schema_version) VALUES (1, ?, ?)",
                    (str(uuid4()), cls.SCHEMA_VERSION),
                )
                connection.execute(f"PRAGMA user_version={cls.SCHEMA_VERSION}")
        except (OSError, sqlite3.DatabaseError) as exc:
            raise RuntimeError("explicit helper audit provisioning did not complete") from exc
        return cls(str(target))

    def _connect(self) -> sqlite3.Connection:
        uri = Path(self.path).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, timeout=5, isolation_level="IMMEDIATE", uri=True)
        connection.execute("PRAGMA synchronous=FULL")
        return connection

    @classmethod
    def _validate_schema(cls, connection: sqlite3.Connection) -> None:
        meta_cols = {row[1] for row in connection.execute("PRAGMA table_info(helper_audit_meta)")}
        event_cols = {row[1] for row in connection.execute("PRAGMA table_info(helper_audit_events)")}
        meta = connection.execute("SELECT store_id, schema_version FROM helper_audit_meta WHERE singleton=1").fetchall()
        if (
            connection.execute("PRAGMA user_version").fetchone()[0] != cls.SCHEMA_VERSION
            or not {"singleton", "store_id", "schema_version"}.issubset(meta_cols)
            or not {"event_id", "payload_json"}.issubset(event_cols)
            or len(meta) != 1 or meta[0][1] != cls.SCHEMA_VERSION
        ):
            raise RuntimeError("helper audit database identity or schema is inconsistent")

    def record(self, event: HelperAuditEvent) -> None:
        payload = event.model_dump_json()
        try:
            with self._lock, self._connect() as connection:
                prior = connection.execute(
                    "SELECT payload_json FROM helper_audit_events WHERE event_id=?", (str(event.event_id),),
                ).fetchone()
                if prior is not None:
                    old_event = json.loads(prior[0])
                    new_event = json.loads(payload)
                    old_event.pop("occurred_at", None)
                    new_event.pop("occurred_at", None)
                    if old_event != new_event:
                        raise RuntimeError("helper audit event ID was reused with different content")
                    return
                connection.execute(
                    "INSERT INTO helper_audit_events(event_id, payload_json) VALUES (?, ?)",
                    (str(event.event_id), payload),
                )
            with self._lock, self._connect() as connection:
                saved = connection.execute(
                    "SELECT payload_json FROM helper_audit_events WHERE event_id=?", (str(event.event_id),),
                ).fetchone()
            if saved is None or saved[0] != payload:
                raise RuntimeError("helper audit event did not survive readback")
        except sqlite3.DatabaseError as exc:
            raise RuntimeError("durable helper audit write failed") from exc


class _EmptyPayload(StrictContract):
    pass


class _PolicyPayload(StrictContract):
    policy: WindowsLocalFirewallPolicy


class _ApplyPayload(StrictContract):
    policy: WindowsLocalFirewallPolicy
    authorization: HelperAuthorizationProof


class HelperRequest(StrictContract):
    """Bounded, authenticated, versioned helper request.

    `payload` is validated against an operation-specific strict model during
    construction, so nested policy fields are validated by the same backend
    policy schema used by the API.
    """

    protocol_version: StrictInt = Field(ge=PHASE4_PROTOCOL_VERSION, le=PHASE4_PROTOCOL_VERSION)
    request_id: UUID
    operation_id: UUID | None = None
    operation: HelperOperation
    issued_at: datetime
    expires_at: datetime
    nonce: UUID
    payload: dict[str, Any]
    request_mac: str = Field(pattern=r"^[a-fA-F0-9]{64}$")

    @model_validator(mode="after")
    def validate_request(self) -> "HelperRequest":
        if self.issued_at.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError("request timestamps must include a timezone")
        if self.expires_at <= self.issued_at:
            raise ValueError("request expiry must follow issue time")
        if (self.expires_at - self.issued_at).total_seconds() > MAX_REQUEST_LIFETIME_SECONDS:
            raise ValueError("request lifetime cannot exceed 30 seconds")
        needs_operation = self.operation in {
            HelperOperation.PREVIEW,
            HelperOperation.APPLY_APPROVED,
            HelperOperation.VERIFY,
            HelperOperation.ROLLBACK,
        }
        if needs_operation != (self.operation_id is not None):
            raise ValueError("operation ID is required only for operation-scoped requests")
        payload_type = {
            HelperOperation.STATUS: _EmptyPayload,
            HelperOperation.VALIDATE: _PolicyPayload,
            HelperOperation.PREVIEW: _PolicyPayload,
            HelperOperation.APPLY_APPROVED: _ApplyPayload,
            HelperOperation.VERIFY: _EmptyPayload,
            HelperOperation.ROLLBACK: _EmptyPayload,
        }[self.operation]
        payload_type.model_validate(self.payload)
        return self

    def typed_payload(self) -> StrictContract:
        payload_type = {
            HelperOperation.STATUS: _EmptyPayload,
            HelperOperation.VALIDATE: _PolicyPayload,
            HelperOperation.PREVIEW: _PolicyPayload,
            HelperOperation.APPLY_APPROVED: _ApplyPayload,
            HelperOperation.VERIFY: _EmptyPayload,
            HelperOperation.ROLLBACK: _EmptyPayload,
        }[self.operation]
        return payload_type.model_validate(self.payload)


class HelperResponse(StrictContract):
    protocol_version: StrictInt = Field(ge=PHASE4_PROTOCOL_VERSION, le=PHASE4_PROTOCOL_VERSION)
    request_id: UUID
    operation_id: UUID | None = None
    result: HelperResultCode
    completed_at: datetime
    payload: dict[str, Any]
    response_mac: str = Field(pattern=r"^[a-fA-F0-9]{64}$")


class CallerIdentity(Protocol):
    def caller_sid(self) -> str: ...


class ProtectedKeyProvider(Protocol):
    """Supplies an IPC MAC key from an externally provisioned protected store."""

    def get_key(self) -> bytes: ...


class HelperReplayStore(Protocol):
    def claim(self, request_id: UUID, nonce: UUID, expires_at: datetime, now: datetime) -> bool: ...
    def claim_authorization(self, proof: HelperAuthorizationProof, now: datetime) -> bool: ...


class SqliteHelperReplayStore:
    """Durable replay guard for the helper-owned private state database.

    `path` is trusted service configuration, never request data. The future
    service installer must protect its parent directory with a restrictive ACL.
    This store is not a Phase 3/application database migration.
    """

    SCHEMA_VERSION = 2

    def __init__(self, path: str):
        self.path = str(Path(path).resolve())
        self._lock = threading.RLock()
        if not Path(self.path).is_file():
            raise RuntimeError("helper replay database is missing; explicit provisioning is required")
        try:
            with self._connect() as connection:
                self._validate_schema(connection)
        except sqlite3.DatabaseError as exc:
            raise RuntimeError("helper replay database is inaccessible or corrupted") from exc

    @classmethod
    def provision(cls, path: str) -> "SqliteHelperReplayStore":
        target = Path(path).resolve()
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with target.open("xb"):
                pass
        except FileExistsError as exc:
            raise RuntimeError("refusing to provision over an existing replay database") from exc
        try:
            with sqlite3.connect(str(target), timeout=5, isolation_level="IMMEDIATE") as connection:
                connection.execute("PRAGMA synchronous=FULL")
                connection.execute(
                    "CREATE TABLE helper_state_meta (singleton INTEGER PRIMARY KEY CHECK(singleton=1), "
                    "store_id TEXT NOT NULL, schema_version INTEGER NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE helper_replay (request_id TEXT PRIMARY KEY, nonce TEXT NOT NULL UNIQUE, expires_at TEXT NOT NULL)"
                )
                connection.execute(
                    "CREATE TABLE helper_authorizations (authorization_id TEXT PRIMARY KEY, operation_id TEXT NOT NULL, "
                    "approval_id TEXT NOT NULL, purpose TEXT NOT NULL, request_id TEXT NOT NULL UNIQUE, proof_mac TEXT NOT NULL, "
                    "claimed_at TEXT NOT NULL, UNIQUE(operation_id, purpose))"
                )
                connection.execute(
                    "INSERT INTO helper_state_meta(singleton, store_id, schema_version) VALUES (1, ?, ?)",
                    (str(uuid4()), cls.SCHEMA_VERSION),
                )
                connection.execute(f"PRAGMA user_version={cls.SCHEMA_VERSION}")
        except (OSError, sqlite3.DatabaseError) as exc:
            raise RuntimeError("explicit helper replay-store provisioning did not complete") from exc
        return cls(str(target))

    def _connect(self) -> sqlite3.Connection:
        uri = Path(self.path).as_uri() + "?mode=rw"
        connection = sqlite3.connect(uri, timeout=5, isolation_level="IMMEDIATE", uri=True)
        connection.execute("PRAGMA synchronous=FULL")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    @classmethod
    def _validate_schema(cls, connection: sqlite3.Connection) -> None:
        if connection.execute("PRAGMA user_version").fetchone()[0] != cls.SCHEMA_VERSION:
            raise RuntimeError("helper replay database schema version is incompatible")
        required = {
            "helper_state_meta": {"singleton", "store_id", "schema_version"},
            "helper_replay": {"request_id", "nonce", "expires_at"},
            "helper_authorizations": {"authorization_id", "operation_id", "approval_id", "purpose", "request_id", "proof_mac", "claimed_at"},
        }
        for table, expected in required.items():
            actual = {row[1] for row in connection.execute(f"PRAGMA table_info({table})")}
            if not expected.issubset(actual):
                raise RuntimeError("helper replay database schema is incomplete")
        meta = connection.execute("SELECT store_id, schema_version FROM helper_state_meta WHERE singleton=1").fetchall()
        if len(meta) != 1 or meta[0][1] != cls.SCHEMA_VERSION:
            raise RuntimeError("helper replay database identity is missing or inconsistent")

    def claim(self, request_id: UUID, nonce: UUID, expires_at: datetime, now: datetime) -> bool:
        with self._lock, self._connect() as connection:
            connection.execute("DELETE FROM helper_replay WHERE expires_at <= ?", (_utc_text(now),))
            try:
                connection.execute(
                    "INSERT INTO helper_replay(request_id, nonce, expires_at) VALUES (?, ?, ?)",
                    (str(request_id), str(nonce), _utc_text(expires_at)),
                )
            except sqlite3.IntegrityError:
                return False
            return True

    def claim_authorization(self, proof: HelperAuthorizationProof, now: datetime) -> bool:
        """Persist one use of each approval/operation authorization permanently."""
        with self._lock, self._connect() as connection:
            try:
                connection.execute(
                    "INSERT INTO helper_authorizations(authorization_id, operation_id, approval_id, purpose, request_id, proof_mac, claimed_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (str(proof.binding.handoff_id) + ":" + str(proof.request_id), str(proof.binding.operation_id),
                     str(proof.binding.approval_id), proof.purpose.value, str(proof.request_id), proof.proof_mac,
                     _utc_text(now)),
                )
            except sqlite3.IntegrityError:
                return False
            return True


class HelperMac:
    """Canonical JSON HMAC-SHA256 signing and verification."""

    def __init__(self, key_provider: ProtectedKeyProvider):
        self.key_provider = key_provider

    @staticmethod
    def _canonical(value: dict[str, Any], omitted: str) -> bytes:
        return json.dumps(
            {key: item for key, item in value.items() if key != omitted},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
        ).encode("utf-8")

    def sign_request(self, values: dict[str, Any]) -> str:
        normalized = HelperRequest.model_validate({**values, "request_mac": "0" * 64}).model_dump(mode="json")
        return hmac.new(self._key(), self._canonical(normalized, "request_mac"), hashlib.sha256).hexdigest()

    def verify_request(self, request: HelperRequest) -> bool:
        values = request.model_dump(mode="json")
        expected = hmac.new(self._key(), self._canonical(values, "request_mac"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, request.request_mac)

    def sign_response(self, values: dict[str, Any]) -> str:
        normalized = HelperResponse.model_validate({**values, "response_mac": "0" * 64}).model_dump(mode="json")
        return hmac.new(self._key(), self._canonical(normalized, "response_mac"), hashlib.sha256).hexdigest()

    def verify_response(self, values: dict[str, Any]) -> bool:
        try:
            response = HelperResponse.model_validate(values)
        except ValidationError:
            return False
        normalized = response.model_dump(mode="json")
        expected = hmac.new(self._key(), self._canonical(normalized, "response_mac"), hashlib.sha256).hexdigest()
        return hmac.compare_digest(expected, response.response_mac)

    def _key(self) -> bytes:
        key = self.key_provider.get_key()
        if not isinstance(key, bytes) or len(key) < 32:
            raise RuntimeError("protected helper authentication key is unavailable")
        return key


class HelperOperationAdapter(Protocol):
    """Typed fixed-operation seam. Implementations must not accept commands."""

    def status(self) -> dict[str, Any]: ...
    def validate(self, policy: WindowsLocalFirewallPolicy) -> dict[str, Any]: ...
    def preview(self, operation_id: UUID, policy: WindowsLocalFirewallPolicy) -> dict[str, Any]: ...
    def apply_approved(self, operation_id: UUID, policy: WindowsLocalFirewallPolicy, authorization: HelperAuthorizationProof) -> dict[str, Any]: ...
    def verify(self, operation_id: UUID) -> dict[str, Any]: ...
    def rollback(self, operation_id: UUID) -> dict[str, Any]: ...


class DisabledHelperAdapter:
    """Default adapter; never inspects or changes Windows Firewall state."""

    def status(self) -> dict[str, Any]:
        return {"configured": False, "reason": "Windows helper operation adapter is not configured."}

    def validate(self, policy: WindowsLocalFirewallPolicy) -> dict[str, Any]:
        return ValidationResult(
            valid=False,
            issues=(ValidationIssue(
                code="HELPER_NOT_CONFIGURED",
                message="Policy syntax is valid, but helper-side target and recovery checks are unavailable.",
                field="target_id",
            ),),
        ).model_dump(mode="json")

    def preview(self, operation_id: UUID, policy: WindowsLocalFirewallPolicy) -> dict[str, Any]:
        return {"available": False, "reason": "Firewall preview adapter is not configured."}

    def apply_approved(self, operation_id: UUID, policy: WindowsLocalFirewallPolicy, authorization: HelperAuthorizationProof) -> dict[str, Any]:
        return {"applied": False, "reason": "Firewall operation adapter is not configured."}

    def verify(self, operation_id: UUID) -> dict[str, Any]:
        return {"verified": False, "reason": "Firewall readback adapter is not configured."}

    def rollback(self, operation_id: UUID) -> dict[str, Any]:
        return {"verified": False, "reason": "Firewall rollback adapter is not configured."}


class ApprovalVerifier(Protocol):
    def verify(
        self, proof: HelperAuthorizationProof, *, request_id: UUID, operation_id: UUID,
        policy_digest_sha256: str, target_host_identity: str, now: datetime,
    ) -> bool: ...


class DenyUnconfiguredApprovalVerifier:
    def verify(
        self, proof: HelperAuthorizationProof, *, request_id: UUID, operation_id: UUID,
        policy_digest_sha256: str, target_host_identity: str, now: datetime,
    ) -> bool:
        return False


class HelperProtocolError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class Phase4HelperDispatcher:
    """Authenticate, authorize, replay-check, and dispatch one bounded request."""

    def __init__(
        self,
        *,
        allowed_caller_sid: str,
        key_provider: ProtectedKeyProvider,
        replay_store: HelperReplayStore,
        adapter: HelperOperationAdapter | None = None,
        approval_verifier: ApprovalVerifier | None = None,
        audit_sink: HelperAuditSink | None = None,
        clock: Callable[[], datetime] | None = None,
    ):
        if (
            not _SID_PATTERN.fullmatch(allowed_caller_sid)
            or allowed_caller_sid.upper() in _BROAD_OR_PRIVILEGED_SIDS
        ):
            raise ValueError("an explicit Windows caller SID is required")
        self.allowed_caller_sid = allowed_caller_sid
        self.mac = HelperMac(key_provider)
        self.replay_store = replay_store
        self.adapter = adapter or DisabledHelperAdapter()
        self.approval_verifier = approval_verifier or DenyUnconfiguredApprovalVerifier()
        self.audit_sink = audit_sink or StructuredLoggerAuditSink()
        self.clock = clock or (lambda: datetime.now(timezone.utc))

    def handle(self, raw: bytes, caller_sid: str) -> bytes:
        request_id: str | None = None
        operation_id: str | None = None
        operation: HelperOperation | None = None
        caller_authorized = caller_sid == self.allowed_caller_sid
        try:
            if len(raw) > MAX_REQUEST_BYTES:
                raise HelperProtocolError("REQUEST_TOO_LARGE", "helper request exceeds the configured size limit")
            try:
                value = json.loads(raw.decode("utf-8"))
                request = HelperRequest.model_validate(value)
            except (UnicodeDecodeError, json.JSONDecodeError, ValidationError, TypeError) as exc:
                raise HelperProtocolError("MALFORMED_REQUEST", "helper request is malformed or violates the protocol schema") from exc
            request_id = str(request.request_id)
            operation_id = str(request.operation_id) if request.operation_id else None
            operation = request.operation
            if not caller_authorized:
                raise HelperProtocolError("CALLER_NOT_AUTHORIZED", "calling service identity is not authorized")
            now = _utc(self.clock())
            issued = _utc(request.issued_at)
            expires = _utc(request.expires_at)
            if (
                issued > now + timedelta(seconds=MAX_CLOCK_SKEW_SECONDS)
                or now >= expires
                or (now - issued).total_seconds() > MAX_REQUEST_LIFETIME_SECONDS
            ):
                raise HelperProtocolError("REQUEST_EXPIRED", "helper request is not within its valid time window")
            if not self.mac.verify_request(request):
                raise HelperProtocolError("AUTHENTICATION_FAILED", "helper request authentication failed")
            if not self.replay_store.claim(request.request_id, request.nonce, expires, now):
                raise HelperProtocolError("REPLAY_REJECTED", "helper request ID or nonce has already been used")
            self._audit(request_id, operation_id, operation, "REQUEST_ACCEPTED", caller_authorized, now, request)
            try:
                result, payload = self._dispatch(request, now)
            except Exception as exc:
                self._audit(request_id, operation_id, operation, "DISPATCH_FAILED", caller_authorized, now, request)
                raise HelperProtocolError("OPERATION_FAILED", f"helper operation failed ({type(exc).__name__})") from exc
            response_values = {
                "protocol_version": PHASE4_PROTOCOL_VERSION,
                "request_id": request.request_id,
                "operation_id": request.operation_id,
                "result": result,
                "completed_at": now,
                "payload": payload,
            }
            response = HelperResponse(**response_values, response_mac=self.mac.sign_response(response_values))
            self._audit(request_id, operation_id, operation, f"RESULT_{result.value}", caller_authorized, now, request)
            return response.model_dump_json().encode("utf-8")
        except HelperProtocolError as exc:
            self._audit(request_id, operation_id, operation, exc.code, caller_authorized, self.clock(), request if "request" in locals() else None)
            raise

    def _audit(
        self,
        request_id: str | None,
        operation_id: str | None,
        operation: HelperOperation | None,
        result_code: str,
        caller_authorized: bool,
        occurred_at: datetime,
        request: HelperRequest | None = None,
    ) -> None:
        try:
            payload = request.payload if request is not None else {}
            authorization = payload.get("authorization", {}) if isinstance(payload, dict) else {}
            binding = authorization.get("binding", {}) if isinstance(authorization, dict) else {}
            event_id = (
                uuid5(NAMESPACE_URL, f"sentinelai-helper:{request_id}:{result_code}")
                if request_id else uuid4()
            )
            self.audit_sink.record(HelperAuditEvent(
                event_id=event_id,
                event_type="HELPER_REQUEST",
                occurred_at=_utc(occurred_at),
                request_id=request_id,
                operation_id=operation_id,
                operation=operation,
                result_code=result_code,
                caller_authorized=caller_authorized,
                approval_id=binding.get("approval_id"),
                policy_digest_sha256=binding.get("policy_digest_sha256"),
                preview_digest_sha256=binding.get("preview_digest_sha256"),
                handoff_id=binding.get("handoff_id"),
                binding_digest_sha256=binding.get("binding_digest_sha256"),
            ))
        except Exception:
            # Audit-sink failures fail closed for operations; no request may
            # proceed when a structured security event cannot be recorded.
            raise HelperProtocolError("AUDIT_UNAVAILABLE", "helper audit event could not be recorded")

    def _dispatch(self, request: HelperRequest, now: datetime) -> tuple[HelperResultCode, dict[str, Any]]:
        payload = request.typed_payload()
        if request.operation == HelperOperation.STATUS:
            return HelperResultCode.OK, self.adapter.status()
        if request.operation == HelperOperation.VALIDATE:
            assert isinstance(payload, _PolicyPayload)
            validated_policy = WindowsLocalFirewallPolicy.model_validate(payload.policy.model_dump(mode="python"))
            return HelperResultCode.OK, self.adapter.validate(validated_policy)
        if request.operation == HelperOperation.PREVIEW:
            assert isinstance(payload, _PolicyPayload) and request.operation_id is not None
            validated_policy = WindowsLocalFirewallPolicy.model_validate(payload.policy.model_dump(mode="python"))
            return HelperResultCode.UNAVAILABLE, self.adapter.preview(request.operation_id, validated_policy)
        if request.operation == HelperOperation.APPLY_APPROVED:
            assert isinstance(payload, _ApplyPayload) and request.operation_id is not None
            validated_policy = WindowsLocalFirewallPolicy.model_validate(payload.policy.model_dump(mode="python"))
            authorization = payload.authorization
            digest = canonical_sha256(validated_policy.model_dump(mode="json"))
            if getattr(self.audit_sink, "durable", False) is not True:
                return HelperResultCode.REJECTED, {"applied": False, "reason": "durable helper audit is not configured"}
            if (
                not self.approval_verifier.verify(
                    authorization, request_id=request.request_id, operation_id=request.operation_id,
                    policy_digest_sha256=digest, target_host_identity=validated_policy.target_id, now=now,
                )
                or not self.replay_store.claim_authorization(authorization, now)
            ):
                return HelperResultCode.REJECTED, {"applied": False, "reason": "approval proof, lease acknowledgement, or single-use authorization is invalid"}
            begin_apply = getattr(self.approval_verifier, "begin_apply", None)
            if not callable(begin_apply) or not begin_apply(authorization):
                return HelperResultCode.REJECTED, {"applied": False, "reason": "watchdog lease could not be atomically moved to APPLYING"}
            return HelperResultCode.UNAVAILABLE, self.adapter.apply_approved(request.operation_id, validated_policy, authorization)
        if request.operation == HelperOperation.VERIFY:
            assert request.operation_id is not None
            return HelperResultCode.UNAVAILABLE, self.adapter.verify(request.operation_id)
        assert request.operation == HelperOperation.ROLLBACK and request.operation_id is not None
        if getattr(self.audit_sink, "durable", False) is not True:
            return HelperResultCode.REJECTED, {"rolled_back": False, "reason": "durable helper audit is not configured"}
        return HelperResultCode.REJECTED, {
            "rolled_back": False,
            "reason": "manual helper rollback authorization is not configured; watchdog rollback remains separate",
        }


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    return value.astimezone(timezone.utc)


def _utc_text(value: datetime) -> str:
    return _utc(value).isoformat(timespec="microseconds")

