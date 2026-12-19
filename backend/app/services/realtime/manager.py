from __future__ import annotations

import asyncio
import ctypes
import ctypes.util
import errno
import hashlib
import platform
import queue
import re
import threading
import time
import uuid
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any

from app.services.websocket_manager import ConnectionManager
from app.services.realtime.baseline import AdaptiveBaseline
from app.services.realtime.interface_approvals import deployment_interface_tokens
from app.core.config import settings


CAPTURE_ACCESS_STATES = {
    "PROVIDER_UNAVAILABLE",
    "INTERFACE_UNAPPROVED",
    "INTERFACE_UNAVAILABLE",
    "CAPTURE_ACCESS_VERIFIED",
    "CAPTURE_ACCESS_DENIED",
    "ACCESS_NOT_TESTED",
}


def _npcap_admin_only_setting() -> bool | None:
    """Read Npcap's AdminOnly install setting without changing the registry."""
    if platform.system() != "Windows":
        return None
    try:
        import winreg

        key_path = r"SYSTEM\CurrentControlSet\Services\npcap\Parameters"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ) as key:
            value, value_type = winreg.QueryValueEx(key, "AdminOnly")
        if value_type != winreg.REG_DWORD or value not in (0, 1):
            return None
        return bool(value)
    except (OSError, ImportError):
        return None


class LiveCaptureManager:
    """Captures packets passively with Scapy AsyncSniffer and publishes aggregates only."""

    def __init__(self) -> None:
        self.status = "STOPPED"
        self.error_code: str | None = None
        self.interface: str | None = None
        self.interface_name: str | None = None
        self.capture_session_id: str | None = None
        self.error: str | None = None
        self.permission_status = "ACCESS_NOT_TESTED"
        self.permission_interface: str | None = None
        self.last_received_packet_timestamp: str | None = None
        self.started_at: float | None = None
        self.stopped_at_monotonic: float | None = None
        self.started_at_utc: datetime | None = None
        self.stopped_at_utc: datetime | None = None
        self.captured = self.processed = self.validated = self.dropped = 0
        self.bytes_captured = 0
        self.processing_errors = 0
        self.last_processing_error: str | None = None
        self.provider_dropped_packets: int | None = None
        self.flows: dict[tuple[str, str, int, int, str], dict[str, Any]] = {}
        self._feature_records: dict[str, dict[str, Any]] = {}
        self._feature_records_truncated = False
        self.recent_packets: deque[dict[str, Any]] = deque(maxlen=100)
        self.protocols: Counter[str] = Counter()
        self.baseline = AdaptiveBaseline()
        self.protocol_deviations: dict[str, dict[str, Any]] = {}
        self._lock = threading.Lock()
        self._queue: queue.Queue[Any] = queue.Queue(maxsize=10_000)
        self._sniffer: Any = None
        self._worker: threading.Thread | None = None
        self._stop = threading.Event()
        self.ws = ConnectionManager()
        self._publisher: asyncio.Task | None = None
        self._flow_sink: Any = None
        self._packet_sink: Any = None
        self._session_sink: Any = None
        self._last_emitted_packets: dict[tuple[str, str, int, int, str], dict[str, float]] = {}
        self._observation_sequence = 0
        self._lifecycle_lock = asyncio.Lock()
        self._approved_interface_ids = deployment_interface_tokens()
        self._deployment_interface_ids = deployment_interface_tokens()

    def set_flow_sink(self, sink: Any) -> None:
        """Register the passive flow consumer. The sink receives metadata only."""
        self._flow_sink = sink

    def set_packet_sink(self, sink: Any) -> None:
        """Register a non-blocking passive packet-metadata consumer."""
        self._packet_sink = sink

    def set_session_sink(self, sink: Any) -> None:
        """Register persistence for payload-free live-capture lifecycle snapshots."""
        self._session_sink = sink

    def set_approved_interface_ids(
        self, approved_interface_ids: set[str], deployment_interface_ids: set[str] | None = None,
    ) -> None:
        self._approved_interface_ids = set(approved_interface_ids)
        if deployment_interface_ids is not None:
            self._deployment_interface_ids = set(deployment_interface_ids)

    def record_feature_record(self, record: dict[str, Any]) -> None:
        """Keep bounded, payload-free Feature 2 snapshots for the active live session."""
        flow_id = str(record.get("flow_id") or record.get("feature_id") or "")
        if not flow_id:
            return
        limit = max(1, int(settings.pcap_feature_record_limit))
        with self._lock:
            if flow_id not in self._feature_records and len(self._feature_records) >= limit:
                self._feature_records_truncated = True
                return
            self._feature_records[flow_id] = dict(record)

    def _session_snapshot(self) -> dict[str, Any] | None:
        with self._lock:
            if not self.capture_session_id or not self.started_at_utc:
                return None
            return {
                "capture_session_id": self.capture_session_id,
                "source_provenance": "LIVE_CAPTURE",
                "interface_id": self.interface or "",
                "interface_name": self.interface_name or self.interface or "",
                "status": self.status,
                "started_at": self.started_at_utc.isoformat(),
                "stopped_at": self.stopped_at_utc.isoformat() if self.stopped_at_utc else None,
                "packets_received": self.captured,
                "bytes_received": self.bytes_captured,
                "packets_processed": self.processed,
                "packets_validated": self.validated,
                "queue_drops": self.dropped,
                "processing_errors": self.processing_errors,
                "provider_drops": self.provider_dropped_packets,
                "last_packet_timestamp": self.last_received_packet_timestamp,
                "last_error": self.error or self.last_processing_error,
                "feature_records": list(self._feature_records.values()),
                "feature_records_truncated": self._feature_records_truncated,
            }

    async def _persist_session_snapshot(self) -> bool:
        if self._session_sink is None:
            return True
        snapshot = self._session_snapshot()
        if snapshot is None:
            return True
        try:
            await asyncio.to_thread(self._session_sink, snapshot)
            return True
        except Exception as exc:
            self.error = f"Live capture session metadata persistence failed: {type(exc).__name__}"
            if self.status in {"WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE"}:
                self.status = "DEGRADED"
            return False

    def active_worker_counts(self) -> dict[str, int]:
        sniffer_running = bool(self._sniffer and getattr(self._sniffer, "running", False))
        processor_running = bool(self._worker and self._worker.is_alive())
        publisher_running = bool(self._publisher and not self._publisher.done())
        return {
            "capture_provider_thread": int(sniffer_running),
            "packet_processor_thread": int(processor_running),
            "capture_publisher_task": int(publisher_running),
        }

    def performance_snapshot(self) -> dict[str, Any]:
        """Return a read-only counter snapshot for explicitly requested measurement."""
        with self._lock:
            return {
                "status": self.status,
                "capture_session_id": self.capture_session_id,
                "captured": self.captured,
                "processed": self.processed,
                "validated": self.validated,
                "dropped": self.dropped,
                "bytes_captured": self.bytes_captured,
                "queue_depth": self._queue.qsize(),
                "queue_capacity": self._queue.maxsize or None,
                "last_received_packet_timestamp": self.last_received_packet_timestamp,
                "started_monotonic": self.started_at,
            }

    @staticmethod
    def capture_provider_status(permission_status: str = "ACCESS_NOT_TESTED") -> dict[str, Any]:
        operating_system = platform.system()
        access_status = permission_status if permission_status in CAPTURE_ACCESS_STATES else "ACCESS_NOT_TESTED"
        try:
            import scapy
            from scapy.all import conf

            scapy_version = getattr(scapy, "__version__", None)
            pcap_active = bool(getattr(conf, "use_pcap", False))
            provider_version = None
            if pcap_active:
                library = "wpcap.dll" if operating_system == "Windows" else ctypes.util.find_library("pcap")
                if library:
                    try:
                        loader = ctypes.WinDLL if operating_system == "Windows" else ctypes.CDLL
                        pcap = loader(library)
                        version_fn = pcap.pcap_lib_version
                        version_fn.restype = ctypes.c_char_p
                        provider_version = version_fn().decode("utf-8", errors="replace")
                    except Exception:
                        provider_version = None

            if operating_system == "Windows":
                if not pcap_active:
                    provider = "Npcap (not detected)"
                elif provider_version and "npcap" in provider_version.lower():
                    provider = "Npcap via Scapy/libpcap"
                elif provider_version and "winpcap" in provider_version.lower():
                    provider = "Legacy WinPcap via Scapy/libpcap"
                else:
                    provider = "Scapy/libpcap on Windows"
                available = pcap_active
                reason = None if available else "Npcap's wpcap.dll is not available to Scapy; live capture cannot start on Windows."
                admin_only = _npcap_admin_only_setting() if "npcap" in provider.lower() else None
            elif operating_system == "Linux":
                provider = "libpcap via Scapy" if pcap_active else "Scapy AF_PACKET"
                available = True
                reason = None
                if not pcap_active and not hasattr(__import__("socket"), "AF_PACKET"):
                    available = False
                    reason = "This Linux host does not expose AF_PACKET and Scapy has no libpcap provider."
                admin_only = None
            else:
                provider = "Scapy libpcap" if pcap_active else "unavailable"
                available = pcap_active
                reason = None if available else f"No supported Scapy packet capture provider was detected on {operating_system or 'this host'}."
                admin_only = None

            return {
                "operating_system": operating_system,
                "provider": provider,
                "provider_version": provider_version,
                "scapy_version": scapy_version,
                "available": available,
                "permission_status": access_status,
                "permission_check": "Per-interface access requires an explicit approved-interface open-and-close preflight.",
                "npcap_admin_only": admin_only,
                "host_security_note": (
                    "Npcap AdminOnly=0 permits non-administrative processes to access Npcap capture and injection APIs; SentinelAI's passive ingest path only opens receive sockets and contains no packet-send path."
                    if admin_only is False else
                    "Npcap AdminOnly=1 restricts Npcap device access to administrators and SYSTEM."
                    if admin_only is True else None
                ),
                "reason": reason,
            }
        except Exception as exc:
            return {
                "operating_system": operating_system,
                "provider": "unavailable",
                "provider_version": None,
                "scapy_version": None,
                "available": False,
                "permission_status": "PROVIDER_UNAVAILABLE" if access_status == "PROVIDER_UNAVAILABLE" else "ACCESS_NOT_TESTED",
                "npcap_admin_only": None,
                "host_security_note": None,
                "reason": f"Capture provider check failed: {type(exc).__name__}: {exc}",
            }

    def check_interface_capture_access(
        self,
        interface: str,
        approved_interface_ids: set[str],
        deployment_interface_ids: set[str] | None = None,
    ) -> dict[str, Any]:
        """Open and close one approved passive capture socket without reading or sending packets."""
        provider = self.capture_provider_status()
        if not provider.get("available"):
            result = {"status": "PROVIDER_UNAVAILABLE", "reason": provider.get("reason") or "No supported packet capture provider is available."}
            self.permission_status = result["status"]
            self.permission_interface = interface
            return result

        interface_status = self.interfaces(
            approved_interface_ids, deployment_interface_ids, include_unapproved=True,
        )
        selected = next((item for item in interface_status["detected_interfaces"] if item["identifier"] == interface), None)
        if selected is None:
            result = {"status": "INTERFACE_UNAVAILABLE", "reason": "The selected interface is not currently discoverable through Scapy/Npcap."}
            self.permission_status = result["status"]
            self.permission_interface = interface
            return result
        if not selected.get("approved"):
            result = {"status": "INTERFACE_UNAPPROVED", "reason": "The selected interface has no database or deployment approval."}
            self.permission_status = result["status"]
            self.permission_interface = interface
            return result
        if selected.get("loopback") or selected.get("connected") is not True or not selected.get("eligible"):
            result = {"status": "INTERFACE_UNAVAILABLE", "reason": "The selected interface is disconnected, loopback, or not eligible for passive capture."}
            self.permission_status = result["status"]
            self.permission_interface = interface
            return result

        if self.status in {"STARTING", "WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"}:
            if interface == self.interface:
                result = {"status": "CAPTURE_ACCESS_VERIFIED", "reason": "The current authorized capture session is already using this interface."}
                self.permission_status = result["status"]
                self.permission_interface = interface
                return result
            result = {"status": "ACCESS_NOT_TESTED", "reason": "Another live capture session owns the provider; no second interface was opened."}
            self.permission_status = result["status"]
            self.permission_interface = interface
            return result

        capture_socket = None
        try:
            from scapy.all import conf

            # L2listen opens the provider handle but does not read packets. promisc=False
            # avoids requesting promiscuous mode during this access-only check.
            capture_socket = conf.L2listen(iface=interface, promisc=False)
            capture_socket.close()
            capture_socket = None
            result = {
                "status": "CAPTURE_ACCESS_VERIFIED",
                "reason": "Npcap opened and closed a non-promiscuous listen handle; no packets were read or sent.",
            }
        except Exception as exc:
            denied = (
                getattr(exc, "winerror", None) == 5
                or getattr(exc, "errno", None) in {errno.EACCES, errno.EPERM}
                or any(token in str(exc).lower() for token in (
                    "access is denied", "permission denied", "operation not permitted", "winerror 5",
                ))
            )
            result = {
                "status": "CAPTURE_ACCESS_DENIED" if denied else "ACCESS_NOT_TESTED",
                "reason": f"Capture access preflight failed: {type(exc).__name__}: {exc}"[:512],
            }
        finally:
            if capture_socket is not None:
                try:
                    capture_socket.close()
                except Exception as exc:
                    result = {
                        "status": "ACCESS_NOT_TESTED",
                        "reason": f"Capture handle opened but close failed: {type(exc).__name__}: {exc}"[:512],
                    }
        self.permission_status = result["status"]
        self.permission_interface = interface
        return result

    @staticmethod
    def interfaces(
        approved_interface_ids: set[str] | None = None,
        deployment_interface_ids: set[str] | None = None,
        *, include_unapproved: bool = False,
    ) -> dict[str, Any]:
        deployment = deployment_interface_ids if deployment_interface_ids is not None else deployment_interface_tokens()
        allowed = approved_interface_ids if approved_interface_ids is not None else set(deployment)
        allowed_folded = {value.casefold() for value in allowed}
        deployment_folded = {value.casefold() for value in deployment}
        provider = LiveCaptureManager.capture_provider_status()
        detected: list[str] = []
        details: list[dict[str, Any]] = []
        interface_error = None
        try:
            from scapy.all import conf, get_if_list
            detected = get_if_list()
            devices = list(conf.ifaces.values())
            for identifier in detected:
                identifier_folded = identifier.casefold()
                device = next((item for item in devices if str(getattr(item, "network_name", "")).casefold() == identifier_folded), None)
                if device is None:
                    device = next((item for item in devices if str(getattr(item, "name", "")).casefold() == identifier_folded), None)
                scapy_name = str(getattr(device, "name", "") or "") if device is not None else ""
                description = str(getattr(device, "description", "") or "") if device is not None else ""
                display_name = description or scapy_name or identifier
                raw_flags = str(getattr(device, "flags", "") or "").upper() if device is not None else ""
                flags = {token for token in re.split(r"[^A-Z0-9]+", raw_flags) if token}
                is_loopback = any(
                    "LOOPBACK" in str(value).upper()
                    for value in (identifier, scapy_name, description)
                )
                if device is None:
                    connected: bool | None = None
                elif isinstance(getattr(device, "is_up", None), bool):
                    connected = bool(device.is_up) and ("RUNNING" in flags if flags else True)
                elif flags:
                    connected = "UP" in flags and "RUNNING" in flags
                else:
                    connected = None
                deployment_match = identifier_folded in deployment_folded
                database_match = identifier_folded in allowed_folded and not deployment_match
                approved = deployment_match or database_match
                details.append({
                    "identifier": identifier,
                    "display_name": display_name,
                    "scapy_name": scapy_name or None,
                    "connected": connected,
                    "loopback": is_loopback,
                    "approved": approved,
                    "approval_source": "DEPLOYMENT" if deployment_match else "ADMIN" if database_match else None,
                    "eligible": bool(provider.get("available") and connected is True and not is_loopback),
                    "capture_access_status": (
                        "PROVIDER_UNAVAILABLE" if not provider.get("available") else
                        "INTERFACE_UNAPPROVED" if not approved else
                        "INTERFACE_UNAVAILABLE" if connected is not True or is_loopback else
                        "ACCESS_NOT_TESTED"
                    ),
                })
        except Exception as exc:
            interface_error = f"Unable to enumerate local interfaces: {type(exc).__name__}: {exc}"
        eligible = [item for item in details if item["eligible"]]
        approved = [item for item in eligible if item["approved"]]
        if not provider.get("available"):
            configuration_reason = provider.get("reason") or "No supported passive capture provider is available."
        elif not details:
            configuration_reason = interface_error or "Scapy did not detect a local capture interface."
        elif not eligible:
            configuration_reason = "No connected, non-loopback interfaces are eligible for passive capture."
        elif not approved:
            configuration_reason = "An administrator must explicitly approve a connected, non-loopback interface before capture."
        else:
            configuration_reason = None
        reason = interface_error or configuration_reason
        visible_details = details if include_unapproved else approved
        return {
            **provider,
            # `interfaces` remains the legacy list of selectable, approved ids.
            "interfaces": [item["identifier"] for item in approved],
            "approved_interfaces": [item["identifier"] for item in approved],
            "interface_details": visible_details,
            "detected_interfaces": visible_details,
            "unapproved_interface_count": sum(not item["approved"] for item in details) if include_unapproved else None,
            "detected_interface_count": len(detected),
            "allowlist_configured": bool(allowed),
            "approval_database_configured": bool(approved_interface_ids and not set(approved_interface_ids).issubset(deployment)),
            "configuration_reason": configuration_reason,
            "reason": reason,
        }

    @staticmethod
    def _ui_state(status: str, error_code: str | None, provider_available: bool) -> str:
        if status == "UNAVAILABLE" or not provider_available:
            return "PROVIDER_UNAVAILABLE"
        if error_code == "INTERFACE_UNAPPROVED":
            return "INTERFACE_UNAPPROVED"
        if status in {"WAITING_FOR_TRAFFIC", "STARTING"}:
            return "WAITING_FOR_TRAFFIC"
        if status in {"RECEIVING", "LIVE"}:
            return "CAPTURING"
        if status == "DEGRADED":
            return "DEGRADED"
        if status in {"ERROR", "FAILED"}:
            return "FAILED"
        return "STOPPED"

    def overview(self, approved_interface_ids: set[str] | None = None) -> dict[str, Any]:
        provider = self.capture_provider_status(self.permission_status)
        provider["permission_interface"] = self.permission_interface
        interface_status = self.interfaces(
            approved_interface_ids if approved_interface_ids is not None else self._approved_interface_ids,
            self._deployment_interface_ids,
        )
        with self._lock:
            active = self.status in {"STARTING", "WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"}
            end_monotonic = time.monotonic() if active else self.stopped_at_monotonic
            elapsed = max(end_monotonic - self.started_at, 0.0) if self.started_at and end_monotonic else None
            flows = list(self.flows.values())[-40:]
            captured, processed, validated = self.captured, self.processed, self.validated
            received_bytes, drops = self.bytes_captured, self.dropped
            processing_errors = self.processing_errors
            active_flows = len(self.flows)
            protocols = dict(self.protocols)
            timestamp = self.last_received_packet_timestamp
            feature_count = len(self._feature_records)
            feature_truncated = self._feature_records_truncated
            status = self.status
            interface = self.interface
            interface_name = self.interface_name
            error = self.error or self.last_processing_error
            error_code = self.error_code
            session_id = self.capture_session_id
            started_at = self.started_at_utc.isoformat() if self.started_at_utc else None
            stopped_at = self.stopped_at_utc.isoformat() if self.stopped_at_utc else None
        duration = round(elapsed, 3) if elapsed is not None else None
        ui_state = self._ui_state(status, error_code, bool(provider.get("available")))
        if (
            ui_state == "STOPPED"
            and provider.get("available")
            and not interface_status.get("approved_interfaces")
            and "administrator must explicitly approve" in str(interface_status.get("configuration_reason") or "").lower()
        ):
            ui_state = "INTERFACE_UNAPPROVED"
        return {
            "source": "LIVE_CAPTURE", "source_provenance": "LIVE_CAPTURE",
            "status": status,
            "ui_state": ui_state,
            "error_code": error_code, "interface": interface, "interface_name": interface_name,
            "capture_session_id": session_id, "session_started_at": started_at,
            "session_stopped_at": stopped_at, "capture_active": active, "error": error,
            "provider": provider, "approved_interfaces": interface_status["approved_interfaces"],
            "last_received_packet_timestamp": timestamp,
            "feature_records_count": feature_count, "feature_records_truncated": feature_truncated,
            "passive": {"read_only": True, "outbound_application_connections": 0,
                        "active_probes": 0, "packet_injection": 0, "payload_decryption": "NOT_PERFORMED",
                        "physical_one_way_isolation": "NOT_VERIFIED_BY_SOFTWARE"},
            "metrics": {
                "packets_captured": captured, "packets_received": captured,
                "packets_processed": processed, "packets_validated": validated,
                "bytes_captured": received_bytes, "bytes_received": received_bytes,
                "packets_per_second": round(captured / elapsed, 2) if elapsed and elapsed > 0 else None,
                "bytes_per_second": round(received_bytes / elapsed, 2) if elapsed and elapsed > 0 else None,
                "measurement_window_seconds": duration, "active_flows": active_flows,
                "dropped_packets": drops, "queue_drops": drops,
                "provider_dropped_packets": self.provider_dropped_packets,
                "processing_errors": processing_errors, "queue_depth": self._queue.qsize(),
                "duration_seconds": duration, "protocols": protocols,
            },
            "baseline": {"method": "EWMA", "minimum_samples": self.baseline.minimum_samples,
                         "protocol_deviations": self.protocol_deviations, "profiles": self.baseline.snapshot()},
            "flows": flows, "packets": list(self.recent_packets)[-30:][::-1],
        }

    async def start(
        self,
        interface: str,
        approved_interface_ids: set[str] | None = None,
        before_capture_start: Any = None,
    ) -> dict[str, Any]:
        async with self._lifecycle_lock:
            active_states = {"STARTING", "WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE", "DEGRADED"}
            if self.status in active_states:
                result = self.overview(approved_interface_ids)
                if interface != self.interface:
                    result["request_status"] = "INTERFACE_IN_USE"
                    result["request_error"] = "Another interface already owns the single live-capture session. Stop it before selecting another."
                else:
                    result["request_status"] = "ALREADY_ACTIVE"
                result["session_started"] = False
                return result
            if self._worker is not None and self._worker.is_alive():
                self.status, self.error_code = "DEGRADED", "WORKER_STILL_RUNNING"
                self.error = "A previous packet-processing worker has not stopped; refusing to create a second worker."
                result = self.overview(approved_interface_ids)
                result["session_started"] = False
                return result

            approved = set(approved_interface_ids if approved_interface_ids is not None else self._approved_interface_ids)
            self._approved_interface_ids = approved
            provider = self.capture_provider_status()
            self.permission_status = provider.get("permission_status", "ACCESS_NOT_TESTED")
            self.error = None
            self.error_code = None
            interface_status = self.interfaces(approved, self._deployment_interface_ids, include_unapproved=True)
            if not provider.get("available"):
                self.status, self.error_code = "UNAVAILABLE", "PROVIDER_UNAVAILABLE"
                self.permission_status = "PROVIDER_UNAVAILABLE"
                self.permission_interface = interface
                self.error = provider.get("reason") or "No supported passive capture provider is available."
                result = self.overview(approved)
                result["session_started"] = False
                return result
            selected = next((item for item in interface_status["detected_interfaces"] if item["identifier"] == interface), None)
            if selected is None:
                self.status, self.error_code = "ERROR", "INTERFACE_UNAVAILABLE"
                self.permission_status = "INTERFACE_UNAVAILABLE"
                self.permission_interface = interface
                self.error = "The requested interface is not currently visible to Scapy/Npcap."
                result = self.overview(approved)
                result["session_started"] = False
                return result
            if not selected["approved"]:
                self.status, self.error_code = "ERROR", "INTERFACE_UNAPPROVED"
                self.permission_status = "INTERFACE_UNAPPROVED"
                self.permission_interface = interface
                self.error = "Administrator approval is required before this interface can be captured."
                self.interface, self.interface_name = interface, selected["display_name"]
                result = self.overview(approved)
                result["session_started"] = False
                return result
            if selected["loopback"] or selected["connected"] is not True:
                self.status, self.error_code = "ERROR", "INTERFACE_UNAVAILABLE"
                self.permission_status = "INTERFACE_UNAVAILABLE"
                self.permission_interface = interface
                self.error = "Capture requires a connected, non-loopback interface; current link state is unavailable or disconnected."
                self.interface, self.interface_name = interface, selected["display_name"]
                result = self.overview(approved)
                result["session_started"] = False
                return result

            access = self.check_interface_capture_access(interface, approved, self._deployment_interface_ids)
            if access["status"] != "CAPTURE_ACCESS_VERIFIED":
                self.status = "ERROR"
                self.error_code = access["status"]
                self.error = access["reason"]
                self.interface, self.interface_name = interface, selected["display_name"]
                result = self.overview(approved)
                result["session_started"] = False
                result["preflight"] = access
                return result

            try:
                from scapy.all import AsyncSniffer
            except Exception:
                self.status, self.error_code = "ERROR", "PROVIDER_UNAVAILABLE"
                self.error = "Scapy could not initialize its capture provider."
                result = self.overview(approved)
                result["session_started"] = False
                return result

            self.status, self.interface, self.interface_name = "STARTING", interface, selected["display_name"]
            self.error = None
            self.error_code = None
            self.capture_session_id = uuid.uuid4().hex
            self.permission_status = "CAPTURE_ACCESS_VERIFIED"
            self.permission_interface = interface
            self.captured = self.processed = self.validated = self.dropped = self.bytes_captured = 0
            self.processing_errors = 0
            self.last_processing_error = None
            self.provider_dropped_packets = None
            self._feature_records.clear()
            self._feature_records_truncated = False
            self._observation_sequence = 0
            self.flows.clear()
            self.recent_packets.clear()
            self.protocols.clear()
            self.protocol_deviations.clear()
            self._last_emitted_packets.clear()
            self.last_received_packet_timestamp = None
            self._stop.clear()
            self.started_at = time.monotonic()
            self.stopped_at_monotonic = None
            self.started_at_utc = datetime.now(timezone.utc)
            self.stopped_at_utc = None
            if not await self._persist_session_snapshot():
                self.status, self.error_code = "ERROR", "SESSION_PERSISTENCE_FAILED"
                self.stopped_at_utc = datetime.now(timezone.utc)
                self.stopped_at_monotonic = time.monotonic()
                result = self.overview(approved)
                result["session_started"] = True
                return result

            prepared = False
            try:
                if before_capture_start is not None:
                    await before_capture_start()
                    prepared = True
                self._worker = threading.Thread(target=self._process_loop, name="sentinel-live-packet-processor", daemon=True)
                self._worker.start()
                self._sniffer = AsyncSniffer(
                    iface=interface, prn=self._capture_callback, store=False, promisc=False,
                )
                self._sniffer.start()
                self.permission_status = "CAPTURE_ACCESS_VERIFIED"
                self.status = "WAITING_FOR_TRAFFIC"
                self._publisher = asyncio.create_task(self._publish_loop())
                await self._persist_session_snapshot()
                result = self.overview(approved)
                result["session_started"] = True
                result["pipeline_prepared"] = prepared
                return result
            except Exception as exc:
                self._stop.set()
                if self._sniffer is not None:
                    try:
                        await asyncio.to_thread(self._sniffer.stop)
                    except Exception:
                        pass
                self._sniffer = None
                if self._worker and self._worker.is_alive():
                    await asyncio.to_thread(self._worker.join, 5.0)
                if self._worker and not self._worker.is_alive():
                    self._worker = None
                denied = any(token in str(exc).lower() for token in (
                    "permission", "access is denied", "operation not permitted", "winerror 5",
                ))
                self.status = "ERROR"
                self.error_code = "CAPTURE_PERMISSION_DENIED" if denied else "CAPTURE_START_FAILED"
                if denied:
                    self.permission_status = "CAPTURE_ACCESS_DENIED"
                elif self.permission_status != "CAPTURE_ACCESS_VERIFIED":
                    self.permission_status = "ACCESS_NOT_TESTED"
                self.error = f"Unable to start passive capture: {type(exc).__name__}: {exc}"[:512]
                self.stopped_at_utc = datetime.now(timezone.utc)
                self.stopped_at_monotonic = time.monotonic()
                await self._persist_session_snapshot()
                result = self.overview(approved)
                result["session_started"] = True
                result["pipeline_prepared"] = prepared
                return result

    async def pause(self) -> dict[str, Any]:
        # Capture is stopped rather than buffered while paused, preserving bounded memory.
        return await self.stop(status="PAUSED")

    async def stop(self, status: str = "STOPPED") -> dict[str, Any]:
        async with self._lifecycle_lock:
            self._stop.set()
            stop_error = None
            sniffer = self._sniffer
            if sniffer is not None:
                try:
                    await asyncio.to_thread(sniffer.stop)
                except Exception as exc:
                    stop_error = f"Capture provider stop failed: {type(exc).__name__}: {exc}"[:512]
            if self._worker and self._worker.is_alive():
                await asyncio.to_thread(self._worker.join, 5.0)
            worker_alive = bool(self._worker and self._worker.is_alive())
            sniffer_alive = bool(self._sniffer and getattr(self._sniffer, "running", False))
            if not sniffer_alive:
                self._sniffer = None
            if self._publisher:
                self._publisher.cancel()
                await asyncio.gather(self._publisher, return_exceptions=True)
                self._publisher = None
            if stop_error:
                self.error = stop_error
                self.error_code = "CAPTURE_STOP_FAILED"
            if worker_alive or sniffer_alive or stop_error:
                self.status = "DEGRADED"
                self.error = self.error or "Capture cancellation is pending; a worker is still active."
            else:
                self.status = status
                self.error_code = None
                self.stopped_at_utc = datetime.now(timezone.utc)
                self.stopped_at_monotonic = time.monotonic()
            await self._persist_session_snapshot()
            return self.overview(self._approved_interface_ids)

    def _capture_callback(self, packet: Any) -> None:
        try:
            packet_size = len(packet)
        except Exception as exc:
            self._record_processing_error(exc)
            return
        try:
            received_timestamp = datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat()
        except (AttributeError, TypeError, ValueError, OverflowError):
            received_timestamp = None
        with self._lock:
            self.captured += 1
            self.bytes_captured += packet_size
            if received_timestamp is not None:
                self.last_received_packet_timestamp = received_timestamp
        try:
            self._queue.put_nowait(packet)
        except queue.Full:
            with self._lock:
                self.dropped += 1

    def _record_processing_error(self, error: Exception) -> None:
        with self._lock:
            self.processing_errors += 1
            self.last_processing_error = f"{type(error).__name__}: {error}"[:512]
            if self.status in {"WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE"}:
                self.status = "DEGRADED"

    def _process_loop(self) -> None:
        while not self._stop.is_set() or not self._queue.empty():
            try:
                packet = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            try:
                normalized = self._normalize(packet)
                if normalized:
                    normalized["capture_id"] = self.capture_session_id
                    normalized["source_provenance"] = "LIVE_CAPTURE"
                    with self._lock:
                        self._observation_sequence += 1
                        observation_sequence = self._observation_sequence
                        self.validated += 1
                    normalized["live_observation_id"] = f"{self.capture_session_id}:{observation_sequence}"
                    self._update_flow(normalized)
                    if self._packet_sink is not None:
                        try:
                            self._packet_sink(normalized)
                        except Exception as exc:
                            self._record_processing_error(exc)
                with self._lock:
                    self.processed += 1
            except Exception as exc:
                self._record_processing_error(exc)
                with self._lock:
                    self.processed += 1

    def _normalize(self, packet: Any) -> dict[str, Any] | None:
        try:
            from scapy.all import DNS, IP, IPv6, TCP, UDP, ICMP
            network = packet.getlayer(IP) or packet.getlayer(IPv6)
            if not network:
                return None
            transport = packet.getlayer(TCP) or packet.getlayer(UDP) or packet.getlayer(ICMP)
            transport_protocol = "TCP" if packet.haslayer(TCP) else "UDP" if packet.haslayer(UDP) else "ICMP" if packet.haslayer(ICMP) else str(getattr(network, "nh", "OTHER"))
            protocol = transport_protocol
            source_port = int(getattr(transport, "sport", 0) or 0)
            destination_port = int(getattr(transport, "dport", 0) or 0)
            if destination_port == 53 or source_port == 53:
                protocol = "DNS"
            elif transport_protocol == "UDP" and (destination_port == 443 or source_port == 443):
                protocol = "QUIC"
            elif transport_protocol == "TCP" and (destination_port == 443 or source_port == 443):
                protocol = "TLS"
            from app.services.unidirectional import ingestion
            from app.services.unidirectional.encrypted_protocols import PassiveEncryptedPacketParser
            dns_packet_metadata = ingestion._dns_packet_metadata(packet)
            dns_queries = ingestion._dns_query_questions(dns_packet_metadata)
            dns_query = dns_queries[0]["name"][:255] if dns_queries else None
            try:
                capture_timestamp = datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat()
                capture_timestamp_available = True
            except (AttributeError, TypeError, ValueError, OverflowError):
                capture_timestamp = None
                capture_timestamp_available = False
            display_time = capture_timestamp or datetime.now(timezone.utc).isoformat()
            return {"time": display_time, "timestamp": capture_timestamp, "source": network.src, "destination": network.dst,
                    "source_ip": network.src, "destination_ip": network.dst,
                    "source_port": source_port, "destination_port": destination_port,
                    "flow_id": "-".join(map(str, (network.src, network.dst, source_port, destination_port, protocol))),
                    "protocol": protocol, "transport_protocol": transport_protocol,
                    "source_type": "LIVE_CAPTURE", "source_provenance": "LIVE_CAPTURE",
                    "size": len(packet), "packet_size_bytes": len(packet),
                    "tcp_flags": str(getattr(transport, "flags", "")), "dns_query": dns_query,
                    "dns_queries": dns_queries, "dns_packet_metadata": dns_packet_metadata,
                    "encrypted_dns_candidate": dns_packet_metadata.get("encrypted_candidate"),
                    "capture_timestamp_available": capture_timestamp_available,
                    "_encrypted_transport_segment": PassiveEncryptedPacketParser.packet_segment(packet)}
        except Exception as exc:
            self._record_processing_error(exc)
            return None

    def _update_flow(self, packet: dict[str, Any]) -> None:
        key = (packet["source"], packet["destination"], packet["source_port"], packet["destination_port"], packet["protocol"])
        now = time.monotonic()
        with self._lock:
            flow = self.flows.setdefault(key, {"source": packet["source"], "destination": packet["destination"], "source_port": packet["source_port"], "port": packet["destination_port"], "protocol": packet["protocol"], "packets": 0, "bytes": 0, "first_seen": packet["time"], "last_seen": packet["time"], "started": now, "last_tick": now, "iat_values": deque(maxlen=64), "dns_queries": deque(maxlen=50), "syn_count": 0})
            if self.status in {"WAITING_FOR_TRAFFIC", "LIVE"}:
                self.status = "RECEIVING"
            if flow["packets"]:
                flow["iat_values"].append(now - flow["last_tick"])
            flow["last_tick"] = now
            if "S" in packet["tcp_flags"]: flow["syn_count"] += 1
            if packet.get("dns_query"): flow["dns_queries"].append(packet["dns_query"])
            flow["packets"] += 1; flow["bytes"] += packet["size"]; flow["last_seen"] = packet["time"]; flow["duration"] = round(now - flow["started"], 2)
            self.protocols[packet["protocol"]] += 1
            self.protocol_deviations[packet["protocol"]] = self.baseline.observe(f"packet_size:{packet['protocol']}", float(packet["size"]))
            # The raw TCP/UDP payload segment is a transient handoff to the
            # Feature 7 parser only. Never retain it in the live dashboard's
            # recent-packet view.
            self.recent_packets.append({
                key: value for key, value in packet.items()
                if key != "_encrypted_transport_segment"
            })
            cutoff = now - 300
            self.flows = {flow_key: value for flow_key, value in self.flows.items() if value["started"] >= cutoff}

    async def _publish_loop(self) -> None:
        while self.status in {"WAITING_FOR_TRAFFIC", "RECEIVING", "DEGRADED"}:
            await self._emit_sih_flows()
            await self.ws.broadcast_json({"type": "traffic_update", "timestamp": datetime.now(timezone.utc).isoformat(), "payload": self.overview()})
            await self._persist_session_snapshot()
            await asyncio.sleep(settings.unidirectional_live_emit_interval_seconds)

    async def _emit_sih_flows(self) -> None:
        """Forward only changed aggregate metadata into the shared detection pipeline."""
        if self._flow_sink is None:
            return
        with self._lock:
            snapshots = [(key, dict(value)) for key, value in self.flows.items()]
        for key, flow in snapshots:
            previous = self._last_emitted_packets.get(key, {"packets": 0, "bytes": 0, "emitted_at": flow["started"]})
            packet_delta = flow["packets"] - int(previous["packets"])
            byte_delta = flow["bytes"] - int(previous["bytes"])
            if packet_delta <= 0:
                continue
            emitted_at = time.monotonic()
            duration = max(emitted_at - previous["emitted_at"], 0.001)
            metadata = {
                "timestamp": flow["last_seen"],
                "source_ip": flow["source"], "destination_ip": flow["destination"], "source_port": flow["source_port"],
                "destination_port": flow["port"], "protocol": flow["protocol"],
                "flow_id": hashlib.sha256(f"{self.capture_session_id}|{'|'.join(map(str, key))}".encode()).hexdigest()[:48],
                "capture_id": self.capture_session_id,
                "source_provenance": "LIVE_CAPTURE",
                "packet_count": packet_delta, "byte_count": byte_delta,
                "duration_seconds": duration, "iat_mean": sum(flow["iat_values"]) / len(flow["iat_values"]) if flow["iat_values"] else 0.0,
                "iat_std": (sum((x - (sum(flow["iat_values"]) / len(flow["iat_values"]))) ** 2 for x in flow["iat_values"]) / len(flow["iat_values"])) ** .5 if flow["iat_values"] else 0.0,
                "syn_rate": flow["syn_count"] / duration, "dns_queries": list(flow["dns_queries"]),
                "inbound_bytes": None, "outbound_bytes": None,
            }
            try:
                accepted = await self._flow_sink(metadata, "live_passive_feed")
                if accepted is not False:
                    self._last_emitted_packets[key] = {"packets": flow["packets"], "bytes": flow["bytes"], "emitted_at": emitted_at}
            except Exception:
                # Capture must continue even if analysis/database/WebSocket is degraded.
                continue


live_capture = LiveCaptureManager()
