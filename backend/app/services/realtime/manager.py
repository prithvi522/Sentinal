from __future__ import annotations

import asyncio
import ctypes
import ctypes.util
import os
import platform
import queue
import threading
import time
import uuid
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any

from app.services.websocket_manager import ConnectionManager
from app.services.realtime.baseline import AdaptiveBaseline
from app.core.config import settings


class LiveCaptureManager:
    """Captures packets passively with Scapy AsyncSniffer and publishes aggregates only."""

    def __init__(self) -> None:
        self.status = "STOPPED"
        self.interface: str | None = None
        self.capture_session_id: str | None = None
        self.error: str | None = None
        self.permission_status = "unverified"
        self.last_received_packet_timestamp: str | None = None
        self.started_at: float | None = None
        self.captured = self.processed = self.validated = self.dropped = 0
        self.bytes_captured = 0
        self.flows: dict[tuple[str, str, int, int, str], dict[str, Any]] = {}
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
        self._last_emitted_packets: dict[tuple[str, str, int, int, str], dict[str, float]] = {}

    def set_flow_sink(self, sink: Any) -> None:
        """Register the passive SIH flow consumer. The sink receives metadata only."""
        self._flow_sink = sink

    def set_packet_sink(self, sink: Any) -> None:
        """Register a non-blocking passive packet-metadata consumer."""
        self._packet_sink = sink

    def active_worker_counts(self) -> dict[str, int]:
        sniffer_running = bool(self._sniffer and getattr(self._sniffer, "running", False))
        processor_running = bool(self._worker and self._worker.is_alive())
        publisher_running = bool(self._publisher and not self._publisher.done())
        return {
            "capture_provider_thread": int(sniffer_running),
            "packet_processor_thread": int(processor_running),
            "capture_publisher_task": int(publisher_running),
        }

    @staticmethod
    def capture_provider_status(permission_status: str = "unverified") -> dict[str, Any]:
        operating_system = platform.system()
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
                try:
                    elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
                except Exception:
                    elevated = False
                process_permission = "elevated" if elevated else "not_elevated"
            elif operating_system == "Linux":
                provider = "libpcap via Scapy" if pcap_active else "Scapy AF_PACKET"
                available = True
                reason = None
                process_permission = "root_or_raw_socket_capability" if os.geteuid() == 0 else "unverified"
                if not pcap_active and not hasattr(__import__("socket"), "AF_PACKET"):
                    available = False
                    reason = "This Linux host does not expose AF_PACKET and Scapy has no libpcap provider."
            else:
                provider = "Scapy libpcap" if pcap_active else "unavailable"
                available = pcap_active
                process_permission = "unverified"
                reason = None if available else f"No supported Scapy packet capture provider was detected on {operating_system or 'this host'}."

            if permission_status in {"granted", "denied"}:
                process_permission = permission_status
            return {
                "operating_system": operating_system,
                "provider": provider,
                "provider_version": provider_version,
                "scapy_version": scapy_version,
                "available": available,
                "permission_status": process_permission,
                "reason": reason,
            }
        except Exception as exc:
            return {
                "operating_system": operating_system,
                "provider": "unavailable",
                "provider_version": None,
                "scapy_version": None,
                "available": False,
                "permission_status": permission_status,
                "reason": f"Capture provider check failed: {type(exc).__name__}: {exc}",
            }

    @staticmethod
    def interfaces() -> dict[str, Any]:
        allowed = {name.strip() for name in settings.unidirectional_allowed_interfaces.split(",") if name.strip()}
        provider = LiveCaptureManager.capture_provider_status()
        detected: list[str] = []
        interface_error = None
        try:
            from scapy.all import get_if_list
            detected = get_if_list()
        except Exception as exc:
            interface_error = f"Unable to enumerate local interfaces: {type(exc).__name__}: {exc}"
        approved = [name for name in detected if name in allowed]
        if not allowed:
            configuration_reason = "No passive capture interfaces are configured in UNIDIRECTIONAL_ALLOWED_INTERFACES"
        elif not approved:
            configuration_reason = "Configured interfaces were not found on this host"
        else:
            configuration_reason = None
        reason = provider.get("reason") or interface_error or configuration_reason
        return {
            **provider,
            "interfaces": approved,
            "approved_interfaces": approved,
            "detected_interface_count": len(detected),
            "allowlist_configured": bool(allowed),
            "configuration_reason": configuration_reason,
            "reason": reason,
        }

    def overview(self) -> dict[str, Any]:
        with self._lock:
            active = self.status in {"STARTING", "WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE"}
            elapsed = max(time.monotonic() - self.started_at, 0.001) if self.started_at and active else 0
            active_flows = list(self.flows.values())[-40:]
            provider = self.capture_provider_status(self.permission_status)
            approved = self.interfaces()["approved_interfaces"]
            return {"source": "LIVE_SENSOR", "status": self.status, "interface": self.interface, "error": self.error, "provider": provider, "approved_interfaces": approved, "last_received_packet_timestamp": self.last_received_packet_timestamp, "passive": {"read_only": True, "outbound_application_connections": 0, "active_probes": 0, "packet_injection": 0, "payload_decryption": "NOT_PERFORMED", "physical_one_way_isolation": "NOT_VERIFIED_BY_SOFTWARE"}, "metrics": {"packets_captured": self.captured, "packets_processed": self.processed, "packets_validated": self.validated, "bytes_captured": self.bytes_captured, "packets_per_second": round(self.captured / elapsed, 2) if elapsed else None, "bytes_per_second": round(self.bytes_captured / elapsed, 2) if elapsed else None, "measurement_window_seconds": round(elapsed, 1) if elapsed else None, "active_flows": len(self.flows), "dropped_packets": self.dropped, "queue_depth": self._queue.qsize(), "duration_seconds": round(elapsed, 1), "protocols": dict(self.protocols)}, "baseline": {"method": "EWMA", "minimum_samples": self.baseline.minimum_samples, "protocol_deviations": self.protocol_deviations, "profiles": self.baseline.snapshot()}, "flows": active_flows, "packets": list(self.recent_packets)[-30:][::-1]}

    async def start(self, interface: str) -> dict[str, Any]:
        if self.status in {"STARTING", "WAITING_FOR_TRAFFIC", "RECEIVING", "LIVE"}:
            return self.overview()
        self.permission_status = "unverified"
        provider = self.capture_provider_status()
        if not provider["available"]:
            self.status, self.interface, self.error = "UNAVAILABLE", None, provider["reason"]
            return self.overview()
        try:
            from scapy.all import AsyncSniffer
        except Exception as exc:
            self.status, self.error = "ERROR", f"Scapy is unavailable: {exc}"
            return self.overview()
        allowed = {name.strip() for name in settings.unidirectional_allowed_interfaces.split(",") if name.strip()}
        if not allowed:
            self.status, self.interface, self.error = "ERROR", None, "No passive capture interfaces are configured in UNIDIRECTIONAL_ALLOWED_INTERFACES"
            return self.overview()
        if interface not in self.interfaces().get("approved_interfaces", []):
            self.status, self.interface, self.error = "ERROR", None, "Interface is not in the configured allow-list of interfaces present on this host"
            return self.overview()
        self.status, self.interface, self.error = "STARTING", interface, None
        self.capture_session_id = uuid.uuid4().hex
        self.permission_status = "unverified"
        self.captured = self.processed = self.validated = self.dropped = self.bytes_captured = 0
        self.flows.clear()
        self.recent_packets.clear()
        self.protocols.clear()
        self.protocol_deviations.clear()
        self._last_emitted_packets.clear()
        self.last_received_packet_timestamp = None
        self._stop.clear()
        self.started_at = time.monotonic()
        try:
            self._sniffer = AsyncSniffer(iface=interface, prn=self._capture_callback, store=False)
            self._sniffer.start()
            self.permission_status = "granted"
            self._worker = threading.Thread(target=self._process_loop, name="sentinel-passive-processor", daemon=True)
            self._worker.start()
            self._publisher = asyncio.create_task(self._publish_loop())
            self.status = "WAITING_FOR_TRAFFIC"
        except Exception as exc:
            message = f"Unable to start passive capture on {interface}: {type(exc).__name__}: {exc}"
            denied = any(token in str(exc).lower() for token in ("permission", "access is denied", "operation not permitted", "winerror 5"))
            self.status, self.permission_status, self.error = "ERROR", "denied" if denied else "unverified", message
            if self._sniffer is not None:
                try:
                    self._sniffer.stop()
                except Exception:
                    pass
                self._sniffer = None
        return self.overview()

    async def pause(self) -> dict[str, Any]:
        # Capture is stopped rather than buffered while paused, preserving bounded memory.
        return await self.stop(status="PAUSED")

    async def stop(self, status: str = "STOPPED") -> dict[str, Any]:
        self._stop.set()
        if self._sniffer:
            try:
                self._sniffer.stop()
            except Exception:
                pass
        self._sniffer = None
        if self._worker and self._worker.is_alive():
            self._worker.join(timeout=2)
        self._worker = None
        if self._publisher:
            self._publisher.cancel()
            await asyncio.gather(self._publisher, return_exceptions=True)
            self._publisher = None
        self.status = status
        if status == "STOPPED":
            self.interface = None
        return self.overview()

    def _capture_callback(self, packet: Any) -> None:
        try:
            received_timestamp = datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat()
        except (AttributeError, TypeError, ValueError, OverflowError):
            received_timestamp = None
        with self._lock:
            self.captured += 1
            self.bytes_captured += len(packet)
            if received_timestamp is not None:
                self.last_received_packet_timestamp = received_timestamp
        try:
            self._queue.put_nowait(packet)
        except queue.Full:
            with self._lock:
                self.dropped += 1

    def _process_loop(self) -> None:
        while not self._stop.is_set() or not self._queue.empty():
            try:
                packet = self._queue.get(timeout=0.2)
            except queue.Empty:
                continue
            normalized = self._normalize(packet)
            if normalized:
                normalized["capture_id"] = self.capture_session_id
                with self._lock:
                    self.validated += 1
                self._update_flow(normalized)
                if self._packet_sink is not None:
                    try:
                        self._packet_sink(normalized)
                    except Exception:
                        # Detection backpressure or an unavailable worker must not stop passive capture.
                        pass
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
            if destination_port == 53 or source_port == 53: protocol = "DNS"
            elif destination_port == 443 or source_port == 443: protocol = "TLS"
            from app.services.unidirectional import ingestion
            from app.services.unidirectional.encrypted_protocols import PassiveEncryptedPacketParser
            dns_packet_metadata = ingestion._dns_packet_metadata(packet)
            dns_queries = ingestion._dns_query_questions(dns_packet_metadata)
            dns_query = dns_queries[0]["name"][:255] if dns_queries else None
            try:
                timestamp = datetime.fromtimestamp(float(packet.time), timezone.utc).isoformat()
                capture_timestamp_available = True
            except (AttributeError, TypeError, ValueError, OverflowError):
                timestamp = datetime.now(timezone.utc).isoformat()
                capture_timestamp_available = False
            return {"time": timestamp, "timestamp": timestamp, "source": network.src, "destination": network.dst,
                    "source_ip": network.src, "destination_ip": network.dst,
                    "source_port": source_port, "destination_port": destination_port,
                    "flow_id": "-".join(map(str, (network.src, network.dst, source_port, destination_port, protocol))),
                    "protocol": protocol, "transport_protocol": transport_protocol,
                    "size": len(packet), "packet_size_bytes": len(packet),
                    "tcp_flags": str(getattr(transport, "flags", "")), "dns_query": dns_query,
                    "dns_queries": dns_queries, "dns_packet_metadata": dns_packet_metadata,
                    "encrypted_dns_candidate": dns_packet_metadata.get("encrypted_candidate"),
                    "capture_timestamp_available": capture_timestamp_available,
                    "_encrypted_transport_segment": PassiveEncryptedPacketParser.packet_segment(packet)}
        except Exception:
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
        while self.status in {"WAITING_FOR_TRAFFIC", "RECEIVING"}:
            await self._emit_sih_flows()
            await self.ws.broadcast_json({"type": "traffic_update", "timestamp": datetime.now(timezone.utc).isoformat(), "payload": self.overview()})
            await asyncio.sleep(settings.unidirectional_live_emit_interval_seconds)

    async def _emit_sih_flows(self) -> None:
        """Forward only changed aggregate metadata into the shared SIH pipeline."""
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
                "flow_id": "-".join(map(str, key)),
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
