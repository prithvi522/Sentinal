"""Reproducible offline Feature 7 replay benchmark.

The script reads a supplied PCAP once, submits observed packets to an isolated
temporary SQLite-backed Feature 7 service, and prints measured JSON results.
It performs no interface capture or packet transmission.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import platform
import sys
import tempfile
import time
from pathlib import Path


BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
os.environ.setdefault("XDG_CONFIG_HOME", str(BACKEND_ROOT / ".cache"))

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapReader

from app.db.session import Base
from app.schemas.encrypted_traffic import EncryptedTrafficConfiguration
from app.services.unidirectional.encrypted_protocols import PassiveEncryptedPacketParser
from app.services.unidirectional import encrypted_traffic


def working_set_bytes() -> int | None:
    try:
        if platform.system() == "Windows":
            class Counters(__import__("ctypes").Structure):
                _fields_ = [("cb", __import__("ctypes").c_ulong), ("PageFaultCount", __import__("ctypes").c_ulong),
                            ("PeakWorkingSetSize", __import__("ctypes").c_size_t), ("WorkingSetSize", __import__("ctypes").c_size_t),
                            ("QuotaPeakPagedPoolUsage", __import__("ctypes").c_size_t), ("QuotaPagedPoolUsage", __import__("ctypes").c_size_t),
                            ("QuotaPeakNonPagedPoolUsage", __import__("ctypes").c_size_t), ("QuotaNonPagedPoolUsage", __import__("ctypes").c_size_t),
                            ("PagefileUsage", __import__("ctypes").c_size_t), ("PeakPagefileUsage", __import__("ctypes").c_size_t)]
            ctypes = __import__("ctypes")
            counters = Counters()
            counters.cb = ctypes.sizeof(counters)
            ctypes.windll.kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [ctypes.c_void_p, ctypes.POINTER(Counters), ctypes.c_ulong]
            if ctypes.windll.psapi.GetProcessMemoryInfo(ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
                return int(counters.WorkingSetSize)
        elif platform.system() == "Linux":
            for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except (OSError, AttributeError, ValueError):
        return None
    return None


def packet_metadata(packet, parser: PassiveEncryptedPacketParser) -> dict:
    network = packet.getlayer(IP) or packet.getlayer(IPv6)
    tcp = packet.getlayer(TCP)
    udp = packet.getlayer(UDP)
    transport = tcp or udp
    source_ip = str(network.src) if network else None
    destination_ip = str(network.dst) if network else None
    source_port = int(transport.sport) if transport else 0
    destination_port = int(transport.dport) if transport else 0
    protocol = "TCP" if tcp else "UDP" if udp else str(getattr(network, "nh", "OTHER"))
    flow_id = "|".join((str(source_ip), str(destination_ip), str(source_port), str(destination_port), protocol))
    timestamp = float(packet.time)
    size = len(getattr(packet, "original", None) or packet)
    segment = parser.packet_segment(packet)
    return {"source_ip": source_ip, "destination_ip": destination_ip, "source_port": source_port,
            "destination_port": destination_port, "transport_protocol": protocol, "protocol": protocol,
            "flow_id": flow_id, "timestamp": timestamp, "packet_size_bytes": size,
            "_encrypted_transport_segment": segment}


async def sample_resources(samples: list[int | None], stop: asyncio.Event) -> None:
    while not stop.is_set():
        samples.append(working_set_bytes())
        try:
            await asyncio.wait_for(stop.wait(), timeout=0.05)
        except asyncio.TimeoutError:
            pass


async def benchmark(pcap_path: Path, configuration_path: Path) -> dict:
    configuration = EncryptedTrafficConfiguration.model_validate_json(configuration_path.read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory(prefix="sentinel-feature7-") as temporary:
        database_engine = create_engine(f"sqlite:///{Path(temporary) / 'benchmark.sqlite'}")
        Base.metadata.create_all(database_engine)
        encrypted_traffic.SessionLocal = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=database_engine)
        service = encrypted_traffic.EncryptedTrafficEngine()
        async def benchmark_alert_callback(event: dict) -> None:
            # Measure the actual in-process publication callback boundary;
            # this deliberately does not claim remote browser delivery time.
            return None
        service.set_broadcaster(benchmark_alert_callback)
        service.persist_configuration(configuration, updated_by="offline-benchmark-configuration")
        run_id = f"benchmark-{int(time.time())}"
        started_result = await service.start_source("PCAP_REPLAY", source_run_id=run_id, capture_id=run_id)
        if not started_result.get("started"):
            raise RuntimeError(started_result.get("reason") or "Feature 7 did not start")
        parser = PassiveEncryptedPacketParser()
        resource_samples: list[int | None] = []
        stop_sampling = asyncio.Event()
        sampler = asyncio.create_task(sample_resources(resource_samples, stop_sampling))
        start_wall = time.perf_counter()
        start_cpu = time.process_time()
        packet_count = 0
        digest = hashlib.sha256()
        with pcap_path.open("rb") as capture_file:
            for block in iter(lambda: capture_file.read(1024 * 1024), b""):
                digest.update(block)
        try:
            with PcapReader(str(pcap_path)) as reader:
                for packet in reader:
                    packet_count += 1
                    metadata = packet_metadata(packet, parser)
                    await service.submit_packet(metadata, "PCAP_REPLAY", capture_id=run_id)
            await asyncio.to_thread(service.queue.join)
        finally:
            stop_sampling.set()
            await sampler
            await service.stop_source("PCAP_REPLAY")
        elapsed = max(time.perf_counter() - start_wall, 1e-9)
        cpu_seconds = max(time.process_time() - start_cpu, 0.0)
        result = service.source_status("PCAP_REPLAY")
        metrics = result.get("metrics", {})
        result_json = {
            "benchmark": "SIH26145 Feature 7 offline encrypted-metadata replay",
            "traffic_source": "PCAP_REPLAY; offline; no interface capture or packet transmission",
            "dataset": {"path": str(pcap_path.resolve()), "sha256": digest.hexdigest(), "size_bytes": pcap_path.stat().st_size,
                        "packets_read": packet_count, "capture_id": run_id},
            "configuration": configuration.model_dump(mode="json"),
            "environment": {"os": platform.platform(), "processor": platform.processor(), "python": platform.python_version()},
            "duration_seconds": elapsed,
            "measured": {
                "packets_per_second": metrics.get("packets_processed", 0) / elapsed,
                "tls_handshakes_per_second": metrics.get("tls_handshakes_processed", 0) / elapsed,
                "quic_packets_per_second": metrics.get("quic_headers_parsed", 0) / elapsed,
                "fingerprints_per_second": sum(metrics.get(key, 0) for key in ("ja3_calculated", "ja3s_calculated", "ja4_calculated")) / elapsed,
                "tls_extraction_latency_ms_average": metrics.get("tls_extraction_latency_ms_total", 0) / max(metrics.get("tls_extraction_latency_count", 0), 1),
                "tls_extraction_latency_ms_max": metrics.get("tls_extraction_latency_ms_max", 0),
                "quic_extraction_latency_ms_average": (
                    metrics.get("quic_extraction_latency_ms_total", 0) / metrics["quic_extraction_latency_count"]
                    if metrics.get("quic_extraction_latency_count") else None
                ),
                "quic_extraction_latency_ms_max": metrics.get("quic_extraction_latency_ms_max") if metrics.get("quic_extraction_latency_count") else None,
                "detection_latency_ms_average": (
                    metrics.get("detection_latency_ms_total", 0) / metrics["detection_latency_count"]
                    if metrics.get("detection_latency_count") else None
                ),
                "detection_latency_ms_max": metrics.get("detection_latency_ms_max") if metrics.get("detection_latency_count") else None,
                "alert_publication_callback_latency_ms_average": (
                    metrics.get("alert_publication_ms_total", 0) / metrics["alert_publication_count"]
                    if metrics.get("alert_publication_count") else None
                ),
                "alert_publication_callback_latency_ms_max": metrics.get("alert_publication_ms_max") if metrics.get("alert_publication_count") else None,
                "cpu_process_seconds": cpu_seconds,
                "cpu_percent_of_one_logical_core": cpu_seconds / elapsed * 100,
                "working_set_bytes_baseline": next((value for value in resource_samples if value is not None), None),
                "working_set_bytes_peak_sampled": max((value for value in resource_samples if value is not None), default=None),
                "queue_depth_peak": metrics.get("queue_depth_peak", 0),
                "dropped_records": metrics.get("queue_drops", 0),
                "state_evictions": {"flow": metrics.get("flow_state_evictions", 0),
                                    "sliding_window": metrics.get("window_state_evictions", 0)},
                "alerts_generated": metrics.get("alerts_generated", 0),
            },
            "metrics": metrics,
            "limitations": ["Single run on this host and dataset; not production capacity.",
                            "Alert publication latency measures the configured in-process callback, not a remote WebSocket client.",
                            "CPU percentage is normalized to one logical core; system-wide CPU use is not measured."],
        }
        database_engine.dispose()
        return result_json


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", required=True, type=Path, help="Input PCAP/PCAPNG file; processed offline")
    parser.add_argument("--configuration", required=True, type=Path, help="Complete explicit Feature 7 JSON configuration")
    parser.add_argument("--output", type=Path, help="Optional path for writing the measured JSON report")
    args = parser.parse_args()
    if not args.pcap.is_file() or not args.configuration.is_file():
        parser.error("--pcap and --configuration must be existing files")
    report = asyncio.run(benchmark(args.pcap, args.configuration))
    serialized = json.dumps(report, indent=2)
    if args.output:
        args.output.write_text(serialized + "\n", encoding="utf-8")
    print(serialized)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
