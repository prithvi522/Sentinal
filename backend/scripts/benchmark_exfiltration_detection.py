"""Measure Feature 8 against an actual offline PCAP/PCAPNG file.

This benchmark uses a temporary SQLite database, an administrator-supplied
configuration, and the ordinary incremental replay service. It does not open a
capture interface, send packets, or create operational records.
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
import uuid
from pathlib import Path


BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))
os.environ.setdefault("XDG_CONFIG_HOME", str(BACKEND_ROOT / ".cache"))

from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.inet6 import IPv6
from scapy.utils import PcapReader
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.session import Base
from app.schemas.exfiltration_detection import ExfiltrationDetectionConfiguration
from app.services.unidirectional import exfiltration_detection as exfiltration_service


def working_set_bytes() -> int | None:
    try:
        if platform.system() == "Windows":
            import ctypes

            class Counters(ctypes.Structure):
                _fields_ = [
                    ("cb", ctypes.c_ulong), ("PageFaultCount", ctypes.c_ulong),
                    ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                    ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                    ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                    ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t),
                ]

            counters = Counters()
            counters.cb = ctypes.sizeof(counters)
            ctypes.windll.kernel32.GetCurrentProcess.restype = ctypes.c_void_p
            ctypes.windll.psapi.GetProcessMemoryInfo.argtypes = [
                ctypes.c_void_p, ctypes.POINTER(Counters), ctypes.c_ulong,
            ]
            if ctypes.windll.psapi.GetProcessMemoryInfo(
                ctypes.windll.kernel32.GetCurrentProcess(), ctypes.byref(counters), counters.cb,
            ):
                return int(counters.WorkingSetSize)
        elif platform.system() == "Linux":
            for line in Path("/proc/self/status").read_text(encoding="ascii").splitlines():
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) * 1024
    except (OSError, AttributeError, ValueError):
        return None
    return None


def metadata(packet) -> dict:
    network = packet.getlayer(IP) or packet.getlayer(IPv6)
    tcp, udp = packet.getlayer(TCP), packet.getlayer(UDP)
    transport = tcp or udp
    source = str(network.src) if network else None
    destination = str(network.dst) if network else None
    source_port = int(transport.sport) if transport else None
    destination_port = int(transport.dport) if transport else None
    protocol = "TCP" if tcp else "UDP" if udp else str(getattr(network, "nh", "OTHER"))
    flow_id = "|".join(str(value or "") for value in
                       (source, destination, source_port, destination_port, protocol))
    return {"flow_id": flow_id, "source_ip": source, "destination_ip": destination,
            "source_port": source_port, "destination_port": destination_port,
            "protocol": protocol, "transport_protocol": protocol,
            "packet_size_bytes": len(getattr(packet, "original", None) or packet),
            "timestamp": float(packet.time), "origin": "sih26145", "simulated": False}


async def sample_memory(samples: list[int], stop: asyncio.Event) -> None:
    while not stop.is_set():
        value = working_set_bytes()
        if value is not None:
            samples.append(value)
        try:
            await asyncio.wait_for(stop.wait(), timeout=0.05)
        except asyncio.TimeoutError:
            pass


async def run_benchmark(pcap_path: Path, config_path: Path) -> dict:
    configuration = ExfiltrationDetectionConfiguration.model_validate_json(
        config_path.read_text(encoding="utf-8"),
    )
    with tempfile.TemporaryDirectory(prefix="sentinel-feature8-") as temporary:
        database_engine = create_engine(f"sqlite:///{Path(temporary) / 'benchmark.sqlite'}")
        Base.metadata.create_all(database_engine)
        exfiltration_service.SessionLocal = sessionmaker(
            autocommit=False, autoflush=False, expire_on_commit=False, bind=database_engine,
        )
        service = exfiltration_service.DataExfiltrationDetectionEngine()

        async def measure_alert_publication(_event: dict) -> None:
            return None

        service.set_broadcaster(measure_alert_publication)
        service.persist_configuration(configuration, updated_by="offline-benchmark-configuration")
        run_id = f"feature8-benchmark-{uuid.uuid4().hex}"
        started = await service.start_source("PCAP_REPLAY", source_run_id=run_id, capture_id=run_id)
        if not started.get("started"):
            raise RuntimeError(started.get("reason") or "Feature 8 did not start")

        digest = hashlib.sha256()
        with pcap_path.open("rb") as capture_file:
            for block in iter(lambda: capture_file.read(1024 * 1024), b""):
                digest.update(block)

        memory_samples: list[int] = []
        stop_sampling = asyncio.Event()
        sampler = asyncio.create_task(sample_memory(memory_samples, stop_sampling))
        start_wall = time.perf_counter()
        start_cpu = time.process_time()
        packets_read = 0
        try:
            with PcapReader(str(pcap_path)) as reader:
                for packet in reader:
                    packets_read += 1
                    await service.submit_packet(metadata(packet), "PCAP_REPLAY", capture_id=run_id)
            await asyncio.to_thread(service.queue.join)
        finally:
            stop_sampling.set()
            await sampler
            await service.stop_source("PCAP_REPLAY")
        elapsed = max(time.perf_counter() - start_wall, 1e-9)
        cpu_seconds = max(time.process_time() - start_cpu, 0.0)
        result = service.source_status("PCAP_REPLAY")
        metrics = result["metrics"]
        retained_flow_count = service.flow_history(limit=500)["total"]
        output = {
            "benchmark": "SIH26145 Feature 8 offline incremental replay",
            "traffic_source": "PCAP_REPLAY; no interface capture or packet transmission",
            "dataset": {"path": str(pcap_path.resolve()), "sha256": digest.hexdigest(),
                        "size_bytes": pcap_path.stat().st_size, "packets_read": packets_read,
                        "capture_id": run_id},
            "configuration": configuration.model_dump(mode="json"),
            "environment": {"os": platform.platform(), "processor": platform.processor(),
                            "python": platform.python_version()},
            "duration_seconds": elapsed,
            "measured": {
                "packets_per_second": metrics["packets_processed"] / elapsed,
                "flow_records_opened_per_second": metrics["flows_observed"] / elapsed,
                "flow_records_opened": metrics["flows_observed"],
                "retained_flow_rows": retained_flow_count,
                "bytes_per_second": metrics["bytes_observed"] / elapsed,
                "megabits_per_second": metrics["bytes_observed"] * 8 / elapsed / 1_000_000,
                "queue_to_processing_completion_latency_ms_average": (
                    metrics["processing_latency_ms_total"] / metrics["processing_latency_count"]
                    if metrics["processing_latency_count"] else None
                ),
                "queue_to_processing_completion_latency_ms_max": (
                    metrics["processing_latency_ms_max"] if metrics["processing_latency_count"] else None
                ),
                "alert_publication_callback_latency_ms_average": (
                    metrics.get("alert_publication_latency_ms_total", 0)
                    / metrics["alert_publication_count"] if metrics.get("alert_publication_count") else None
                ),
                "alert_publication_callback_latency_ms_max": (
                    metrics.get("alert_publication_latency_ms_max") if metrics.get("alert_publication_count") else None
                ),
                "alerts_published_to_callback": metrics.get("alert_publication_count", 0),
                "alert_incidents_generated": metrics["alerts_generated"],
                "alert_incident_updates": metrics["alerts_updated"],
                "alert_categories_retained": sorted({alert["threat_class"] for alert in result.get("alerts", [])}),
                "cpu_process_seconds": cpu_seconds,
                "cpu_percent_of_one_logical_core": cpu_seconds / elapsed * 100,
                "working_set_bytes_baseline": memory_samples[0] if memory_samples else None,
                "working_set_bytes_peak_sampled": max(memory_samples) if memory_samples else None,
                "queue_depth_peak": metrics["queue_depth_peak"],
                "dropped_records": metrics["queue_drops"],
            },
            "limitations": [
                "Flow records opened count active-flow creations; a flow recreated after state eviction may be counted again.",
                "Memory is sampled every 50 ms; short-lived peaks may be missed.",
                "Alert latency stops at the configured in-process broadcaster callback and does not measure remote browser delivery.",
                "Measurements describe this dataset, host, supplied configuration, and temporary SQLite storage only.",
            ],
        }
        database_engine.dispose()
        return output


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", required=True, type=Path, help="PCAP or PCAPNG input dataset")
    parser.add_argument("--config", required=True, type=Path, help="Explicit complete Feature 8 JSON configuration")
    parser.add_argument("--output", type=Path, help="Optional path for measured JSON output")
    args = parser.parse_args()
    if not args.pcap.is_file() or not args.config.is_file():
        parser.error("--pcap and --config must name existing files")
    result = asyncio.run(run_benchmark(args.pcap, args.config))
    rendered = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)


if __name__ == "__main__":
    main()
