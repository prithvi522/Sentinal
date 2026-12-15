"""Reproducible offline Feature 6 benchmark using a caller-supplied PCAP and JSON config."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import platform
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_DIR = Path(__file__).resolve().parents[1]
os.environ.setdefault("XDG_CONFIG_HOME", str(BACKEND_DIR / ".cache"))
sys.path.insert(0, str(BACKEND_DIR))

from app.db.session import Base
from app.schemas.dns_detection import DnsDetectionConfiguration
from app.services.unidirectional import dns_detection as dns_service, ingestion
from app.services.unidirectional.features import StreamingFeatureExtractor
from app.services.unidirectional.dns_detection import DnsDetectionEngine
from app.services.unidirectional.protected_networks import classify_packet_direction
from app.services.unidirectional.replay import _process_working_set_bytes


class _LocalBroadcaster:
    def __init__(self) -> None:
        self.publications = 0
        self.total_ms = 0.0
        self.maximum_ms = 0.0

    async def __call__(self, _message: dict) -> None:
        started = time.perf_counter()
        self.publications += 1
        elapsed = (time.perf_counter() - started) * 1000
        self.total_ms += elapsed
        self.maximum_ms = max(self.maximum_ms, elapsed)


async def run_benchmark(capture_path: Path, configuration_path: Path) -> dict:
    if ingestion.PcapReader is None:
        raise RuntimeError(ingestion.PARSER_INITIALIZATION_ERROR or "PCAP parser is unavailable")
    config = DnsDetectionConfiguration.model_validate_json(configuration_path.read_text(encoding="utf-8"))
    digest = hashlib.sha256(capture_path.read_bytes()).hexdigest()
    working = _process_working_set_bytes()
    cpu_start = time.process_time()
    wall_start = time.perf_counter()
    packets_processed = packet_bytes = 0
    malformed_packets = 0
    dropped = 0
    source_id = digest[:32]
    broadcaster = _LocalBroadcaster()
    with tempfile.TemporaryDirectory(prefix="sentinel-dns-benchmark-") as temporary:
        root = Path(temporary)
        database = create_engine(f"sqlite:///{root / 'isolated.sqlite'}", connect_args={"check_same_thread": False})
        Base.metadata.create_all(database)
        factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=database)
        original_session_factory = dns_service.SessionLocal
        dns_service.SessionLocal = factory
        flow_db = sqlite3.connect(root / "feature-flows.sqlite")
        flow_db.execute("CREATE TABLE flow_ids (flow_id TEXT PRIMARY KEY)")
        detector = DnsDetectionEngine()
        detector.set_broadcaster(broadcaster)
        try:
            detector.persist_configuration(config, updated_by="offline-benchmark-configuration")
            started = await detector.start_source("PCAP_REPLAY", f"benchmark-{source_id}", source_id)
            if not started.get("started"):
                raise RuntimeError(started.get("reason") or "DNS engine did not start")
            extractor = StreamingFeatureExtractor(
                source_id, window_seconds=60, max_flows=100_000, max_window_packets=1_000_000,
                direction_classification_status="UNCONFIGURED",
            )
            with ingestion.PcapReader(str(capture_path)) as reader:
                for packet in reader:
                    ip_layer = packet[ingestion.IP] if ingestion.IP is not None and packet.haslayer(ingestion.IP) else (
                        packet[ingestion.IPv6] if ingestion.IPv6 is not None and packet.haslayer(ingestion.IPv6) else None
                    )
                    protocol, source_port, destination_port, tcp_flags, _, _ = ingestion._packet_protocol(packet, ip_layer)
                    original = getattr(packet, "original", None)
                    size = int(len(original) if original is not None else len(packet))
                    timestamp = float(packet.time)
                    source_ip = str(ip_layer.src) if ip_layer is not None else None
                    destination_ip = str(ip_layer.dst) if ip_layer is not None else None
                    metadata = {
                        "timestamp": timestamp, "source_ip": source_ip, "destination_ip": destination_ip,
                        "source_port": source_port, "destination_port": destination_port,
                        "protocol": protocol, "transport_protocol": "TCP" if ingestion.TCP and packet.haslayer(ingestion.TCP)
                        else "UDP" if ingestion.UDP and packet.haslayer(ingestion.UDP) else None,
                        "packet_size_bytes": size, "tcp_flags": tcp_flags,
                        "dns_queries": ingestion._dns_queries(packet),
                        "dns_packet_metadata": ingestion._dns_packet_metadata(packet),
                        "direction": classify_packet_direction(source_ip, destination_ip),
                    }
                    feature_record = extractor.consume(metadata)
                    if feature_record:
                        metadata["flow_id"] = feature_record["flow_id"]
                        flow_db.execute("INSERT OR IGNORE INTO flow_ids(flow_id) VALUES (?)", (feature_record["flow_id"],))
                    accepted = await detector.submit_packet(metadata, "PCAP_REPLAY", capture_id=source_id)
                    if not accepted:
                        dropped += 1
                    packets_processed += 1
                    packet_bytes += size
                    if metadata["dns_packet_metadata"].get("parse_status") == "MALFORMED":
                        malformed_packets += 1
                    if packets_processed % 1000 == 0:
                        flow_db.commit()
            flow_db.commit()
            await asyncio.to_thread(detector.queue.join)
            source_status = detector.source_status("PCAP_REPLAY")
            alert_history = detector.history(limit=500, source_type="PCAP_REPLAY", capture_id=source_id)
            flow_count = flow_db.execute("SELECT COUNT(*) FROM flow_ids").fetchone()[0]
            await detector.stop_source("PCAP_REPLAY")
            elapsed = time.perf_counter() - wall_start
            cpu_seconds = time.process_time() - cpu_start
            working_end = _process_working_set_bytes()
            metrics = source_status["metrics"]
            return {
                "benchmark": "SIH26145 Feature 6 offline DNS indicator pipeline",
                "source_type": "PCAP_REPLAY",
                "external_network_access": "NOT_USED; input was read from a local file and alerts used an in-process broadcaster",
                "dataset": {"path": str(capture_path.resolve()), "sha256": digest, "size_bytes": capture_path.stat().st_size,
                            "packets_processed": packets_processed, "bytes_processed": packet_bytes,
                            "flow_count_from_feature2": flow_count, "malformed_dns_candidate_packets": malformed_packets},
                "configuration": {"path": str(configuration_path.resolve()), "validated": True,
                                  "observation_windows_seconds": config.observation_windows_seconds,
                                  "ngram_sizes": config.ngram_sizes, "metrics_publish_interval_packets": config.metrics_publish_interval_packets},
                "hardware": {"operating_system": platform.platform(), "architecture": platform.machine(),
                             "processor": platform.processor() or None, "logical_cpu_count": os.cpu_count(),
                             "python_version": platform.python_version()},
                "measurement": {"duration_seconds": elapsed, "cpu_time_seconds": cpu_seconds,
                                "cpu_one_core_percent": (cpu_seconds / elapsed * 100) if elapsed else None,
                                "working_set_start_bytes": working, "working_set_end_bytes": working_end,
                                "working_set_delta_bytes": working_end - working if working is not None and working_end is not None else None,
                                "packets_per_second": packets_processed / elapsed if elapsed else None,
                                "flows_per_second": flow_count / elapsed if elapsed else None,
                                "megabits_per_second": packet_bytes * 8 / elapsed / 1_000_000 if elapsed else None,
                                "dns_queries_per_processing_second": metrics["dns_queries"] / elapsed if elapsed else None,
                                "capture_timestamp_dns_rate_windows": source_status["observation_windows"],
                                "dga_feature_extraction_ms_average": metrics["dga_feature_latency_ms_total"] / metrics["dga_feature_latency_count"] if metrics["dga_feature_latency_count"] else None,
                                "dga_feature_extraction_ms_max": metrics["dga_feature_latency_ms_max"],
                                "tunnelling_feature_extraction_ms_average": metrics["tunnelling_feature_latency_ms_total"] / metrics["tunnelling_feature_latency_count"] if metrics["tunnelling_feature_latency_count"] else None,
                                "tunnelling_feature_extraction_ms_max": metrics["tunnelling_feature_latency_ms_max"],
                                "alert_generation_ms_average": metrics["alert_generation_latency_ms_total"] / metrics["alert_generation_count"] if metrics["alert_generation_count"] else None,
                                "alert_generation_ms_max": metrics["alert_generation_latency_ms_max"],
                                "alert_publication_ms_average": broadcaster.total_ms / broadcaster.publications if broadcaster.publications else None,
                                "alert_publication_ms_max": broadcaster.maximum_ms if broadcaster.publications else None,
                                "websocket_publication_count": broadcaster.publications,
                                "queue_capacity": detector.queue_capacity,
                                "queue_depth_peak": metrics["queue_depth_peak"],
                                "dropped_records": dropped + metrics["queue_drops"],
                                "processing_errors": metrics["processing_errors"]},
                "detector": {"configuration_version": started["configuration_version"],
                             "dns_queries": metrics["dns_queries"], "dns_responses_observed": metrics["dns_responses_observed"],
                             "alerts_generated": metrics["alerts_generated"], "alerts_updated": metrics["alerts_updated"],
                             "persisted_alert_count": alert_history["total"], "source_metrics": metrics},
                "persistence": "temporary isolated SQLite database, deleted on exit",
            }
        finally:
            if detector._runs:
                await detector.shutdown()
            flow_db.close()
            database.dispose()
            dns_service.SessionLocal = original_session_factory


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="Local PCAP or PCAPNG file")
    parser.add_argument("configuration", type=Path, help="Explicit administrator DNS configuration JSON")
    arguments = parser.parse_args()
    result = asyncio.run(run_benchmark(arguments.capture, arguments.configuration))
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
