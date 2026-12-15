"""Reproducible offline benchmark for the Feature 5 streaming engine.

This reads a local PCAP only. Configuration and alert rows are stored in an
isolated temporary SQLite database; the operational database is not opened.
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

BACKEND_DIR = Path(__file__).resolve().parents[1]
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Scapy may probe an inaccessible user profile on Windows during import.
os.environ.setdefault("XDG_CONFIG_HOME", str(Path(tempfile.gettempdir()) / "sentinelai-botnet-benchmark-xdg"))
Path(os.environ["XDG_CONFIG_HOME"]).mkdir(parents=True, exist_ok=True)

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.session import Base
from app.models.botnet_detection import BotnetDetectionAlert, BotnetDetectionConfig
from app.schemas.botnet_detection import BotnetDetectionConfiguration
from app.services.unidirectional import botnet_detection as botnet_service
from app.services.unidirectional.botnet_detection import BotnetDetectionEngine
from app.services.unidirectional.features import StreamingFeatureExtractor
from app.services.unidirectional.protected_networks import classify_packet_direction, get_protected_network_configuration
from app.services.unidirectional.replay import PcapReplayManager, _process_working_set_bytes
from app.services.unidirectional import ingestion
from app.core.config import settings


async def run_benchmark(capture: Path, config_path: Path, speed: float) -> dict:
    if ingestion.PcapReader is None:
        raise RuntimeError(ingestion.PARSER_INITIALIZATION_ERROR or "Scapy PCAP parser is unavailable")
    config = BotnetDetectionConfiguration.model_validate_json(config_path.read_text(encoding="utf-8"))
    digest = hashlib.sha256()
    with capture.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    sha256 = digest.hexdigest()
    capture_id = sha256[:32]
    run_id = f"benchmark-{sha256[:16]}-{uuid.uuid4().hex[:8]}"

    with tempfile.TemporaryDirectory(prefix="sentinelai-botnet-benchmark-") as temporary_directory:
        database_engine = create_engine(
            f"sqlite:///{Path(temporary_directory) / 'benchmark.sqlite'}",
            connect_args={"check_same_thread": False},
        )
        Base.metadata.create_all(database_engine, tables=[BotnetDetectionConfig.__table__, BotnetDetectionAlert.__table__])
        session_factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=database_engine)
        original_session_factory = botnet_service.SessionLocal
        botnet_service.SessionLocal = session_factory
        engine = BotnetDetectionEngine()
        published = []

        async def local_broadcaster(message: dict) -> None:
            published.append({"channel": message.get("channel"), "payload": message.get("payload")})

        engine.set_broadcaster(local_broadcaster)
        try:
            config_version = engine.persist_configuration(config, updated_by="offline-benchmark-configuration")
            started = await engine.start_source("PCAP_REPLAY", run_id, capture_id)
            if not started.get("started"):
                raise RuntimeError(started.get("reason") or "Feature 5 replay worker did not start")
            initial_working_set = _process_working_set_bytes()
            peak_working_set = initial_working_set
            process_cpu_started = time.process_time()
            wall_started = time.perf_counter()
            packet_count = byte_count = flow_starts = 0
            first_capture_timestamp = last_capture_timestamp = None
            minimum_timestamp = maximum_timestamp = None
            previous_timestamp = None
            window_start = None
            window_index = 0
            extractor = None
            seen_window_flows: set[str] = set()
            reader = ingestion.PcapReader(str(capture))
            try:
                for packet in reader:
                    metadata = PcapReplayManager._packet_metadata(packet)
                    timestamp = metadata["timestamp"]
                    if previous_timestamp is not None and speed > 0:
                        await asyncio.sleep(max(0.0, timestamp - previous_timestamp) / speed)
                    if window_start is None or timestamp - window_start >= settings.pcap_feature_window_seconds:
                        if window_start is not None:
                            window_index += 1
                        window_start = timestamp
                        configuration = get_protected_network_configuration()
                        extractor = StreamingFeatureExtractor(
                            f"{run_id}:{window_index}",
                            window_seconds=settings.pcap_feature_window_seconds,
                            max_flows=settings.pcap_feature_flow_state_limit,
                            max_window_packets=settings.pcap_feature_window_packet_limit,
                            direction_classification_status=configuration.status,
                        )
                        seen_window_flows.clear()
                    feature_packet = {key: value for key, value in metadata.items() if key != "timestamp_iso"}
                    feature_packet["direction"] = classify_packet_direction(metadata.get("source_ip"), metadata.get("destination_ip"))
                    feature_record = extractor.consume(feature_packet)
                    if feature_record is not None:
                        feature_packet["flow_id"] = feature_record.get("flow_id")
                        flow_id = feature_record.get("flow_id")
                        if flow_id and flow_id not in seen_window_flows:
                            seen_window_flows.add(flow_id)
                            flow_starts += 1
                    await engine.submit_packet(
                        feature_packet, "PCAP_REPLAY", feature_record=feature_record, capture_id=capture_id,
                    )
                    packet_count += 1
                    byte_count += metadata["packet_size_bytes"]
                    first_capture_timestamp = first_capture_timestamp or metadata["timestamp_iso"]
                    last_capture_timestamp = metadata["timestamp_iso"]
                    minimum_timestamp = timestamp if minimum_timestamp is None else min(minimum_timestamp, timestamp)
                    maximum_timestamp = timestamp if maximum_timestamp is None else max(maximum_timestamp, timestamp)
                    previous_timestamp = timestamp
                    if packet_count % 100 == 0:
                        peak_working_set = max(peak_working_set or 0, _process_working_set_bytes() or 0)
                        await asyncio.sleep(0)
            finally:
                reader.close()

            await asyncio.to_thread(engine.queue.join)
            await engine.stop_source("PCAP_REPLAY")
            wall_duration = max(time.perf_counter() - wall_started, 0.000001)
            cpu_duration = max(0.0, time.process_time() - process_cpu_started)
            peak_working_set = max(peak_working_set or 0, _process_working_set_bytes() or 0)
            source = engine.status()["sources"]["PCAP_REPLAY"]
            metrics = source["metrics"]
            alerts = engine.history(limit=3, source_type="PCAP_REPLAY", capture_id=capture_id)["items"]
            timestamp_span = max(0.0, maximum_timestamp - minimum_timestamp) if minimum_timestamp is not None else None
            drop_total = sum(metrics.get(name, 0) for name in (
                "queue_drops", "state_capacity_drops", "observation_capacity_drops",
            ))
            latency = lambda total, count: round(total / count, 6) if count else None
            return {
                "dataset": {
                    "path": str(capture.resolve()), "name": capture.name, "sha256": sha256,
                    "size_bytes": capture.stat().st_size, "packets_read": packet_count,
                    "bytes_read": byte_count, "first_packet_timestamp": first_capture_timestamp,
                    "last_packet_timestamp": last_capture_timestamp,
                    "capture_timestamp_span_seconds": timestamp_span,
                    "timestamp_source": "Scapy packet.time from the offline capture, normalized as Unix epoch seconds",
                },
                "configuration_version": config_version,
                "source_provenance": {"source_type": "PCAP_REPLAY", "source_run_id": run_id, "capture_id": capture_id},
                "throughput": {
                    "replay_packets_per_second": round(metrics["packets_processed"] / wall_duration, 3),
                    "feature_flow_starts_per_second": round(flow_starts / wall_duration, 3),
                    "communication_observation_events_per_second": round(metrics["observation_events_processed"] / wall_duration, 3),
                    "communication_flow_starts_per_second": round(metrics["communication_events_started"] / wall_duration, 3),
                    "processed_mbps": round(byte_count * 8 / wall_duration / 1_000_000, 6),
                    "capture_timestamp_packets_per_second": (
                        round(packet_count / timestamp_span, 6) if timestamp_span and timestamp_span > 0 else None
                    ),
                    "capture_timestamp_rate_unavailable_reason": None if timestamp_span and timestamp_span > 0 else "The capture has no positive timestamp span.",
                },
                "latency_ms": {
                    "worker_processing_average": latency(metrics["worker_processing_latency_ms_total"], metrics["worker_processing_count"]),
                    "worker_processing_maximum": metrics["worker_processing_latency_ms_max"] if metrics["worker_processing_count"] else None,
                    "periodicity_calculation_average": latency(metrics["periodicity_calculation_latency_ms_total"], metrics["periodicity_calculation_count"]),
                    "periodicity_calculation_maximum": metrics["periodicity_calculation_latency_ms_max"] if metrics["periodicity_calculation_count"] else None,
                    "alert_generation_average_from_queue_submission": latency(metrics["alert_generation_latency_ms_total"], metrics["alert_generation_count"]),
                    "alert_generation_maximum_from_queue_submission": metrics["alert_generation_latency_ms_max"] if metrics["alert_generation_count"] else None,
                    "alert_broadcaster_call_average": latency(metrics["alert_publication_duration_ms_total"], metrics["alert_publication_count"]),
                    "alert_broadcaster_call_maximum": metrics["alert_publication_duration_ms_max"] if metrics["alert_publication_count"] else None,
                },
                "resources": {
                    "hardware": {
                        "operating_system": platform.platform(), "architecture": platform.machine(),
                        "processor": platform.processor() or None, "logical_cpu_count": os.cpu_count(),
                        "python_version": platform.python_version(),
                    },
                    "measurement_duration_seconds": round(wall_duration, 6),
                    "cpu_time_seconds": round(cpu_duration, 6),
                    "cpu_utilization_one_core_percent": round(cpu_duration / wall_duration * 100, 3),
                    "working_set_baseline_bytes": initial_working_set,
                    "working_set_peak_sampled_bytes": peak_working_set,
                    "working_set_peak_delta_bytes": (peak_working_set - initial_working_set) if peak_working_set is not None and initial_working_set is not None else None,
                    "queue_depth_peak": metrics["queue_depth_peak"], "queue_capacity": engine.queue_capacity,
                    "dropped_records_total": drop_total,
                    "queue_drops": metrics["queue_drops"], "state_capacity_drops": metrics["state_capacity_drops"],
                    "observation_capacity_drops": metrics["observation_capacity_drops"],
                    "processing_errors": metrics["processing_errors"],
                },
                "detector": {
                    "state": source["state"], "packets_processed": source["packets_processed"],
                    "bytes_processed": source["bytes_processed"],
                    "timestamped_observations": metrics["timestamped_observations"],
                    "alerts_generated": metrics["alerts_generated"], "alerts_updated": metrics["alerts_updated"],
                    "alert_examples": [{
                        "threat_class": alert["threat_class"], "severity": alert["severity"],
                        "evidence_strength": alert["confidence_score"],
                        "source_type": alert["source_type"], "source_run_id": alert["source_run_id"],
                        "capture_id": alert["capture_id"], "flow_references_total": alert["flow_references_total"],
                        "observation_window_seconds": alert["observation_window_seconds"],
                        "median_interval_seconds": next((item["observed_value"] for item in alert["evidence"]["items"] if item["feature"] == "median_interarrival_seconds"), None),
                    } for alert in alerts],
                    "websocket_channel_calls": sum(item["channel"] == "unidirectional_alert" for item in published),
                    "persistence": "isolated temporary SQLite database; removed on exit",
                },
                "replay_speed_multiplier": speed,
                "external_network_access": "NOT_USED; local PCAP reader, temporary SQLite, and in-process broadcaster only",
            }
        finally:
            await engine.shutdown()
            botnet_service.SessionLocal = original_session_factory
            database_engine.dispose()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--pcap", required=True, type=Path, help="Local PCAP or PCAPNG input")
    parser.add_argument("--configuration-json", required=True, type=Path, help="Complete explicit administrator Feature 5 configuration JSON")
    parser.add_argument("--speed", type=float, default=0.0, help="Capture-time replay multiplier; 0 means process as fast as possible")
    parser.add_argument("--output", type=Path, help="Optional JSON report path")
    args = parser.parse_args()
    if not args.pcap.is_file():
        parser.error(f"PCAP file does not exist: {args.pcap}")
    if not args.configuration_json.is_file():
        parser.error(f"configuration file does not exist: {args.configuration_json}")
    if not 0 <= args.speed <= 100:
        parser.error("--speed must be between 0 and 100")
    result = asyncio.run(run_benchmark(args.pcap, args.configuration_json, args.speed))
    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.output:
        args.output.write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
