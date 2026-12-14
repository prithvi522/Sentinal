"""Measure Feature 3 while replaying an actual configured PCAP/PCAPNG capture."""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import platform
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.core.config import settings
from app.db.session import Base, engine
from app.main import pcap_replay
from app.services.unidirectional import ingestion
from app.services.unidirectional.ddos_detection import ddos_detection_engine
from app.services.unidirectional.engine import traffic_engine
from app.services.unidirectional.replay import _process_working_set_bytes


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


async def run(path: Path, speed: float) -> dict:
    if not path.is_file():
        raise ValueError(f"Capture file does not exist: {path}")
    if path.stat().st_size > settings.max_pcap_size_bytes:
        raise ValueError("Capture exceeds MAX_PCAP_SIZE_BYTES")
    with path.open("rb") as capture:
        if not ingestion.is_supported_pcap_signature(capture.read(4)):
            raise ValueError("File signature is not PCAP or PCAPNG")
    if ingestion.PcapReader is None:
        raise RuntimeError(ingestion.PARSER_INITIALIZATION_ERROR or "PCAP parser is unavailable")
    detector_status = ddos_detection_engine.status()
    if not detector_status["configured"] or not detector_status["protected_network_configuration"]["configured"]:
        raise RuntimeError("Configure DDoS thresholds and PROTECTED_NETWORK_CIDRS before benchmarking.")
    configuration, _, configuration_errors = ddos_detection_engine.load_configuration()
    if configuration is None or configuration_errors:
        raise RuntimeError("Configured DDoS thresholds could not be loaded.")

    Base.metadata.create_all(bind=engine)
    await traffic_engine.start_workers("pcap_replay")
    digest = file_sha256(path)
    elapsed_start = time.perf_counter()
    cpu_start = time.process_time()
    working_set_peak = _process_working_set_bytes()
    await pcap_replay.start(path, file_name=path.name, file_sha256=digest, speed=speed, owns_file=False)
    while pcap_replay.task is not None:
        current_working_set = _process_working_set_bytes()
        if current_working_set is not None:
            working_set_peak = max(working_set_peak or current_working_set, current_working_set)
        await asyncio.sleep(0.05)
    elapsed_total = max(time.perf_counter() - elapsed_start, 0.0)
    cpu_total = max(time.process_time() - cpu_start, 0.0)
    final_working_set = _process_working_set_bytes()
    if final_working_set is not None:
        working_set_peak = max(working_set_peak or final_working_set, final_working_set)
    replay = pcap_replay.overview()
    metrics = ddos_detection_engine.status()
    replay_metrics = replay.get("metrics", {})
    elapsed = replay_metrics.get("measurement_duration_seconds")
    packet_count = replay_metrics.get("packets_processed", 0)
    byte_count = replay_metrics.get("bytes_processed", 0)
    ddos_source = metrics["source_metrics"]["PCAP_REPLAY"]
    return {
        "dataset": {"path": str(path), "file_name": path.name, "size_bytes": path.stat().st_size,
                    "sha256": digest, "capture_state": replay.get("state"),
                    "first_packet_timestamp": replay.get("first_packet_timestamp"),
                    "last_packet_timestamp": replay.get("last_packet_timestamp")},
        "hardware_and_runtime": {"platform": platform.platform(), "architecture": platform.machine(),
                                 "processor": platform.processor() or None,
                                 "logical_cpu_count": __import__("os").cpu_count(),
                                 "python_version": platform.python_version()},
        "configuration": {"version": metrics.get("configuration_version"),
                           "detector_version": metrics.get("detector_version"),
                           "observation_windows_seconds": metrics.get("observation_windows_seconds"),
                           "thresholds": configuration.model_dump(mode="json"),
                           "source_type": "PCAP_REPLAY", "replay_speed": speed},
        "measurements": {
            "packets_processed": packet_count,
            "flows_processed": replay_metrics.get("flow_records_submitted"),
            "elapsed_seconds": elapsed,
            "packets_per_second": replay_metrics.get("packets_per_second"),
            "flows_per_second": replay_metrics.get("flows_per_second"),
            "sustained_megabits_per_second": (byte_count * 8 / elapsed / 1_000_000) if elapsed else None,
            "mean_packet_processing_latency_ms": replay_metrics.get("average_packet_processing_latency_ms"),
            "max_packet_processing_latency_ms": replay_metrics.get("maximum_packet_processing_latency_ms"),
            "alert_generation_latency_ms_mean": (
                ddos_source["alert_generation_latency_ms_total"] / ddos_source["alerts_generated"]
                if ddos_source["alerts_generated"] else None
            ),
            "alerts_generated": ddos_source["alerts_generated"],
            "ddos_packets_per_second": ddos_source["packets_processed"] / elapsed_total if elapsed_total else None,
            "ddos_megabits_per_second": ddos_source["bytes_processed"] * 8 / elapsed_total / 1_000_000 if elapsed_total else None,
            "cpu_seconds_total": cpu_total,
            "working_set_peak_bytes_sampled": working_set_peak,
            "replay_cpu_seconds_excluding_ddos_queue_drain": replay_metrics.get("cpu_time_seconds"),
            "ddos_queue_depth_peak_sampled": ddos_source["queue_depth_peak_sampled"],
            "sih_pipeline_queue_depth_peak_sampled": replay_metrics.get("queue_depth_peak_sampled"),
            "queue_drops": ddos_source["queue_drops"],
            "state_capacity_drops": ddos_source["target_state_capacity_drops"],
        },
        "measurement_source": "ACTUAL_PCAP_REPLAY",
        "not_a_general_capacity_or_detection_accuracy_claim": True,
        "software_only_one_way_status": "NOT_VERIFIED_BY_SOFTWARE",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", type=Path, help="Authorized real PCAP or PCAPNG capture")
    parser.add_argument("--speed", type=float, default=0, help="Replay multiplier; 0 processes without pacing")
    args = parser.parse_args()
    if args.speed < 0 or args.speed > 100:
        parser.error("--speed must be between 0 and 100")

    async def execute() -> int:
        try:
            report = await run(args.capture.resolve(), args.speed)
            print(json.dumps(report, indent=2, sort_keys=True))
            return 0 if report["dataset"]["capture_state"] == "COMPLETED" else 1
        finally:
            await pcap_replay.shutdown()
            await ddos_detection_engine.shutdown()
            await traffic_engine.shutdown()

    raise SystemExit(asyncio.run(execute()))


if __name__ == "__main__":
    main()
