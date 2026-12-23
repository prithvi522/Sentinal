"""Run a bounded, offline Feature 2 extractor benchmark (no API or DB writes)."""
from __future__ import annotations

import argparse
import json
import platform
import statistics
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from app.schemas.performance_evaluation import SyntheticWorkloadPayload
from app.services.performance_evaluation import _environment, _memory_snapshot, flow_throughput_metrics, latency_summary, throughput_metrics
from app.services.performance_workload import build_synthetic_workload
from app.services.unidirectional.features import StreamingFeatureExtractor


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--workload-id", default="feature12-local-bounded")
    parser.add_argument("--seed", type=int, default=20261223)
    parser.add_argument("--flows", type=int, default=5_000)
    parser.add_argument("--packets-per-flow", type=int, default=4)
    parser.add_argument("--protocol-weights", default='{"TCP":80,"UDP":20}')
    parser.add_argument("--packet-size-min", type=int, default=64)
    parser.add_argument("--packet-size-max", type=int, default=1400)
    parser.add_argument("--warmup-records", type=int, default=100)
    parser.add_argument("--repetitions", type=int, default=3)
    return parser


def run_benchmark(args: argparse.Namespace) -> dict:
    benchmark_started_at = datetime.now(timezone.utc)
    benchmark_started_ns = time.perf_counter_ns()
    environment = _environment()
    if not 1 <= args.repetitions <= 5:
        raise ValueError("repetitions must be between 1 and 5")
    try:
        protocol_weights = json.loads(args.protocol_weights)
    except json.JSONDecodeError as exc:
        raise ValueError("protocol-weights must be a JSON object") from exc
    if not isinstance(protocol_weights, dict):
        raise ValueError("protocol-weights must be a JSON object")
    profile = SyntheticWorkloadPayload.model_validate({
        "workload_id": args.workload_id, "random_seed": args.seed,
        "flow_count": args.flows, "packets_per_flow": args.packets_per_flow,
        "protocol_weights": protocol_weights,
        "packet_size_min_bytes": args.packet_size_min,
        "packet_size_max_bytes": args.packet_size_max,
        "warmup_records": args.warmup_records,
    })
    packets, workload = build_synthetic_workload(profile)
    if profile.warmup_records:
        warmup_started_ns = time.perf_counter_ns()
        warmup = StreamingFeatureExtractor("feature12-warmup", max_flows=min(profile.flow_count, 20_000),
                                           max_window_packets=max(1, profile.warmup_records),
                                           direction_classification_status="NOT_CONFIGURED")
        for packet in packets[:profile.warmup_records]:
            warmup.consume(packet)
        workload["warmup_duration_seconds"] = (time.perf_counter_ns() - warmup_started_ns) / 1_000_000_000
    else:
        workload["warmup_duration_seconds"] = 0.0
    workload["warmup_records"] = profile.warmup_records
    runs = []
    for repetition in range(args.repetitions):
        extractor = StreamingFeatureExtractor(f"feature12-{repetition}", max_flows=profile.flow_count,
                                              max_window_packets=len(packets),
                                              direction_classification_status="NOT_CONFIGURED")
        call_latency_ms = []
        measured_bytes = 0
        errors = 0
        process_memory_start, memory_method = _memory_snapshot()
        memory_samples = [process_memory_start] if process_memory_start is not None else []
        stop_sampler = threading.Event()

        def sample_memory() -> None:
            while not stop_sampler.wait(0.025):
                value, _ = _memory_snapshot()
                if value is not None:
                    memory_samples.append(value)

        sampler = threading.Thread(target=sample_memory, name="feature12-resource-sampler", daemon=True)
        sampler.start()
        cpu_start = time.thread_time()
        started_ns = time.perf_counter_ns()
        try:
            for packet in packets:
                call_start = time.perf_counter_ns()
                extractor.consume(packet)
                call_latency_ms.append((time.perf_counter_ns() - call_start) / 1_000_000)
                measured_bytes += packet["packet_size_bytes"]
        except Exception:
            errors += 1
            raise
        snapshot = extractor.snapshot(profile.flow_count)
        elapsed = (time.perf_counter_ns() - started_ns) / 1_000_000_000
        cpu_seconds = max(0.0, time.thread_time() - cpu_start)
        stop_sampler.set()
        sampler.join(timeout=1)
        memory_end, _ = _memory_snapshot()
        if memory_end is not None:
            memory_samples.append(memory_end)
        flows = int(snapshot["tracked_flow_count"])
        run = {
            "repetition": repetition + 1,
            "elapsed_seconds": elapsed,
            "packets_requested": len(packets),
            "packets_processed": len(packets) - errors,
            "flows_requested": profile.flow_count,
            "flows_processed": flows,
            "bytes_processed": measured_bytes,
            "packet_throughput": throughput_metrics(len(packets) - errors, measured_bytes, elapsed),
            "flow_throughput": flow_throughput_metrics(flows, elapsed),
            "feature2_consume_latency": latency_summary(call_latency_ms),
            "cpu_worker_percent_of_one_logical_cpu": cpu_seconds / elapsed * 100 if elapsed else None,
            "process_working_set_start_bytes": process_memory_start,
            "process_working_set_peak_sampled_bytes": max(memory_samples) if memory_samples else None,
            "process_working_set_average_sampled_bytes": statistics.fmean(memory_samples) if memory_samples else None,
            "process_working_set_end_bytes": memory_end,
            "process_memory_sampling_count": len(memory_samples),
            "process_memory_measurement": memory_method,
            "flow_state_dropped_packet_records": int(snapshot["untracked_packet_count"]),
            "processing_errors": errors,
        }
        runs.append(run)
    rates = [run["flow_throughput"]["processing_flows_per_second"]["value"] for run in runs]
    packet_rates = [run["packet_throughput"]["processing_packets_per_second"]["value"] for run in runs]
    bandwidth = [run["packet_throughput"]["processing_megabits_per_second"]["value"] for run in runs]
    return {
        "benchmark_id": f"offline-{profile.workload_id}-{profile.random_seed}",
        "workload": workload,
        "benchmark_mode": "SYNTHETIC_BENCHMARK · isolated Feature 2 extractor; no database, detector, alert, or network stage",
        "started_at_utc": benchmark_started_at.isoformat(),
        "completed_at_utc": datetime.now(timezone.utc).isoformat(),
        "total_elapsed_seconds": (time.perf_counter_ns() - benchmark_started_ns) / 1_000_000_000,
        "environment": {**environment, "cpu_model": platform.processor() or None,
                        "logical_cpu_count": __import__("os").cpu_count()},
        "environment_sampling_point": "at benchmark start; available RAM is a point-in-time OS reading, not a system capacity guarantee",
        "repetitions": runs,
        "run_to_run": {
            "flow_rate_mean_flows_per_second": statistics.fmean(rates) if rates else None,
            "flow_rate_sample_stddev_flows_per_second": statistics.stdev(rates) if len(rates) > 1 else None,
            "packet_rate_mean_packets_per_second": statistics.fmean(packet_rates) if packet_rates else None,
            "processing_mbps_mean": statistics.fmean(bandwidth) if bandwidth else None,
        },
        "proposal_targets": {
            "15000_flows_per_second": {"target": 15000, "measured_mean": statistics.fmean(rates) if rates else None,
                                        "status": "NOT_MEASURED" if not rates else "MEETS_OR_EXCEEDS" if statistics.fmean(rates) >= 15000 else "BELOW_TARGET"},
            "100_processing_mbps": {"target": 100, "measured_mean": statistics.fmean(bandwidth) if bandwidth else None,
                                    "status": "NOT_MEASURED" if not bandwidth else "MEETS_OR_EXCEEDS" if statistics.fmean(bandwidth) >= 100 else "BELOW_TARGET"},
            "physical_nic_line_rate": "NOT_MEASURED",
        },
        "safety": {"network_access": "none", "packet_transmission": "none", "generated_addresses": "documentation-only reserved test ranges"},
    }


def main() -> int:
    args = _parser().parse_args()
    report = run_benchmark(args)
    print(json.dumps(report, indent=2, ensure_ascii=False, allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
