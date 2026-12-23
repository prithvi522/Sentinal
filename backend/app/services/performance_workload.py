"""Deterministic, network-isolated Feature 2 benchmark workload generation."""
from __future__ import annotations

import hashlib
import json
import random
import time
from typing import Any

from app.schemas.performance_evaluation import SyntheticWorkloadPayload


def build_synthetic_workload(profile: SyntheticWorkloadPayload) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Create bounded metadata only; this function never opens a socket or writes packets."""
    started_ns = time.perf_counter_ns()
    rng = random.Random(profile.random_seed)
    protocols = sorted(profile.protocol_weights)
    weights = [profile.protocol_weights[protocol] for protocol in protocols]
    if not protocols or sum(weights) <= 0:
        raise ValueError("At least one protocol weight must be positive")

    packets: list[dict[str, Any]] = []
    digest = hashlib.sha256()
    for flow_index in range(profile.flow_count):
        protocol = rng.choices(protocols, weights=weights, k=1)[0]
        source_port = rng.randint(1024, 65_535)
        destination_port = rng.choice((53, 80, 443, 8080)) if protocol in {"TCP", "UDP"} else 0
        source_ip = f"192.0.2.{1 + flow_index % 254}"
        destination_ip = f"198.51.100.{1 + (flow_index // 254) % 254}"
        flow_id = f"synthetic-benchmark-{profile.workload_id}-{flow_index:05d}"
        for packet_index in range(profile.packets_per_flow):
            packet = {
                "flow_id": flow_id,
                "timestamp": 1_700_000_000.0 + (flow_index * profile.packets_per_flow + packet_index) / 1000,
                "source_ip": source_ip,
                "destination_ip": destination_ip,
                "source_port": source_port,
                "destination_port": destination_port,
                "protocol": protocol,
                "packet_size_bytes": rng.randint(profile.packet_size_min_bytes, profile.packet_size_max_bytes),
                "tcp_flags": "PA" if protocol == "TCP" else None,
                "direction": "UNKNOWN",
                "source_type": "SYNTHETIC_BENCHMARK",
                "workload_id": profile.workload_id,
            }
            canonical = json.dumps(packet, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
            digest.update(len(canonical).to_bytes(4, "big"))
            digest.update(canonical)
            packets.append(packet)

    metadata = {
        "workload_id": profile.workload_id,
        "workload_source": "SYNTHETIC_BENCHMARK",
        "random_seed": profile.random_seed,
        "input_sha256": digest.hexdigest(),
        "flow_count_requested": profile.flow_count,
        "packet_count_requested": len(packets),
        "packets_per_flow": profile.packets_per_flow,
        "protocol_weights": dict(profile.protocol_weights),
        "packet_size_distribution": {"kind": "uniform_integer", "minimum_bytes": profile.packet_size_min_bytes,
                                      "maximum_bytes": profile.packet_size_max_bytes},
        "concurrency": 1,
        "concurrency_semantics": "Single benchmark worker; extractor calls are sequential.",
        "network_access": "none",
        "packet_transmission": "none",
        "generation_duration_seconds": (time.perf_counter_ns() - started_ns) / 1_000_000_000,
    }
    return packets, metadata
