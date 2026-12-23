"""Short-lived worker for isolated Feature 1–13 demonstration fixtures.

This module is launched only by FeatureDemoCoordinator. It receives a temporary
SQLite URL and workspace through its environment before importing app services.
No live sensor, replay manager, provider, or external intelligence client is used.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import math
import os
import queue
import struct
import sys
import time
import tracemalloc
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class DemoBlocked(RuntimeError):
    pass


_NETWORK_GUARD = {"enabled": False, "attempts_blocked": 0}


def _install_network_guard():
    import ipaddress
    import socket
    originals = {name: getattr(socket.socket, name) for name in (
        "connect", "connect_ex", "send", "sendall", "sendto",
    )}

    def local_target(address: Any) -> bool:
        if not isinstance(address, tuple) or not address:
            return False
        host = address[0]
        try:
            return ipaddress.ip_address(str(host).split("%", 1)[0]).is_loopback
        except ValueError:
            return False

    def guarded(name: str):
        original = originals[name]

        def invoke(sock, *args, **kwargs):
            if name in {"connect", "connect_ex"}:
                address = args[0] if args else kwargs.get("address")
                local = sock.family == getattr(socket, "AF_UNIX", object()) or local_target(address)
            elif name == "sendto":
                address = args[1] if len(args) > 1 else kwargs.get("address")
                local = sock.family == getattr(socket, "AF_UNIX", object()) or local_target(address)
            else:
                try:
                    address = sock.getpeername()
                except OSError:
                    address = None
                local = sock.family == getattr(socket, "AF_UNIX", object()) or local_target(address)
            if not local:
                _NETWORK_GUARD["attempts_blocked"] += 1
                raise RuntimeError("Non-loopback network/socket operations are disabled in the isolated feature demo worker.")
            return original(sock, *args, **kwargs)
        return invoke

    for name in originals:
        setattr(socket.socket, name, guarded(name))
    _NETWORK_GUARD["enabled"] = True

    def restore():
        for name, original in originals.items():
            setattr(socket.socket, name, original)

    return restore


def _safe(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, bool)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, dict):
        return {str(key): _safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_safe(item) for item in value]
    if isinstance(value, datetime):
        return value.isoformat()
    if hasattr(value, "model_dump"):
        return _safe(value.model_dump(mode="json"))
    if hasattr(value, "__dict__"):
        return _safe(value.__dict__)
    return str(value)


def _label_demo(value: Any, source_type: str) -> Any:
    """Retain engine provenance while making every nested result unmistakably demo-only."""
    if isinstance(value, list):
        return [_label_demo(item, source_type) for item in value]
    if not isinstance(value, dict):
        return value
    result = {key: _label_demo(item, source_type) for key, item in value.items()}
    if "source_type" in result:
        result["engine_source_type"] = result["source_type"]
        result["source_type"] = source_type
    result["demonstration_mode"] = "DEMONSTRATION MODE"
    if "alert_id" in result:
        result["origin"] = "feature_demo_center"
        result["simulated"] = True
        result["label"] = "DEMONSTRATION MODE · NOT AN OPERATIONAL ALERT"
    return result


def _packet(index: int, *, source: str = "203.0.113.10", destination: str = "198.51.100.10",
            protocol: str = "TCP", size: int = 60, port: int = 443, timestamp: float | None = None,
            flow_id: str | None = None, flags: str = "S", source_port: int | None = None) -> dict[str, Any]:
    return {
        "timestamp": 1_700_000_000.0 + index * 0.1 if timestamp is None else timestamp,
        "source_ip": source, "destination_ip": destination,
        "source_port": source_port or 40000 + index, "destination_port": port,
        "protocol": protocol, "transport_protocol": protocol,
        "packet_size_bytes": size, "byte_count": size, "packet_count": 1,
        "tcp_flags": flags, "flow_id": flow_id or f"demo-flow-{index}",
    }


def _tls_client_hello() -> bytes:
    host = b"fixture.example"
    name = b"\x00" + struct.pack("!H", len(host)) + host
    sni = struct.pack("!H", len(name)) + name
    extensions = struct.pack("!HH", 0, len(sni)) + sni
    extensions += struct.pack("!HH", 10, 6) + struct.pack("!HHH", 4, 0x001D, 0x0017)
    body = (b"\x03\x03" + bytes(range(32)) + b"\x00" + struct.pack("!H", 2)
            + b"\x13\x01" + b"\x01\x00" + struct.pack("!H", len(extensions)) + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _initialize_isolated_db():
    # Imports register the existing models on the existing declarative Base.
    from app.db.session import Base, engine
    from app.models import ai_ml, botnet_detection, ddos_detection, dns_detection, encrypted_traffic
    from app.models import exfiltration_detection, incident_management, one_way_safety, performance_evaluation
    from app.models import recon_detection, threat_intelligence_ioc, traffic_capture, unidirectional, user
    _ = (ai_ml, botnet_detection, ddos_detection, dns_detection, encrypted_traffic, exfiltration_detection,
         incident_management, one_way_safety, performance_evaluation, recon_detection,
         threat_intelligence_ioc, traffic_capture, unidirectional, user)
    Base.metadata.create_all(engine)


def _feature1(workdir: Path, capture_id: str) -> dict[str, Any]:
    from scapy.all import DNS, DNSQR, Ether, ICMP, IP, IPv6, TCP, UDP, wrpcap
    from sqlalchemy.orm import Session
    from app.db.session import engine
    from app.models.traffic_capture import TrafficCapture
    from app.services.unidirectional import ingestion

    fixture_path = workdir / "feature1-fixture.pcap"
    packets = [
        Ether() / IP(src="192.0.2.10", dst="198.51.100.10") / TCP(sport=41000, dport=443, flags="S"),
        Ether() / IP(src="203.0.113.11", dst="198.51.100.53") / UDP(sport=53001, dport=53)
        / DNS(id=11, rd=1, qd=DNSQR(qname="fixture.example", qtype="A")),
        Ether() / IP(src="198.51.100.12", dst="203.0.113.12") / ICMP(),
        Ether() / IPv6(src="2001:db8:1::10", dst="2001:db8:2::10") / TCP(sport=41003, dport=443, flags="PA"),
    ]
    base = 1_700_000_000.0
    for index, item in enumerate(packets):
        item.time = base + index * 0.25
    wrpcap(str(fixture_path), packets)
    ingestion.CAPTURE_STORAGE_DIR = workdir / "capture-metadata"
    capture = TrafficCapture(
        capture_id=capture_id, file_name=fixture_path.name, status="UPLOADED",
        file_size_bytes=fixture_path.stat().st_size,
    )
    with Session(engine) as db:
        db.add(capture)
        db.commit()
    ingestion._process_capture(capture_id, fixture_path, __import__("threading").Event())
    with Session(engine) as db:
        row = db.get(TrafficCapture, capture_id)
        if row is None or row.status not in {"COMPLETED", "COMPLETED_WITH_ERRORS"}:
            raise RuntimeError(f"Offline ingestion did not complete: {row.status if row else 'capture record missing'}")
        result = {
            "fixture_name": fixture_path.name, "capture_id": capture_id,
            "status": row.status, "packet_count": row.packet_count, "byte_count": row.byte_count,
            "flow_count": row.flow_count, "protocol_distribution": row.protocol_distribution,
            "processing_errors": row.errors, "packet_metadata_count": row.packet_metadata_count,
            "sample_metadata": list(ingestion.iter_packet_metadata(capture_id, 8)),
        }
    return {"summary": f"Offline Feature 1 parser ingested {result['packet_count']} packets into an isolated demo database.", **result}


def _feature2(capture_id: str) -> dict[str, Any]:
    from app.services.unidirectional.features import StreamingFeatureExtractor
    from app.services.unidirectional.protected_networks import classify_packet_direction, get_protected_network_configuration

    protected = get_protected_network_configuration()
    extractor = StreamingFeatureExtractor(capture_id, window_seconds=60,
                                          direction_classification_status=protected.status)
    packets = [
        _packet(0, source="192.0.2.10", destination="198.51.100.10", timestamp=1_700_000_000.0, flow_id="flow-out"),
        _packet(1, source="192.0.2.10", destination="198.51.100.10", timestamp=1_700_000_001.0, flow_id="flow-out"),
        _packet(2, source="198.51.100.20", destination="192.0.2.10", timestamp=1_700_000_001.5, flow_id="flow-in", flags=""),
    ]
    for item in packets:
        item["direction"] = classify_packet_direction(item["source_ip"], item["destination_ip"], protected)
        extractor.consume(item)
    snapshot = extractor.snapshot(20)
    return {"summary": f"Feature 2 extracted {len(snapshot['records'])} actual demo flow records from {len(packets)} fixture packets.",
            "capture_id": capture_id, "packet_count": len(packets), "flow_count": len(snapshot["records"]),
            "direction_classification_status": protected.status,
            "directional_statistics": snapshot["capture_directional_statistics"],
            "feature_records": snapshot["records"]}


async def _feature3(capture_id: str) -> dict[str, Any]:
    from app.schemas.ddos_detection import DdosConfigurationPayload
    from app.services.unidirectional.ddos_detection import DdosDetectionEngine
    config = DdosConfigurationPayload.model_validate({
        "observation_windows_seconds": [1, 5], "alert_cooldown_seconds": 1,
        "deduplication_scope": "destination_category", "metrics_publish_interval_packets": 4,
        "syn_flood": {"enabled": True, "minimum_packets": 4, "minimum_syn_packets_per_second": 2.0,
                       "minimum_syn_ratio": 0.5, "severity": "MEDIUM"},
    })
    engine = DdosDetectionEngine(queue_capacity=128)
    engine.persist_configuration(config, updated_by="isolated-feature-demo")
    packets = [_packet(i, source=f"203.0.113.{i + 1}", destination="192.0.2.10", timestamp=1_700_000_000 + i * .05,
                       flags="S", port=443) for i in range(12)]
    result = await engine.analyze_historical_packets(capture_id, packets, metadata_complete=True,
        metadata_truncated=False, expected_packet_count=len(packets))
    return {"summary": f"Feature 3 evaluated {len(packets)} synthetic SYN observations with the existing historical detector.",
            "observation_window_seconds": 1, "syn_count": sum("S" in str(p["tcp_flags"]) for p in packets),
            "results": result}


async def _feature4(capture_id: str) -> dict[str, Any]:
    from app.schemas.recon_detection import ReconConfigurationPayload
    from app.services.unidirectional.recon_detection import ReconnaissanceDetectionEngine
    config = ReconConfigurationPayload.model_validate({
        "observation_windows_seconds": [1, 5], "alert_cooldown_seconds": 1,
        "deduplication_scope": "source_destination_category", "metrics_publish_interval_packets": 4,
        "tcp_port_scan": {"enabled": True, "minimum_packets": 3, "severity": "MEDIUM", "minimum_unique_destination_ports": 3},
        "horizontal_scan": {"enabled": True, "minimum_packets": 3, "severity": "MEDIUM", "minimum_unique_destination_hosts": 3},
        "udp_scan": {"enabled": True, "minimum_packets": 3, "severity": "LOW", "minimum_unique_destination_ports": 3},
    })
    engine = ReconnaissanceDetectionEngine(queue_capacity=128)
    engine.persist_configuration(config, updated_by="isolated-feature-demo")
    packets = []
    for i, port in enumerate((22, 80, 443, 8443)):
        packets.append(_packet(i, source="203.0.113.20", destination="192.0.2.10", port=port,
                               timestamp=1_700_000_000 + i * .1, flow_id=f"port-flow-{i}"))
    for i, destination in enumerate(("192.0.2.11", "192.0.2.12", "192.0.2.13"), start=4):
        packets.append(_packet(i, source="203.0.113.20", destination=destination, port=80,
                               timestamp=1_700_000_000 + i * .1, flow_id=f"host-flow-{i}"))
    for i, port in enumerate((53, 123, 161), start=7):
        packets.append(_packet(i, source="203.0.113.21", destination="192.0.2.10", protocol="UDP", port=port,
                               timestamp=1_700_000_000 + i * .1, flags="", flow_id=f"udp-flow-{i}"))
    result = await engine.analyze_historical_packets(capture_id, packets, metadata_truncated=False)
    return {"summary": f"Feature 4 evaluated {len(packets)} synthetic TCP/UDP exploration observations.",
            "unique_ports": len({p["destination_port"] for p in packets}),
            "unique_destinations": len({p["destination_ip"] for p in packets}), "results": result}


async def _feature5(capture_id: str) -> dict[str, Any]:
    from app.schemas.botnet_detection import BotnetDetectionConfiguration
    from app.services.unidirectional.botnet_detection import BotnetDetectionEngine
    config = BotnetDetectionConfiguration.model_validate({
        "enabled": True, "observation_windows_seconds": [60], "minimum_observation_count": 3,
        "minimum_communication_events": 3, "maximum_coefficient_of_variation": 0.3,
        "maximum_median_absolute_deviation_ratio": 0.3, "maximum_timing_jitter_seconds": 1.0,
        "minimum_periodicity_score": 0.5, "minimum_repeated_destination_count": 2,
        "minimum_destination_concentration": 0.5, "alert_cooldown_seconds": 1,
        "deduplication_scope": "source_destination_service", "metrics_publish_interval_packets": 2,
        "maximum_tracked_sources": 10, "maximum_communication_keys": 100,
        "maximum_observations_per_key": 20, "maximum_retained_alerts": 50,
        "severity": "MEDIUM",
    })
    engine = BotnetDetectionEngine(queue_capacity=64)
    engine.persist_configuration(config, updated_by="isolated-feature-demo")
    packets = [_packet(i, source="203.0.113.44", destination="198.51.100.77", port=443,
                       timestamp=1_700_000_000 + i * 10, flags="PA", flow_id=f"beacon-flow-{i}") for i in range(5)]
    result = await engine.analyze_historical_packets(capture_id, packets,
        metadata_truncated=False, expected_packet_count=len(packets))
    return {"summary": f"Feature 5 analyzed {len(packets)} timestamped repeated communication observations.",
            "observed_intervals_seconds": [10, 10, 10, 10], "results": result}


async def _feature6(capture_id: str) -> dict[str, Any]:
    from scapy.all import DNS, DNSQR, IP, UDP
    from app.schemas.dns_detection import DnsDetectionConfiguration
    from app.services.unidirectional.dns_detection import DnsDetectionEngine
    from app.services.unidirectional.ingestion import _dns_packet_metadata, _dns_queries
    config = DnsDetectionConfiguration.model_validate({
        "enabled": True, "dga_enabled": True, "tunnelling_enabled": False, "query_anomaly_enabled": False,
        "observation_windows_seconds": [60], "minimum_dns_queries": 3, "dga_entropy_threshold": 2.0,
        "dga_digit_ratio_threshold": 0.1, "dga_maximum_vowel_ratio": 0.8,
        "dga_rare_ngram_ratio_threshold": 0.2, "dga_minimum_label_length": 8,
        "dga_minimum_indicators": 2, "dga_minimum_severity": "MEDIUM",
        "tunnelling_maximum_label_length": None, "tunnelling_maximum_query_length": None,
        "tunnelling_minimum_unique_subdomains": None, "tunnelling_minimum_queries_per_second": None,
        "tunnelling_label_entropy_threshold": None, "tunnelling_txt_query_proportion_threshold": None,
        "tunnelling_minimum_indicators": None, "query_anomaly_minimum_malformed_packets": None,
        "query_anomaly_minimum_invalid_query_names": None, "query_anomaly_minimum_empty_questions": None,
        "query_anomaly_minimum_severity": None, "ngram_sizes": [2, 3], "tunnelling_minimum_severity": "HIGH",
        "alert_cooldown_seconds": 1, "deduplication_scope": "source_domain_category",
        "metrics_publish_interval_packets": 2, "maximum_retained_observations": 100,
        "maximum_retained_alerts": 50,
    })
    engine = DnsDetectionEngine(queue_capacity=64)
    engine.persist_configuration(config, updated_by="isolated-feature-demo")
    packets = []
    names = ["x7k29asd91kqz8vn4m2.example", "n4qz8x1k29asd7vm.example",
             "z8v4n2k7q1x9asd.example", "d2k9v7x4n1q8asm.example"]
    for i, name in enumerate(names):
        raw = IP(src="192.0.2.44", dst="198.51.100.53") / UDP(sport=53000 + i, dport=53) / DNS(
            id=i + 1, rd=1, qd=DNSQR(qname=name + ".", qtype=16 if i == 3 else 1))
        packet = {"timestamp": 1_700_000_000 + i * 2, "source_ip": "192.0.2.44", "destination_ip": "198.51.100.53",
                  "source_port": 53000 + i, "destination_port": 53, "protocol": "UDP", "transport_protocol": "UDP",
                  "packet_size_bytes": len(raw), "flow_id": f"dns-flow-{i}",
                  "dns_packet_metadata": _dns_packet_metadata(raw), "dns_queries": _dns_queries(raw)}
        packets.append(packet)
    result = await engine.analyze_historical_packets(capture_id, packets)
    return {"summary": f"Feature 6 parsed and analyzed {len(packets)} reserved .example DNS query fixtures; no resolver was contacted.",
            "normalized_domains": names, "results": result}


async def _feature7(capture_id: str) -> dict[str, Any]:
    from scapy.all import IP, TCP, Raw
    from app.schemas.encrypted_traffic import EncryptedTrafficConfiguration
    from app.services.unidirectional.encrypted_protocols import PassiveEncryptedPacketParser, parse_quic_header
    from app.services.unidirectional.encrypted_traffic import EncryptedTrafficEngine
    config = EncryptedTrafficConfiguration.model_validate({
        "enabled": True, "tls_enabled": True, "quic_enabled": False,
        "fingerprint_analysis_enabled": True, "ja3_enabled": True, "ja3s_enabled": False, "ja4_enabled": True,
        "behavior_analysis_enabled": False, "observation_windows_seconds": [10],
        "minimum_observation_count": 2, "maximum_tracked_flows": 100,
        "maximum_retained_observations": 100, "maximum_retained_alerts": 50,
        "alert_cooldown_seconds": 1, "deduplication_scope": "directional_flow_category",
        "metrics_publish_interval_packets": 2, "rare_fingerprint_maximum_occurrences": 2,
        "fingerprint_severity": "LOW", "metadata_anomaly_analysis_enabled": False,
        "tls_metadata_anomaly_minimum_observations": None, "tls_metadata_anomaly_severity": None,
        "minimum_packets_for_behavior": None, "packet_size_cv_threshold": None,
        "interarrival_cv_threshold": None, "destination_concentration_threshold": None,
        "behavior_severity": None, "quic_metadata_anomaly_minimum_observations": None, "quic_severity": None,
    })
    engine = EncryptedTrafficEngine(queue_capacity=32)
    engine.persist_configuration(config, updated_by="isolated-feature-demo")
    parser = PassiveEncryptedPacketParser()
    raw = _tls_client_hello()
    packets = []
    for index in range(2):
        scapy_packet = IP(src="192.0.2.44", dst="198.51.100.30") / TCP(sport=51000, dport=443, seq=1000 + index * len(raw), flags="PA") / Raw(load=raw)
        packets.append({"flow_id": "tls-demo-flow", "timestamp": 1_700_000_000 + index,
            "source_ip": "192.0.2.44", "destination_ip": "198.51.100.30", "source_port": 51000,
            "destination_port": 443, "transport_protocol": "TCP", "protocol": "TCP",
            "packet_size_bytes": len(scapy_packet), "_encrypted_transport_segment": parser.packet_segment(scapy_packet)})
    result = await engine.analyze_historical(capture_id, packets)
    quic = parse_quic_header(bytes.fromhex("c30000000108010203040506070804090a0b0c"))
    return {"summary": "Feature 7 parsed an offline TLS ClientHello using the existing metadata parser; TLS payload was not decrypted.",
            "tls_parser_result": result, "quic_header_parser_result": quic,
            "decryption": "DISABLED", "network_requests": 0}


async def _feature8(capture_id: str) -> dict[str, Any]:
    from app.schemas.exfiltration_detection import ExfiltrationDetectionConfiguration
    from app.services.unidirectional.exfiltration_detection import DataExfiltrationDetectionEngine
    config = ExfiltrationDetectionConfiguration.model_validate({
        "enabled": True, "observation_windows_seconds": [10], "minimum_observation_count": 2,
        "minimum_outbound_bytes": 100, "minimum_outbound_bytes_per_second": 1.0,
        "outbound_to_inbound_ratio_threshold": 2.0, "destination_concentration_threshold": 0.5,
        "minimum_repeated_large_transfers": 2, "burst_minimum_outbound_bytes": 100,
        "burst_maximum_duration_seconds": 10, "minimum_baseline_samples": 3,
        "baseline_deviation_multiplier": 2.0, "alert_cooldown_seconds": 1,
        "deduplication_scope": "source_destination_category", "metrics_publish_interval_packets": 2,
        "maximum_tracked_flows": 100, "maximum_retained_observations": 100,
        "maximum_retained_alerts": 50, "maximum_retained_runs": 20,
        "volume_severity": "MEDIUM", "byte_rate_severity": "MEDIUM", "asymmetry_severity": "MEDIUM",
        "repeated_transfer_severity": "MEDIUM", "destination_concentration_severity": "LOW",
        "baseline_deviation_severity": "LOW", "burst_severity": "MEDIUM",
    })
    engine = DataExfiltrationDetectionEngine(queue_capacity=64)
    engine.persist_configuration(config, updated_by="isolated-feature-demo")
    packets = []
    for i in range(4):
        packets.append(_packet(i, source="192.0.2.10", destination="198.51.100.30", size=1200,
            timestamp=1_700_000_000 + i * 2, flow_id=f"exfil-flow-{i}", flags="PA"))
    result = await engine.analyze_historical(capture_id, packets)
    return {"summary": f"Feature 8 evaluated {len(packets)} outbound fixture observations using an isolated protected CIDR and saved demo-only thresholds.",
            "configured_fixture_cidr": "192.0.2.0/24", "results": result,
            "source_type": "ISOLATED_TEST"}


def _feature9(workdir: Path, capture_id: str) -> dict[str, Any]:
    from app.services.unidirectional.features import StreamingFeatureExtractor
    from app.services.unidirectional.feature_vectors import build_feature_vector
    from app.services.unidirectional.model_training import train_model
    from app.services.unidirectional.model_inference import infer
    rows = []
    groups = 6
    for group in range(groups):
        packets = []
        for flow in range(6):
            anomalous = flow >= 3
            packets.append(_packet(flow, source=f"192.0.2.{10 + flow}",
                destination=f"198.51.100.{80 + flow}", port=23 + flow if anomalous else 443,
                size=1400 if anomalous else 100, timestamp=1_700_000_000 + flow,
                flow_id=f"capture-{group}-flow-{flow}", flags="S" if anomalous else "PA"))
        extractor = StreamingFeatureExtractor(f"demo-capture-{group}", direction_classification_status="CONFIGURED")
        for packet in packets:
            packet["direction"] = "OUTBOUND"
            extractor.consume(packet)
        records = extractor.snapshot(20)["records"]
        for index, record in enumerate(records):
            vector = build_feature_vector(record, capture_id=f"demo-capture-{group}", source_type="HISTORICAL_CAPTURE")
            rows.append({"capture_id": f"demo-capture-{group}", "flow_id": record["flow_id"],
                         "label": "RECONNAISSANCE" if index >= 3 else "BENIGN", "vector": vector})
    config = {"maximum_training_observations": 100, "random_seed": 42, "minimum_capture_groups": 3,
              "minimum_observations": 10, "model_estimators": 10, "model_max_samples": 30, "model_max_depth": 4,
              "anomaly_threshold": 0.5, "classification_minimum_raw_vote_fraction": 0.5}
    artifact, metadata = train_model(model_type="RANDOM_FOREST", rows=rows, configuration=config,
                                     dataset_version="synthetic-feature-demo-v1", requested_model_version="demo-only-rf-v1")
    artifact_path = workdir / "model-demo-only.json"
    artifact_path.write_text(json.dumps(_safe(artifact), separators=(",", ":")), encoding="utf-8")
    assessment = infer(artifact, metadata, rows[0]["vector"], {
        "classification_minimum_raw_vote_fraction": 0.5,
        "enabled_threat_categories": ["RECONNAISSANCE"],
    })
    return {"summary": f"Feature 9 trained and assessed an isolated Random Forest using {len(rows)} synthetic Feature 2 vectors.",
            "capture_group_count": groups, "observation_count": len(rows), "capture_overlap": metadata["training_data"]["capture_overlap"],
            "validation_status": metadata.get("validation_status"), "evaluation": metadata.get("evaluation"),
            "assessment": assessment, "model_version": metadata.get("model_version"),
            "artifact_namespace": "temporary demonstration workspace; never promoted or registered operationally",
            "capture_id_prefix": capture_id}


def _feature10() -> dict[str, Any]:
    from datetime import datetime, timezone
    from sqlalchemy.orm import Session
    from app.db.session import engine
    from app.models.threat_intelligence_ioc import (
        ThreatIntelConfiguration, ThreatIntelCorrelation, ThreatIntelCorrelationJob,
    )
    from app.schemas.threat_intelligence_ioc import ThreatIntelConfigurationPayload
    from app.services.sih_threat_intelligence import SihThreatIntelligence
    from app.services.threat_intel_ioc_parsing import parse_import
    document = {"iocs": [
        {"type": "IP", "value": "198.51.100.77", "source_reference": "demo-ip"},
        {"type": "DOMAIN", "value": "Sample.Example.", "source_reference": "demo-domain"},
        {"type": "SHA256", "value": "a" * 64, "source_reference": "demo-hash"},
        {"type": "IP", "value": "203.0.113.99", "expires_at": "2000-01-01T00:00:00Z", "source_reference": "expired-fixture"},
    ]}
    content = json.dumps(document).encode()
    source, records = parse_import(content, file_name="isolated-demo-iocs.json",
        requested_format="AUTO", csv_mapping=None, max_records=10)
    configuration = ThreatIntelConfigurationPayload.model_validate({
        "max_upload_bytes": 100_000, "max_records_per_import": 10,
        "correlation_batch_size": 10, "max_correlations_per_run": 100,
        "correlation_retention_days": 1, "import_history_retention_days": 1,
        "invalid_ioc_retention_days": 1, "expired_ioc_retention_days": 1,
    })
    service = SihThreatIntelligence()
    service.save_configuration(configuration, updated_by="isolated-demo-admin")
    imported = service.import_upload(content, file_name="isolated-demo-iocs.json",
        source_name="DEMONSTRATION FIXTURE ONLY", requested_format="AUTO",
        csv_mapping=None, imported_by="isolated-demo-admin")
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    with Session(engine) as db:
        from app.models.threat_intelligence_ioc import ThreatIntelFeed
        feed = db.get(ThreatIntelFeed, imported["feed_id"])
        # Simulate explicit administrator approval only in this disposable demo database.
        feed.state = "APPROVED"
        feed.enabled = True
        feed.approved_by = "isolated-demo-admin"
        feed.approved_at = now
        job_id = uuid.uuid4().hex
        capture_id = "demo-feature10-capture"
        db.add(ThreatIntelCorrelationJob(job_id=job_id, capture_id=capture_id,
            state="RUNNING", requested_by="isolated-demo-admin"))
        db.commit()

    observations = [
        {"capture_id": capture_id, "flow_id": "demo-ioc-match", "timestamp": now.isoformat(),
         "source_module": "FEATURE1", "source_reference": "packet/1", "fields": [
             {"field": "destination_ip", "value": "198.51.100.77", "type": "IP"}],
         "source_record": {"source_type": "SYNTHETIC_FIXTURE", "packet_number": 1}},
        {"capture_id": capture_id, "flow_id": "demo-ioc-nonmatch", "timestamp": now.isoformat(),
         "source_module": "FEATURE1", "source_reference": "packet/2", "fields": [
             {"field": "dns_queries[0]", "value": "no-match.example", "type": "DOMAIN"}],
         "source_record": {"source_type": "SYNTHETIC_FIXTURE", "packet_number": 2}},
        {"capture_id": capture_id, "flow_id": "demo-ioc-expired", "timestamp": now.isoformat(),
         "source_module": "FEATURE1", "source_reference": "packet/3", "fields": [
             {"field": "source_ip", "value": "203.0.113.99", "type": "IP"}],
         "source_record": {"source_type": "SYNTHETIC_FIXTURE", "packet_number": 3}},
    ]
    counts = {"observations_evaluated": 0, "records_created": 0, "matches": 0,
              "no_matches": 0, "expired_matches": 0, "insufficient_data": 0}
    service._process_correlation_batch(job_id, observations, configuration, counts, set())
    with Session(engine) as db:
        statuses = [row.match_status for row in db.query(ThreatIntelCorrelation).filter_by(job_id=job_id).all()]
    if not {"MATCH_CONFIRMED", "NO_MATCH", "IOC_EXPIRED"}.issubset(set(statuses)):
        raise RuntimeError(f"Feature 10 local correlation did not exercise match, non-match, and expiry paths: {statuses}")
    return {"summary": "Feature 10 parsed and imported offline fixture IOCs, then ran the existing local correlation matcher in the isolated database.",
            "format": source, "parsed_record_count": len(records), "import": imported,
            "correlation_counts": counts, "correlation_statuses": statuses,
            "external_requests": 0, "production_feed_approved": False,
            "approval_scope": "temporary isolated demonstration database only"}


def _feature11(capture_id: str) -> dict[str, Any]:
    from datetime import datetime, timezone
    from sqlalchemy.orm import Session
    from app.db.session import engine
    from app.models.ddos_detection import DdosDetectionAlert
    from app.models.recon_detection import ReconDetectionAlert
    from app.models.incident_management import IncidentCorrelationPolicy, ManagedIncident
    from app.models.user import User
    from app.schemas.incident_management import IncidentCorrelationPolicyPayload
    from app.services.incident_management import IncidentService

    now = datetime.now(timezone.utc).replace(tzinfo=None)
    policy = IncidentCorrelationPolicyPayload.model_validate({
        "correlation_window_seconds": 3600, "max_records_per_run": 50,
        "max_capture_flows_per_run": 100, "correlation_rules": ["SHARED_FLOW_ID"],
    })
    with Session(engine) as db:
        admin = User(email="demo-admin@invalid.example", full_name="Demo Administrator", password_hash="isolated", role="admin", is_active=True)
        analyst = User(email="demo-analyst@invalid.example", full_name="Demo Analyst", password_hash="isolated", role="analyst", is_active=True)
        db.add_all([admin, analyst]); db.flush()
        db.add(IncidentCorrelationPolicy(id=1, version=1, payload=policy.model_dump(mode="json"), updated_by=admin.email))
        ddos_payload = {"source_type": "HISTORICAL_CAPTURE", "capture_id": capture_id, "flow_id": "incident-demo-flow",
                        "source_ip": "203.0.113.10", "destination_ip": "192.0.2.10", "threat_class": "DDOS",
                        "severity": "MEDIUM", "timestamp": now.isoformat(), "evidence": {"source_type": "SYNTHETIC_FIXTURE"}}
        recon_payload = {"source_type": "HISTORICAL_CAPTURE", "capture_id": capture_id, "flow_ids": ["incident-demo-flow"],
                         "source_ip": "203.0.113.10", "destination_ip": "192.0.2.10", "threat_class": "PORT_SCAN_INDICATOR",
                         "severity": "LOW", "timestamp": now.isoformat(), "supporting_features": [{"name": "fixture", "value": 3}],
                         "evidence": {"source_type": "SYNTHETIC_FIXTURE"}}
        db.add(DdosDetectionAlert(alert_id=uuid.uuid4().hex, dedupe_key=uuid.uuid4().hex, timestamp=now,
            source_type="HISTORICAL_CAPTURE", capture_id=capture_id, flow_id="incident-demo-flow",
            destination_ip="192.0.2.10", threat_category="SYN_FLOOD_INDICATOR", severity="MEDIUM", alert_json=ddos_payload))
        db.add(ReconDetectionAlert(alert_id=uuid.uuid4().hex, dedupe_key=uuid.uuid4().hex, timestamp=now,
            source_type="HISTORICAL_CAPTURE", source_run_id="demo-run", capture_id=capture_id,
            source_ip="203.0.113.10", destination_ip="192.0.2.10", detection_category="PORT_SCAN_INDICATOR",
            observation_window_seconds=60, severity="LOW", alert_json=recon_payload))
        db.commit()
        result = IncidentService.run_correlation(db, admin, "Isolated Feature 11 demonstration workflow")
        incident = db.query(ManagedIncident).one()
        IncidentService.assign(db, incident.incident_id, analyst.id, admin, "Assign isolated demonstration incident")
        IncidentService.add_note(db, incident.incident_id, admin, "Synthetic fixture evidence was correlated in the isolated demo database.")
        IncidentService.change_status(db, incident.incident_id, "OPEN", admin, "Demonstration review started")
        detail = IncidentService.detail(db, incident.incident_id)
        return {"summary": "Feature 11 correlated two isolated fixture alerts, created a demo incident, assigned it, added a note, and recorded a status audit.",
                "correlation_run": result, "incident": detail, "operational_database_touched": False}


def _feature12() -> dict[str, Any]:
    from app.services.performance_evaluation import latency_summary, throughput_metrics
    records = [{"packet_count": i + 1, "byte_count": (i + 1) * 60} for i in range(256)]
    inbox: queue.Queue[dict[str, int]] = queue.Queue(maxsize=64)
    processed = byte_count = 0
    queue_peak = 0
    latencies_ms = []
    tracemalloc.start()
    cpu_start = time.process_time()
    started = time.perf_counter()
    for record in records:
        before = time.perf_counter()
        try:
            inbox.put_nowait(record)
        except queue.Full:
            item = inbox.get_nowait()
            processed += 1
            byte_count += item["byte_count"]
            inbox.task_done()
            inbox.put_nowait(record)
        queue_peak = max(queue_peak, inbox.qsize())
        item = inbox.get_nowait()
        processed += 1
        byte_count += item["byte_count"]
        inbox.task_done()
        latencies_ms.append((time.perf_counter() - before) * 1000)
    elapsed = time.perf_counter() - started
    cpu_seconds = time.process_time() - cpu_start
    _, peak_memory = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {"summary": f"Feature 12 measured the existing throughput/latency helpers over {processed} deterministic in-process records.",
            "processed_records": processed, "processed_bytes": byte_count,
            "throughput": throughput_metrics(processed, byte_count, elapsed),
            "stage_latency": latency_summary(latencies_ms), "cpu_seconds": cpu_seconds,
            "python_peak_memory_bytes": peak_memory, "queue_capacity": inbox.maxsize,
            "queue_peak_depth": queue_peak, "dropped_records": 0,
            "benchmark_scope": "synthetic isolated fixture; not production capacity"}


def _feature13() -> dict[str, Any]:
    from app.services.one_way_safety import scan_source_tree
    app_root = Path(__file__).resolve().parents[1]
    result = scan_source_tree(app_root)
    findings = result.get("findings") or []
    hardware = {"status": "NOT_VERIFIED", "reason": "A local software scan cannot prove physical data-diode isolation."}
    return {"summary": f"Feature 13 ran the existing read-only source AST inspection over {result.get('files_scanned', 0)} files.",
            "scan": result, "hardware": hardware,
            "packet_transmission_attempted": False, "external_requests": 0,
            "software_findings_count": len(findings),
            "limitation": "This isolated demonstration does not invoke the operational verification API or persist a safety report."}


async def run_feature(number: int, run_id: str, workdir: Path) -> dict[str, Any]:
    if number not in range(1, 14):
        raise ValueError("Feature number must be between 1 and 13")
    print(json.dumps({"event": "progress", "percent": 10, "stage": "Loading existing service and isolated database"}), flush=True)
    _initialize_isolated_db()
    print(json.dumps({"event": "progress", "percent": 25, "stage": "Preparing deterministic fixture"}), flush=True)
    capture_id = f"demo-{run_id}"[:64]
    handlers = {
        1: lambda: _feature1(workdir, capture_id),
        2: lambda: _feature2(capture_id),
        3: lambda: _feature3(capture_id),
        4: lambda: _feature4(capture_id),
        5: lambda: _feature5(capture_id),
        6: lambda: _feature6(capture_id),
        7: lambda: _feature7(capture_id),
        8: lambda: _feature8(capture_id),
        9: lambda: _feature9(workdir, capture_id),
        10: lambda: _feature10(),
        11: lambda: _feature11(capture_id),
        12: lambda: _feature12(),
        13: lambda: _feature13(),
    }
    print(json.dumps({"event": "progress", "percent": 40, "stage": "Executing existing feature service"}), flush=True)
    value = handlers[number]()
    if asyncio.iscoroutine(value):
        value = await value
    source_type = "ISOLATED_TEST" if number == 8 else "SYNTHETIC_FIXTURE"
    return {"status": "PASSED", "feature_number": number,
            "source_type": source_type,
            "demonstration_mode": "DEMONSTRATION MODE", "run_id": run_id,
            "operational_database_touched": False, "result": _label_demo(_safe(value), source_type)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--feature", required=True, type=int)
    parser.add_argument("--run-id", required=True)
    args = parser.parse_args()
    workdir = Path(os.environ["SENTINEL_DEMO_WORKDIR"]).resolve()
    workdir.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("DATABASE_URL", f"sqlite:///{(workdir / 'isolated.sqlite').as_posix()}")
    os.environ.setdefault("ENVIRONMENT", "test")
    os.environ.setdefault("PROTECTED_NETWORK_CIDRS", "192.0.2.0/24,2001:db8:1::/64")
    restore_network_guard = _install_network_guard()
    try:
        result = asyncio.run(run_feature(args.feature, args.run_id, workdir))
    except (ImportError, ModuleNotFoundError) as exc:
        result = {"status": "BLOCKED", "reason": f"Required existing parser/training dependency is unavailable: {type(exc).__name__}: {exc}"}
    except Exception as exc:
        result = {"status": "FAILED", "reason": f"{type(exc).__name__}: {exc}",
                  "error_type": type(exc).__name__}
    finally:
        database_module = sys.modules.get("app.db.session")
        if database_module is not None:
            database_module.engine.dispose()
        restore_network_guard()
    if isinstance(result, dict):
        result["network_guard"] = {"enabled": True, "socket_methods_intercepted": [
            "connect", "connect_ex", "send", "sendall", "sendto",
        ], "attempts_blocked": _NETWORK_GUARD["attempts_blocked"]}
    print(json.dumps(_safe(result), separators=(",", ":"), allow_nan=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
