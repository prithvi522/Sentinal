"""Generate bounded, labelled synthetic PCAP inputs for pipeline benchmarks."""
from __future__ import annotations

import ipaddress
import random
import struct
from pathlib import Path
from typing import Any

from app.schemas.performance_evaluation import SyntheticWorkloadPayload

try:
    from scapy.all import DNS, DNSQR, Ether, ICMP, IP, IPv6, PcapWriter, Raw, TCP, UDP
    from scapy.utils import PcapNgWriter
except Exception as exc:  # pragma: no cover - dependency readiness is exercised by service tests
    DNS = DNSQR = Ether = ICMP = IP = IPv6 = PcapWriter = PcapNgWriter = Raw = TCP = UDP = None
    _PARSER_ERROR = f"{type(exc).__name__}: {exc}"
else:
    _PARSER_ERROR = None


def _tls_client_hello() -> bytes:
    def extension(identifier: int, value: bytes = b"") -> bytes:
        return struct.pack("!HH", identifier, len(value)) + value

    host = b"pipeline-benchmark.example.test"
    sni_name = b"\x00" + struct.pack("!H", len(host)) + host
    sni_value = struct.pack("!H", len(sni_name)) + sni_name
    groups = struct.pack("!HH", 0x001D, 0x0017)
    group_value = struct.pack("!H", len(groups)) + groups
    extensions = b"".join((
        extension(0, sni_value), extension(10, group_value), extension(11, b"\x01\x00"),
        extension(13, b"\x00\x04\x04\x03\x08\x04"), extension(16, b"\x00\x03\x02h2"),
        extension(43, b"\x04\x03\x04\x03\x03"),
    ))
    ciphers = b"\x13\x01\x13\x02"
    body = (b"\x03\x03" + bytes(range(32)) + b"\x00" + struct.pack("!H", len(ciphers))
            + ciphers + b"\x01\x00" + struct.pack("!H", len(extensions)) + extensions)
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _network_host(network: Any, index: int) -> str:
    count = int(network.num_addresses)
    if count <= 2:
        return str(network.network_address)
    usable = count - 2 if network.version == 4 else count - 1
    return str(network.network_address + 1 + (index % max(1, usable)))


def _endpoints(profile: SyntheticWorkloadPayload, index: int, networks: tuple[Any, ...]) -> tuple[str, str]:
    source_index = index % profile.source_count
    destination_index = (index // profile.source_count) % profile.destination_count
    external_src = f"198.51.100.{1 + source_index % 250}"
    external_dst = f"203.0.113.{1 + destination_index % 250}"
    if profile.direction_mode == "EXTERNAL":
        return external_src, external_dst
    if not networks:
        raise ValueError("A protected direction workload requires valid configured protected CIDRs.")
    network = networks[index % len(networks)]
    protected_src = _network_host(network, source_index)
    protected_dst = _network_host(network, destination_index)
    if network.version == 6:
        external_src = f"2001:db8::{1 + source_index % 250:x}"
        external_dst = f"2001:db8::{1 + destination_index % 250:x}"
    if profile.direction_mode == "PROTECTED_TO_EXTERNAL":
        return protected_src, external_dst
    if profile.direction_mode == "EXTERNAL_TO_PROTECTED":
        return external_src, protected_dst
    return protected_src, protected_dst


def write_synthetic_capture(
    profile: SyntheticWorkloadPayload,
    destination: Path,
    *,
    protected_networks: tuple[Any, ...] = (),
    max_capture_bytes: int | None = None,
) -> dict[str, Any]:
    """Write actual PCAP or PCAPNG packet records without opening a socket."""
    if _PARSER_ERROR:
        raise RuntimeError(f"Scapy packet writer unavailable: {_PARSER_ERROR}")
    rng = random.Random(profile.random_seed)
    protocols = list(profile.protocol_weights)
    protocol_weights = [profile.protocol_weights[item] for item in protocols]
    applications = list(profile.application_weights)
    application_weights = [profile.application_weights[item] for item in applications]
    packet_count = profile.flow_count * profile.packets_per_flow
    base_timestamp = 1_700_000_000.0
    interval = profile.packet_interval_microseconds / 1_000_000
    byte_count = 0
    tls_hello = _tls_client_hello()
    protocol_distribution: dict[str, int] = {}
    application_distribution: dict[str, int] = {}
    # Keep application/protocol identity stable for all packets in one requested
    # flow. Choosing these independently per packet would silently turn a single
    # requested flow into multiple 5-tuples in Feature 2.
    flow_protocols = [rng.choices(protocols, weights=protocol_weights, k=1)[0]
                      for _ in range(profile.flow_count)]
    flow_applications = [rng.choices(applications, weights=application_weights, k=1)[0]
                         for _ in range(profile.flow_count)]

    destination.parent.mkdir(parents=True, exist_ok=True)
    writer = PcapNgWriter(str(destination)) if profile.capture_format == "PCAPNG" else PcapWriter(str(destination))
    try:
        for packet_index in range(packet_count):
            flow_index = packet_index // profile.packets_per_flow
            source_ip, destination_ip = _endpoints(profile, flow_index, protected_networks)
            protocol = flow_protocols[flow_index]
            application = flow_applications[flow_index]
            wire_protocol = "UDP" if application in {"DNS", "QUIC"} else "TCP" if application == "TLS" else protocol
            protocol_distribution[wire_protocol] = protocol_distribution.get(wire_protocol, 0) + 1
            application_distribution[application] = application_distribution.get(application, 0) + 1
            source_port = 20_000 + flow_index % 40_000
            destination_port = 443 if application in {"TLS", "QUIC"} else 53 if application == "DNS" else 80 + flow_index % 128
            is_ipv6 = ":" in source_ip or ":" in destination_ip
            ip_layer = IPv6(src=source_ip, dst=destination_ip) if is_ipv6 else IP(src=source_ip, dst=destination_ip)

            if application == "DNS":
                label = f"q{profile.random_seed:x}{flow_index:x}{packet_index:x}.example.test"
                transport = UDP(sport=source_port, dport=53)
                payload = DNS(rd=1, qd=DNSQR(qname=label, qtype="A"))
            elif application == "TLS":
                relative_sequence = packet_index % profile.packets_per_flow
                transport = TCP(sport=source_port, dport=443, seq=relative_sequence * len(tls_hello), flags="PA")
                payload = Raw(load=tls_hello)
            elif application == "QUIC":
                transport = UDP(sport=source_port, dport=443)
                payload = Raw(load=bytes.fromhex("c00000000102010203040506"))
            elif protocol == "TCP":
                transport = TCP(sport=source_port, dport=destination_port, flags="S")
                payload = Raw(load=b"SYN benchmark metadata")
            elif protocol == "UDP":
                transport = UDP(sport=source_port, dport=destination_port)
                payload = Raw(load=b"UDP benchmark metadata")
            elif protocol == "ICMP":
                transport = ICMP()
                payload = Raw(load=b"ICMP benchmark metadata")
            else:
                ip_layer.proto = 99
                transport = Raw(load=b"OTHER benchmark metadata")
                payload = b""

            packet = Ether() / ip_layer / transport / payload
            desired_size = rng.randint(profile.packet_size_min_bytes, profile.packet_size_max_bytes)
            if len(packet) < desired_size:
                packet = packet / Raw(load=b"\x00" * (desired_size - len(packet)))
            packet.time = base_timestamp + packet_index * interval
            byte_count += len(packet)
            writer.write(packet)
    finally:
        writer.close()
    file_size = destination.stat().st_size
    if max_capture_bytes is not None and file_size > max_capture_bytes:
        destination.unlink(missing_ok=True)
        raise ValueError(f"Generated capture exceeds the configured upload bound ({file_size} > {max_capture_bytes} bytes).")
    return {
        "capture_format": profile.capture_format,
        "packet_count": packet_count,
        "byte_count": byte_count,
        "capture_duration_seconds": max(0.0, (packet_count - 1) * interval),
        "file_size_bytes": file_size,
        "network_access": "NONE",
        "packet_transmission": "NONE",
        "source_count_requested": profile.source_count,
        "destination_count_requested": profile.destination_count,
        "flow_count_generated": profile.flow_count,
        "application_weights": dict(profile.application_weights),
        "application_distribution": application_distribution,
        "protocol_weights": dict(profile.protocol_weights),
        "protocol_distribution": protocol_distribution,
        "packet_interval_microseconds": profile.packet_interval_microseconds,
        "provenance": "SYNTHETIC_BENCHMARK",
    }
