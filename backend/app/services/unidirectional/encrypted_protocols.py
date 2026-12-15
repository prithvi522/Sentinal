"""Passive TLS ClientHello/ServerHello and QUIC invariant-header parsing.

Only TLS handshake messages that are already visible on the wire are parsed.
Encrypted TLS records and QUIC protected payloads are discarded without inspection.
No TLS keys, decryption, active probes, or network APIs are used here.
"""
from __future__ import annotations

import hashlib
from collections import OrderedDict
from typing import Any


PARSER_VERSION = "sih26145-encrypted-metadata-1.0.0"
MAX_TLS_STREAMS = 10_000
MAX_TLS_BUFFER_BYTES = 65_535
MAX_PENDING_SEGMENTS = 32
MAX_QUIC_PACKET_BYTES = 65_535


def is_grease(value: int) -> bool:
    return (value & 0x0F0F) == 0x0A0A


def _u16(data: bytes, offset: int) -> int:
    if offset + 2 > len(data):
        raise ValueError("truncated 16-bit field")
    return int.from_bytes(data[offset:offset + 2], "big")


def _vector(data: bytes, offset: int, size: int) -> tuple[bytes, int]:
    if offset + size > len(data):
        raise ValueError("truncated TLS vector")
    return data[offset:offset + size], offset + size


def _parse_extensions(data: bytes, offset: int) -> tuple[list[tuple[int, bytes]], int]:
    if offset == len(data):
        return [], offset
    extension_length = _u16(data, offset)
    offset += 2
    raw, offset = _vector(data, offset, extension_length)
    if offset != len(data):
        raise ValueError("TLS extension block length does not match handshake length")
    extensions: list[tuple[int, bytes]] = []
    cursor = 0
    while cursor < len(raw):
        extension_type = _u16(raw, cursor)
        size = _u16(raw, cursor + 2)
        cursor += 4
        body, cursor = _vector(raw, cursor, size)
        extensions.append((extension_type, body))
    return extensions, offset


def _parse_client_hello(body: bytes, transport: str, *, ja3_enabled: bool = True,
                        ja4_enabled: bool = True) -> dict[str, Any]:
    offset = 0
    legacy_version = _u16(body, offset)
    offset += 2
    _, offset = _vector(body, offset, 32)  # Random is not retained.
    session_length = body[offset]
    offset += 1
    _, offset = _vector(body, offset, session_length)  # Session ID is not retained.
    cipher_length = _u16(body, offset)
    offset += 2
    if cipher_length % 2:
        raise ValueError("ClientHello cipher list has odd length")
    cipher_bytes, offset = _vector(body, offset, cipher_length)
    ciphers = [int.from_bytes(cipher_bytes[index:index + 2], "big") for index in range(0, len(cipher_bytes), 2)]
    compression_length = body[offset]
    offset += 1
    _, offset = _vector(body, offset, compression_length)
    extensions, _ = _parse_extensions(body, offset)
    extension_ids = [identifier for identifier, _ in extensions]
    extension_map: dict[int, list[bytes]] = {}
    for identifier, value in extensions:
        extension_map.setdefault(identifier, []).append(value)

    groups: list[int] = []
    for value in extension_map.get(10, [])[:1]:
        vector_length = _u16(value, 0)
        raw, end = _vector(value, 2, vector_length)
        if end != len(value) or vector_length % 2:
            raise ValueError("supported_groups extension length is invalid")
        groups = [int.from_bytes(raw[index:index + 2], "big") for index in range(0, len(raw), 2)]

    point_formats: list[int] = []
    for value in extension_map.get(11, [])[:1]:
        if not value:
            raise ValueError("ec_point_formats extension is empty")
        raw, end = _vector(value, 1, value[0])
        if end != len(value):
            raise ValueError("ec_point_formats extension length is invalid")
        point_formats = list(raw)

    signature_algorithms: list[int] = []
    for value in extension_map.get(13, [])[:1]:
        vector_length = _u16(value, 0)
        raw, end = _vector(value, 2, vector_length)
        if end != len(value) or vector_length % 2:
            raise ValueError("signature_algorithms extension length is invalid")
        signature_algorithms = [int.from_bytes(raw[index:index + 2], "big") for index in range(0, len(raw), 2)]

    alpn: list[str] = []
    for value in extension_map.get(16, [])[:1]:
        list_length = _u16(value, 0)
        raw, end = _vector(value, 2, list_length)
        if end != len(value):
            raise ValueError("ALPN extension length is invalid")
        cursor = 0
        while cursor < len(raw):
            size = raw[cursor]
            cursor += 1
            item, cursor = _vector(raw, cursor, size)
            alpn.append(item.decode("ascii", errors="replace")[:32])

    sni_values: list[str] = []
    for value in extension_map.get(0, [])[:1]:
        list_length = _u16(value, 0)
        raw, end = _vector(value, 2, list_length)
        if end != len(value):
            raise ValueError("SNI extension length is invalid")
        cursor = 0
        while cursor < len(raw):
            name_type = raw[cursor]
            name_length = _u16(raw, cursor + 1)
            cursor += 3
            name, cursor = _vector(raw, cursor, name_length)
            if name_type == 0:
                # TLS SNI wire names are ASCII (internationalized names use
                # their IDNA A-label form); never decode application content.
                sni_values.append(name.decode("ascii", errors="replace").lower()[:253])

    supported_versions: list[int] = []
    for value in extension_map.get(43, [])[:1]:
        if value:
            raw, end = _vector(value, 1, value[0])
            if end != len(value) or len(raw) % 2:
                raise ValueError("supported_versions extension length is invalid")
            supported_versions = [int.from_bytes(raw[index:index + 2], "big") for index in range(0, len(raw), 2)]
    version_candidates = [item for item in supported_versions if not is_grease(item)]
    negotiated_offer_version = max(version_candidates, default=legacy_version)

    filtered_ciphers = [item for item in ciphers if not is_grease(item)]
    filtered_extensions = [item for item in extension_ids if not is_grease(item)]
    filtered_groups = [item for item in groups if not is_grease(item)]
    ja3_string = ",".join((
        str(legacy_version),
        "-".join(map(str, filtered_ciphers)),
        "-".join(map(str, filtered_extensions)),
        "-".join(map(str, filtered_groups)),
        "-".join(map(str, point_formats)),
    ))
    ja3 = hashlib.md5(ja3_string.encode("ascii"), usedforsecurity=False).hexdigest() if ja3_enabled else None
    ja4 = (_ja4_client(transport, negotiated_offer_version, 0 in extension_ids, filtered_ciphers,
                       filtered_extensions, alpn, signature_algorithms) if ja4_enabled else None)
    ech = any(identifier in {0xFE0D, 0xFFCE} for identifier in extension_ids)
    return {
        "status": "AVAILABLE", "hello_type": "CLIENT_HELLO", "transport": transport,
        "legacy_version": legacy_version, "tls_version": _version_name(negotiated_offer_version),
        "supported_versions": version_candidates, "client_hello_present": True,
        "server_hello_present": False, "ja3": ja3, "ja3_canonical": ja3_string if ja3_enabled else None,
        "ja3_status": "AVAILABLE" if ja3_enabled else "DISABLED_BY_CONFIGURATION",
        "ja3s": None, "ja3s_status": "NOT_OBSERVED", "ja4": ja4,
        "ja4_status": "AVAILABLE" if ja4_enabled else "DISABLED_BY_CONFIGURATION",
        "ja4_reason": None if ja4_enabled else "JA4 calculation is disabled by administrator configuration.",
        "cipher_suites": filtered_ciphers, "cipher_suite_count": len(filtered_ciphers),
        "extension_ids": filtered_extensions, "supported_groups": filtered_groups,
        "ec_point_formats": point_formats, "signature_algorithms": signature_algorithms,
        "alpn": alpn, "sni": sni_values[0] if sni_values else None,
        "sni_status": "OBSERVED" if sni_values else "NOT_OBSERVED",
        "encrypted_client_hello_indicator": ech,
        "session_id_length": session_length, "session_id_present": session_length > 0,
        "handshake_message_length": len(body) + 4,
        "metadata_source": "visible ClientHello handshake fields; no payload decryption",
        "parser_version": PARSER_VERSION,
    }


def _parse_server_hello(body: bytes, *, ja3s_enabled: bool = True) -> dict[str, Any]:
    offset = 0
    legacy_version = _u16(body, offset)
    offset += 2
    _, offset = _vector(body, offset, 32)
    session_length = body[offset]
    offset += 1
    _, offset = _vector(body, offset, session_length)
    cipher_suite = _u16(body, offset)
    offset += 2
    compression = body[offset]
    offset += 1
    extensions, _ = _parse_extensions(body, offset)
    extension_ids = [identifier for identifier, _ in extensions]
    filtered = [identifier for identifier in extension_ids if not is_grease(identifier)]
    selected_version = legacy_version
    for identifier, value in extensions:
        if identifier == 43 and len(value) == 2:
            selected_version = int.from_bytes(value, "big")
            break
    canonical = f"{legacy_version},{cipher_suite},{'-'.join(map(str, filtered))}"
    return {
        "status": "AVAILABLE", "hello_type": "SERVER_HELLO", "tls_version": _version_name(selected_version),
        "legacy_version": legacy_version, "selected_cipher_suite": cipher_suite,
        "extension_ids": filtered,
        "ja3s": hashlib.md5(canonical.encode("ascii"), usedforsecurity=False).hexdigest() if ja3s_enabled else None,
        "ja3s_canonical": canonical if ja3s_enabled else None,
        "ja3s_status": "AVAILABLE" if ja3s_enabled else "DISABLED_BY_CONFIGURATION",
        "server_hello_present": True, "client_hello_present": False,
        "session_id_length": session_length, "session_id_present": session_length > 0,
        "compression_method": compression,
        "handshake_message_length": len(body) + 4, "parser_version": PARSER_VERSION,
    }


def _version_name(value: int) -> str:
    return {0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
            0x0303: "TLS 1.2", 0x0304: "TLS 1.3"}.get(value, f"0x{value:04x}")


def _ja4_client(transport: str, version: int, sni_present: bool, ciphers: list[int],
                extensions: list[int], alpn: list[str], signatures: list[int]) -> str:
    version_label = {0x0300: "s3", 0x0301: "10", 0x0302: "11", 0x0303: "12", 0x0304: "13"}.get(version, "00")
    transport_label = "q" if transport == "QUIC" else "t"
    alpn_value = "00"
    if alpn and alpn[0]:
        raw = alpn[0].encode("ascii", errors="replace")
        first = chr(raw[0]).lower() if chr(raw[0]).isalnum() and raw[0] < 128 else f"{raw[0]:02x}"[0]
        last = chr(raw[-1]).lower() if chr(raw[-1]).isalnum() and raw[-1] < 128 else f"{raw[-1]:02x}"[-1]
        alpn_value = first + last
    cipher_list = ",".join(f"{item:04x}" for item in sorted(ciphers))
    cipher_hash = hashlib.sha256(cipher_list.encode("ascii")).hexdigest()[:12] if cipher_list else "000000000000"
    extension_list = ",".join(f"{item:04x}" for item in sorted(item for item in extensions if item not in {0, 16}))
    signature_list = ",".join(f"{item:04x}" for item in signatures if not is_grease(item))
    extension_source = extension_list + ("_" + signature_list if signature_list else "")
    extension_hash = hashlib.sha256(extension_source.encode("ascii")).hexdigest()[:12] if extension_list else "000000000000"
    return f"{transport_label}{version_label}{'d' if sni_present else 'i'}{min(len(ciphers), 99):02d}{min(len(extensions), 99):02d}{alpn_value}_{cipher_hash}_{extension_hash}"


class PassiveEncryptedPacketParser:
    """Bounded unidirectional TCP sequence reassembly and visible header parser."""

    def __init__(self, *, max_streams: int = MAX_TLS_STREAMS, max_buffer_bytes: int = MAX_TLS_BUFFER_BYTES):
        self.max_streams = max(1, min(int(max_streams), MAX_TLS_STREAMS))
        self.max_buffer_bytes = max(4096, min(int(max_buffer_bytes), MAX_TLS_BUFFER_BYTES))
        self._streams: OrderedDict[str, dict[str, Any]] = OrderedDict()

    @staticmethod
    def grease(value: int) -> bool:
        return is_grease(value)

    @staticmethod
    def packet_segment(packet: Any) -> dict[str, Any] | None:
        try:
            from scapy.layers.inet import TCP, UDP
            if packet.haslayer(TCP):
                layer = packet[TCP]
                if not {int(layer.sport), int(layer.dport)}.intersection({443, 853, 8443}):
                    return None
                payload = bytes(layer.payload)
                return {"transport": "TCP", "sequence": int(layer.seq), "flags": int(layer.flags), "payload": payload}
            if packet.haslayer(UDP):
                layer = packet[UDP]
                if 443 not in {int(layer.sport), int(layer.dport)}:
                    return None
                return {"transport": "UDP", "payload": bytes(layer.payload)}
        except Exception:
            return None
        return None

    def inspect(self, packet: dict[str, Any], *, tls_enabled: bool = True, quic_enabled: bool = True,
                ja3_enabled: bool = True, ja3s_enabled: bool = True,
                ja4_enabled: bool = True) -> dict[str, Any]:
        segment = packet.get("_encrypted_transport_segment")
        transport = str(packet.get("transport_protocol") or packet.get("protocol") or "").upper()
        source_port = int(packet.get("source_port") or 0)
        destination_port = int(packet.get("destination_port") or 0)
        packet_size = int(packet.get("packet_size_bytes") or packet.get("size") or 0)
        tls_candidate = transport == "TCP" and bool({443, 853, 8443}.intersection({source_port, destination_port}))
        quic_candidate = transport == "UDP" and 443 in {source_port, destination_port}
        if tls_candidate and not tls_enabled:
            return {"classification": "UNKNOWN", "status": "TLS_DISABLED_BY_CONFIGURATION", "packet_size_bytes": packet_size}
        if quic_candidate and not quic_enabled:
            return {"classification": "UNKNOWN", "status": "QUIC_DISABLED_BY_CONFIGURATION", "packet_size_bytes": packet_size}
        if not isinstance(segment, dict):
            if quic_candidate:
                return {"classification": "QUIC_CANDIDATE", "status": "QUIC_METADATA_UNAVAILABLE",
                        "reason": "Transport payload was not supplied to the metadata parser.", "packet_size_bytes": packet_size}
            if tls_candidate:
                return {"classification": "TLS_CANDIDATE", "status": "TLS_METADATA_NOT_OBSERVED",
                        "reason": "No visible TLS record or handshake metadata was retained.", "packet_size_bytes": packet_size}
            return {"classification": "UNKNOWN", "status": "NOT_ENCRYPTED_CANDIDATE", "packet_size_bytes": packet_size}
        data = segment.get("payload")
        if not isinstance(data, (bytes, bytearray)):
            return {"classification": "UNKNOWN", "status": "INSUFFICIENT_DATA", "reason": "Transport payload bytes are unavailable."}
        data = bytes(data)
        if segment.get("transport") == "UDP" and quic_candidate:
            return parse_quic_header(data, packet_size=packet_size)
        if segment.get("transport") == "TCP" and tls_candidate:
            flow_id = str(packet.get("flow_id") or "|".join((
                str(packet.get("source_ip")), str(packet.get("destination_ip")),
                str(source_port), str(destination_port), "TCP",
            )))
            parsed = self._feed_tcp(flow_id, segment.get("sequence"), data,
                                    ja3_enabled=ja3_enabled, ja3s_enabled=ja3s_enabled,
                                    ja4_enabled=ja4_enabled)
            if parsed:
                # A TCP segment may carry handshake and encrypted records
                # together. Retain the visible handshake evidence when present.
                output = next((item for item in reversed(parsed) if item.get("hello_type")), parsed[-1])
                output.update({"classification": "TLS", "packet_size_bytes": packet_size,
                               "timestamp": packet.get("timestamp"), "flow_id": packet.get("flow_id")})
                return output
            if len(data) < 5 and data and data[0] in {20, 21, 22, 23, 24}:
                status = "TRUNCATED_RECORD"
                reason = "TLS record header was truncated in the observed packet."
            elif data and data[0] == 22:
                status = "INCOMPLETE_HANDSHAKE"
                reason = "Visible TLS handshake record is incomplete in the observed TCP segments."
            else:
                status = "ENCRYPTED_CONTENT_UNAVAILABLE" if data and data[0] == 23 else "TLS_METADATA_NOT_OBSERVED"
                reason = "TLS application records are encrypted and are not inspected." if status == "ENCRYPTED_CONTENT_UNAVAILABLE" else "No complete visible TLS ClientHello or ServerHello was observed."
            record_types = {20: "CHANGE_CIPHER_SPEC", 21: "ALERT", 22: "HANDSHAKE", 23: "APPLICATION_DATA", 24: "HEARTBEAT"}
            record_metadata = {}
            if data and data[0] in record_types:
                record_metadata = {
                    "tls_record_type": data[0], "tls_record_type_name": record_types[data[0]],
                    "tls_record_version": f"0x{int.from_bytes(data[1:3], 'big'):04x}" if len(data) >= 3 else None,
                    "tls_record_length_bytes": int.from_bytes(data[3:5], 'big') if len(data) >= 5 else None,
                }
            return {"classification": "TLS_CANDIDATE", "status": status, "reason": reason,
                    **record_metadata,
                    "packet_size_bytes": packet_size, "flow_id": packet.get("flow_id"),
                    "timestamp": packet.get("timestamp"), "payload_decryption": "DISABLED",
                    "ja3_status": "UNAVAILABLE", "ja3s_status": "NOT_OBSERVED",
                    "ja4_status": "UNAVAILABLE", "ja4_reason": reason, "parser_version": PARSER_VERSION}
        return {"classification": "UNKNOWN", "status": "NOT_ENCRYPTED_CANDIDATE", "packet_size_bytes": packet_size}

    def _feed_tcp(self, flow_id: str, sequence: Any, payload: bytes, *, ja3_enabled: bool,
                  ja3s_enabled: bool, ja4_enabled: bool) -> list[dict[str, Any]]:
        if not payload:
            return []
        if sequence is None:
            return []
        seq = int(sequence) & 0xFFFFFFFF
        state = self._streams.get(flow_id)
        if state is None:
            if len(self._streams) >= self.max_streams:
                self._streams.popitem(last=False)
            state = {"base_seq": seq, "next_seq": seq, "buffer": bytearray(),
                     "pending": {}, "handshakes": bytearray()}
            self._streams[flow_id] = state
        self._streams.move_to_end(flow_id)
        base = state["base_seq"]
        next_seq = state["next_seq"]
        if seq < base and base - seq < self.max_buffer_bytes:
            prefix_end = min(len(payload), base - seq)
            state["buffer"][:0] = payload[:prefix_end]
            state["base_seq"] = seq
        if seq < next_seq:
            overlap = next_seq - seq
            if overlap >= len(payload):
                return self._parse_stream(state, ja3_enabled=ja3_enabled,
                                          ja3s_enabled=ja3s_enabled, ja4_enabled=ja4_enabled)
            payload = payload[overlap:]
            seq = next_seq
        if seq > next_seq:
            pending = state["pending"]
            if len(pending) < MAX_PENDING_SEGMENTS and sum(map(len, pending.values())) + len(payload) <= self.max_buffer_bytes:
                pending.setdefault(seq, payload)
            return self._parse_stream(state, ja3_enabled=ja3_enabled,
                                      ja3s_enabled=ja3s_enabled, ja4_enabled=ja4_enabled)
        state["buffer"].extend(payload)
        state["next_seq"] = (seq + len(payload)) & 0xFFFFFFFF
        pending = state["pending"]
        while state["next_seq"] in pending:
            following = pending.pop(state["next_seq"])
            state["buffer"].extend(following)
            state["next_seq"] = (state["next_seq"] + len(following)) & 0xFFFFFFFF
        if len(state["buffer"]) > self.max_buffer_bytes:
            state["buffer"].clear()
            state["handshakes"].clear()
            state["pending"].clear()
            return []
        return self._parse_stream(state, ja3_enabled=ja3_enabled,
                                  ja3s_enabled=ja3s_enabled, ja4_enabled=ja4_enabled)

    @staticmethod
    def _parse_stream(state: dict[str, Any], *, ja3_enabled: bool = True, ja3s_enabled: bool = True,
                      ja4_enabled: bool = True) -> list[dict[str, Any]]:
        buffer = state["buffer"]
        handshakes = state["handshakes"]
        output: list[dict[str, Any]] = []
        while len(buffer) >= 5:
            content_type = buffer[0]
            major = buffer[1]
            if content_type not in {20, 21, 22, 23, 24} or major != 3:
                del buffer[0]
                state["base_seq"] = (state["base_seq"] + 1) & 0xFFFFFFFF
                continue
            record_length = int.from_bytes(buffer[3:5], "big")
            if record_length > 18_432:
                del buffer[0]
                state["base_seq"] = (state["base_seq"] + 1) & 0xFFFFFFFF
                continue
            if len(buffer) < 5 + record_length:
                break
            record_version = f"0x{int.from_bytes(buffer[1:3], 'big'):04x}"
            record = bytes(buffer[5:5 + record_length])
            del buffer[:5 + record_length]
            state["base_seq"] = (state["base_seq"] + 5 + record_length) & 0xFFFFFFFF
            record_metadata = {"tls_record_type": content_type,
                               "tls_record_type_name": {20: "CHANGE_CIPHER_SPEC", 21: "ALERT", 22: "HANDSHAKE",
                                                        23: "APPLICATION_DATA", 24: "HEARTBEAT"}.get(content_type, "UNKNOWN"),
                               "tls_record_version": record_version,
                               "tls_record_length_bytes": record_length}
            if content_type != 22:
                # Encrypted application records (type 23) are intentionally ignored.
                if content_type == 23:
                    output.append({"classification": "TLS_CANDIDATE", "status": "ENCRYPTED_CONTENT_UNAVAILABLE",
                                   **record_metadata, "reason": "TLS application bytes remain encrypted and are not inspected.",
                                   "payload_decryption": "DISABLED", "parser_version": PARSER_VERSION})
                continue
            handshakes.extend(record)
            while len(handshakes) >= 4:
                message_type = handshakes[0]
                message_length = int.from_bytes(handshakes[1:4], "big")
                if message_length > 65_535:
                    handshakes.clear()
                    break
                if len(handshakes) < message_length + 4:
                    break
                body = bytes(handshakes[4:4 + message_length])
                del handshakes[:4 + message_length]
                try:
                    if message_type == 1:
                        parsed = _parse_client_hello(body, "TLS", ja3_enabled=ja3_enabled, ja4_enabled=ja4_enabled)
                    elif message_type == 2:
                        parsed = _parse_server_hello(body, ja3s_enabled=ja3s_enabled)
                    else:
                        continue
                    parsed.update(record_metadata)
                    output.append(parsed)
                except (IndexError, ValueError, UnicodeError):
                    output.append({"classification": "TLS_CANDIDATE", "status": "UNSUPPORTED_TLS_STRUCTURE",
                                   "reason": "TLS handshake lengths or extension structure are invalid/incomplete.",
                                   "payload_decryption": "DISABLED", "parser_version": PARSER_VERSION})
        return output


def parse_quic_header(data: bytes, *, packet_size: int | None = None) -> dict[str, Any]:
    """Parse only invariant QUIC long-header fields; never unprotect/decrypt payloads."""
    size = int(packet_size if packet_size is not None else len(data))
    if len(data) < 1:
        return {"classification": "QUIC_CANDIDATE", "status": "TRUNCATED_PACKET", "packet_size_bytes": size,
                "payload_decryption": "DISABLED"}
    first = data[0]
    long_header = bool(first & 0x80)
    fixed_bit = bool(first & 0x40)
    if not long_header:
        return {"classification": "QUIC", "status": "SHORT_HEADER_METADATA_LIMITED", "header_form": "SHORT",
                "fixed_bit_observed": fixed_bit, "quic_version": None,
                "destination_connection_id_length": None, "source_connection_id_length": None,
                "spin_bit": "UNAVAILABLE_HEADER_PROTECTED", "packet_size_bytes": size,
                "encrypted_payload": "UNAVAILABLE_NOT_DECRYPTED", "payload_decryption": "DISABLED",
                "parser_version": PARSER_VERSION}
    if len(data) < 7:
        return {"classification": "QUIC_CANDIDATE", "status": "TRUNCATED_PACKET", "header_form": "LONG",
                "packet_size_bytes": size, "payload_decryption": "DISABLED", "parser_version": PARSER_VERSION}
    version = int.from_bytes(data[1:5], "big")
    offset = 5
    dcid_length = data[offset]
    offset += 1
    if dcid_length > 20 or offset + dcid_length + 1 > len(data):
        return {"classification": "QUIC_CANDIDATE", "status": "TRUNCATED_PACKET", "header_form": "LONG",
                "quic_version": f"0x{version:08x}", "packet_size_bytes": size,
                "payload_decryption": "DISABLED", "parser_version": PARSER_VERSION}
    offset += dcid_length
    scid_length = data[offset]
    offset += 1
    if scid_length > 20 or offset + scid_length > len(data):
        return {"classification": "QUIC_CANDIDATE", "status": "TRUNCATED_PACKET", "header_form": "LONG",
                "quic_version": f"0x{version:08x}", "destination_connection_id_length": dcid_length,
                "packet_size_bytes": size, "payload_decryption": "DISABLED", "parser_version": PARSER_VERSION}
    offset += scid_length
    if version == 0:
        status, packet_type = "VERSION_NEGOTIATION", "VERSION_NEGOTIATION"
        versions = [f"0x{int.from_bytes(data[index:index + 4], 'big'):08x}" for index in range(offset, len(data) - 3, 4)]
    elif version == 0x00000001:
        status = "AVAILABLE"
        packet_type = {0: "INITIAL", 1: "0RTT", 2: "HANDSHAKE", 3: "RETRY"}[(first >> 4) & 3]
        versions = []
    elif version == 0x6B3343CF:
        status = "AVAILABLE"
        packet_type = {0: "RETRY", 1: "INITIAL", 2: "0RTT", 3: "HANDSHAKE"}[(first >> 4) & 3]
        versions = []
    else:
        status, packet_type, versions = "UNSUPPORTED_QUIC_VERSION", None, []
    return {"classification": "QUIC", "status": status, "header_form": "LONG",
            "fixed_bit_observed": fixed_bit, "quic_version": f"0x{version:08x}",
            "packet_type": packet_type, "supported_versions_observed": versions,
            "destination_connection_id_length": dcid_length, "source_connection_id_length": scid_length,
            "header_length_bytes": offset, "packet_size_bytes": size,
            "encrypted_payload": "UNAVAILABLE_NOT_DECRYPTED", "payload_decryption": "DISABLED",
            "spin_bit": "NOT_AVAILABLE_ON_LONG_HEADER", "parser_version": PARSER_VERSION}
