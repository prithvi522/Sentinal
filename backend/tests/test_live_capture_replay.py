from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import socket
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, TCP, wrpcap
from scapy.utils import PcapNgWriter
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import unidirectional as unidirectional_endpoint
from app.core.config import settings
from app.db.session import Base, get_db
from app.models.user import User
from app.services.unidirectional import (
    ai_ml_engine, botnet_detection, ddos_detection, dns_detection,
    encrypted_traffic, engine as traffic_engine_module, exfiltration_detection,
    ingestion, recon_detection,
)
from app.services.realtime.manager import LiveCaptureManager
from app.services.unidirectional.engine import PassiveTrafficEngine
from app.services.unidirectional.replay import PcapReplayManager


def _write_pcap(path, count=3, interval=0.1):
    base_time = 1_700_000_000.0
    packets = []
    for index in range(count):
        packet = (
            Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55")
            / IP(src="192.0.2.10", dst="198.51.100.20")
            / TCP(sport=41000, dport=443, flags="A")
        )
        packet.time = base_time + index * interval
        packets.append(packet)
    wrpcap(str(path), packets)
    return packets


def test_empty_capture_allowlist_never_selects_interfaces(monkeypatch):
    monkeypatch.setattr(settings, "unidirectional_allowed_interfaces", "")
    result = LiveCaptureManager.interfaces()
    assert result["interfaces"] == []
    assert result["approved_interfaces"] == []
    assert result["allowlist_configured"] is False
    assert result["configuration_reason"]
    assert "provider" in result
    assert "permission_status" in result


def test_capture_start_reports_unavailable_provider_without_opening_interface(monkeypatch):
    manager = LiveCaptureManager()
    monkeypatch.setattr(
        LiveCaptureManager,
        "capture_provider_status",
        staticmethod(lambda _permission_status="unverified": {
            "available": False, "provider": "unavailable", "reason": "Npcap not present",
        }),
    )
    result = asyncio.run(manager.start("unapproved0"))
    assert result["status"] == "UNAVAILABLE"
    assert result["error"] == "Npcap not present"
    assert result["metrics"]["packets_captured"] == 0


def test_engine_does_not_create_workers_until_explicit_action():
    engine = PassiveTrafficEngine()
    assert engine.worker_tasks == []
    assert engine.overview()["pipeline"]["workers"] == 0


def test_pcap_replay_streams_observed_packets_and_preserves_capture_time(tmp_path, monkeypatch):
    capture_path = tmp_path / "incremental.pcap"
    packets = _write_pcap(capture_path)

    async def run():
        engine = PassiveTrafficEngine()
        engine.persist_flow = lambda _flow: None
        engine.persist = lambda _alert: None
        manager = PcapReplayManager(engine)
        await engine.start_workers("pcap_replay")
        await manager.start(
            capture_path,
            file_name=capture_path.name,
            file_sha256=hashlib.sha256(capture_path.read_bytes()).hexdigest(),
            speed=0,
            owns_file=False,
        )
        task = manager.task
        assert task is not None
        await asyncio.wait_for(task, timeout=5)
        result = manager.overview()
        assert result["state"] == "COMPLETED"
        assert result["label"] == "PCAP REPLAY — NOT LIVE SENSOR"
        assert result["metrics"]["packets_processed"] == len(packets)
        assert result["metrics"]["bytes_processed"] == sum(len(packet) for packet in packets)
        assert result["metrics"]["feature_windows_completed"] == 1
        assert result["metrics"]["flow_records_submitted"] == 1
        assert result["metrics"]["queue_drops_total"] == 0
        assert result["last_packet_timestamp"] == "2023-11-14T22:13:20.200000+00:00"
        assert engine.source_metrics["pcap_replay"]["flows_processed"] == 1
        assert engine.source_metrics["live_sensor"]["flows_processed"] == 0
        assert engine.flows[0]["source_kind"] == "sih_replay"
        assert engine.flows[0]["timestamp"] == result["last_packet_timestamp"]
        assert engine.worker_tasks == []
        await engine.shutdown()

    asyncio.run(run())


@pytest.mark.parametrize("speed", [1, 5, 10])
def test_pcap_replay_speed_scales_capture_timestamp_delays(tmp_path, monkeypatch, speed):
    capture_path = tmp_path / f"speed-{speed}.pcap"
    _write_pcap(capture_path, count=3, interval=0.1)

    async def run():
        engine = PassiveTrafficEngine()
        engine.persist_flow = lambda _flow: None
        engine.persist = lambda _alert: None
        manager = PcapReplayManager(engine)
        observed_delays = []

        async def record_delay(delay):
            observed_delays.append(delay)

        monkeypatch.setattr(manager, "_wait_for_replay_delay", record_delay)
        await engine.start_workers("pcap_replay")
        await manager.start(
            capture_path,
            file_name=capture_path.name,
            file_sha256=hashlib.sha256(capture_path.read_bytes()).hexdigest(),
            speed=speed,
            owns_file=False,
        )
        task = manager.task
        assert task is not None
        await asyncio.wait_for(task, timeout=5)
        assert manager.overview()["state"] == "COMPLETED"
        assert observed_delays == pytest.approx([0.1 / speed, 0.1 / speed], abs=1e-6)
        await engine.shutdown()

    asyncio.run(run())


def test_offline_replay_never_opens_or_sends_network_connections(tmp_path, monkeypatch):
    capture_path = tmp_path / "offline-boundary.pcap"
    _write_pcap(capture_path, count=2)

    async def run():
        engine = PassiveTrafficEngine()
        engine.persist_flow = lambda _flow: None
        engine.persist = lambda _alert: None
        manager = PcapReplayManager(engine)

        originals = {name: getattr(socket.socket, name) for name in ("connect", "connect_ex", "send", "sendall", "sendto")}

        def is_loopback(address):
            host = address[0] if isinstance(address, tuple) else address
            try:
                return ipaddress.ip_address(host).is_loopback
            except (TypeError, ValueError):
                return False

        def reject_external_connect(sock, address):
            if not is_loopback(address):
                raise AssertionError("Offline PCAP replay attempted an external socket connection")
            return originals["connect"](sock, address)

        def reject_external_connect_ex(sock, address):
            if not is_loopback(address):
                raise AssertionError("Offline PCAP replay attempted an external socket connection")
            return originals["connect_ex"](sock, address)

        def reject_external_send(sock, *args, **kwargs):
            try:
                peer = sock.getpeername()
            except OSError as exc:
                raise AssertionError("Offline PCAP replay attempted to send on an unconnected socket") from exc
            if not is_loopback(peer):
                raise AssertionError("Offline PCAP replay attempted to send to an external socket")
            return originals["send"](sock, *args, **kwargs)

        def reject_external_sendall(sock, *args, **kwargs):
            try:
                peer = sock.getpeername()
            except OSError as exc:
                raise AssertionError("Offline PCAP replay attempted to send on an unconnected socket") from exc
            if not is_loopback(peer):
                raise AssertionError("Offline PCAP replay attempted to send to an external socket")
            return originals["sendall"](sock, *args, **kwargs)

        def reject_external_sendto(sock, data, address, *args, **kwargs):
            if not is_loopback(address):
                raise AssertionError("Offline PCAP replay attempted to send to an external socket")
            return originals["sendto"](sock, data, address, *args, **kwargs)

        monkeypatch.setattr(socket.socket, "connect", reject_external_connect)
        monkeypatch.setattr(socket.socket, "connect_ex", reject_external_connect_ex)
        monkeypatch.setattr(socket.socket, "send", reject_external_send)
        monkeypatch.setattr(socket.socket, "sendall", reject_external_sendall)
        monkeypatch.setattr(socket.socket, "sendto", reject_external_sendto)

        await engine.start_workers("pcap_replay")
        await manager.start(
            capture_path,
            file_name=capture_path.name,
            file_sha256=hashlib.sha256(capture_path.read_bytes()).hexdigest(),
            speed=0,
            owns_file=False,
        )
        task = manager.task
        assert task is not None
        await asyncio.wait_for(task, timeout=5)
        assert manager.overview()["state"] == "COMPLETED"
        assert manager.overview()["metrics"]["packets_processed"] == 2
        await engine.shutdown()

    asyncio.run(run())


def test_pcapng_replay_reads_real_capture_records(tmp_path):
    capture_path = tmp_path / "incremental.pcapng"
    packets = _write_pcap(tmp_path / "source.pcap", count=2)
    writer = PcapNgWriter(str(capture_path))
    for packet in packets:
        writer.write(packet)
    writer.close()

    async def run():
        engine = PassiveTrafficEngine()
        engine.persist_flow = lambda _flow: None
        engine.persist = lambda _alert: None
        manager = PcapReplayManager(engine)
        await engine.start_workers("pcap_replay")
        await manager.start(
            capture_path,
            file_name=capture_path.name,
            file_sha256=hashlib.sha256(capture_path.read_bytes()).hexdigest(),
            speed=0,
            owns_file=False,
        )
        task = manager.task
        assert task is not None
        await asyncio.wait_for(task, timeout=5)
        result = manager.overview()
        assert result["state"] == "COMPLETED"
        assert result["file_name"].endswith(".pcapng")
        assert result["metrics"]["packets_processed"] == len(packets)
        assert result["metrics"]["flow_records_submitted"] == 1
        assert engine.flows[0]["source_kind"] == "sih_replay"
        await engine.shutdown()

    asyncio.run(run())


def test_pcap_replay_can_pause_resume_and_cancel(tmp_path):
    capture_path = tmp_path / "paced.pcap"
    _write_pcap(capture_path, count=20, interval=1.0)

    async def run():
        engine = PassiveTrafficEngine()
        engine.persist_flow = lambda _flow: None
        engine.persist = lambda _alert: None
        manager = PcapReplayManager(engine)
        await engine.start_workers("pcap_replay")
        await manager.start(
            capture_path,
            file_name=capture_path.name,
            file_sha256=hashlib.sha256(capture_path.read_bytes()).hexdigest(),
            speed=10,
            owns_file=False,
        )
        await asyncio.sleep(0.04)
        paused = await manager.pause()
        assert paused["state"] == "PAUSED"
        await asyncio.sleep(0.04)
        count_while_paused = manager.overview()["metrics"]["packets_processed"]
        await manager.resume()
        assert manager.overview()["state"] == "RUNNING"
        assert manager.overview()["metrics"]["packets_processed"] == count_while_paused
        await manager.cancel()
        assert manager.overview()["state"] == "CANCELLED"
        assert not manager.overview()["running"]
        await engine.shutdown()

    asyncio.run(run())


def test_authenticated_http_replay_endpoint_processes_uploaded_capture(tmp_path, monkeypatch):
    capture_path = tmp_path / "http-replay.pcap"
    packets = _write_pcap(capture_path)
    monkeypatch.setattr(ingestion, "CAPTURE_STORAGE_DIR", tmp_path / "server-files")
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'http-replay-test.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    for module in (
        ai_ml_engine, botnet_detection, ddos_detection, dns_detection,
        encrypted_traffic, exfiltration_detection, recon_detection, traffic_engine_module,
    ):
        monkeypatch.setattr(module, "SessionLocal", factory)
    Base.metadata.create_all(database_engine)
    monkeypatch.setattr(ingestion, "SessionLocal", factory)
    engine = PassiveTrafficEngine()
    engine.persist_flow = lambda _flow: None
    engine.persist = lambda _alert: None
    manager = PcapReplayManager(engine)
    monkeypatch.setattr(unidirectional_endpoint, "traffic_engine", engine)
    monkeypatch.setattr(unidirectional_endpoint, "pcap_replay", manager)

    app = FastAPI()
    app.include_router(unidirectional_endpoint.router, prefix="/api/v1/unidirectional")
    app.dependency_overrides[get_current_user] = lambda: User(
        id=1, email="analyst@example.test", full_name="Test Analyst", password_hash="not-used"
    )
    def get_test_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = get_test_db
    with TestClient(app) as client, capture_path.open("rb") as source:
        response = client.post(
            "/api/v1/unidirectional/replay/pcap/start",
            files={"file": (capture_path.name, source, "application/vnd.tcpdump.pcap")},
            data={"speed": "0"},
        )
        assert response.status_code == 202
        assert response.json()["source"] == "OFFLINE_PCAP_REPLAY"
        assert response.json()["label"] == "PCAP REPLAY — NOT LIVE SENSOR"

        deadline = time.monotonic() + 5
        status = None
        while time.monotonic() < deadline:
            status_response = client.get("/api/v1/unidirectional/replay/pcap/status")
            assert status_response.status_code == 200
            status = status_response.json()
            if status["state"] not in {"STARTING", "RUNNING", "PAUSED"}:
                break
            time.sleep(0.01)

        assert status["state"] == "COMPLETED"
        assert status["metrics"]["packets_processed"] == len(packets)
        assert status["metrics"]["flow_records_submitted"] == 1
        assert status["metrics"]["queue_drops_total"] == 0
        assert status["live_sensor_metrics_separate"] is True
        assert not list((tmp_path / "server-files").glob("replay-*"))
    try:
        asyncio.run(engine.shutdown())
    finally:
        database_engine.dispose()
