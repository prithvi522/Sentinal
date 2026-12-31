from __future__ import annotations

import asyncio
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from scapy.all import DNS, DNSQR, IP, IPv6, Raw, TCP, UDP
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.api.deps import get_current_user
from app.api.v1.endpoints import dns_detection as dns_endpoint
from app.db.session import Base, get_db
from app.models.dns_detection import DnsDetectionAlert, DnsDetectionConfig
from app.models.user import User
from app.schemas.dns_detection import DnsDetectionConfiguration
from app.services.unidirectional import dns_detection as dns_service
from app.services.unidirectional.dns_detection import DnsDetectionEngine, character_ngrams, normalize_dns_name, shannon_entropy
from app.services.unidirectional.ingestion import _dns_packet_metadata, _dns_queries


def _configuration(**changes):
    payload = {
        "enabled": True,
        "dga_enabled": True,
        "tunnelling_enabled": True,
        "query_anomaly_enabled": False,
        "observation_windows_seconds": [60],
        "minimum_dns_queries": 2,
        "ngram_sizes": [2, 3],
        "dga_entropy_threshold": 0.0,
        "dga_digit_ratio_threshold": 0.0,
        "dga_maximum_vowel_ratio": 1.0,
        "dga_rare_ngram_ratio_threshold": 0.0,
        "dga_minimum_label_length": 1,
        "dga_minimum_indicators": 1,
        "dga_minimum_severity": "MEDIUM",
        "tunnelling_maximum_label_length": 1,
        "tunnelling_maximum_query_length": 1,
        "tunnelling_minimum_unique_subdomains": 2,
        "tunnelling_minimum_queries_per_second": 0.01,
        "tunnelling_label_entropy_threshold": 0.0,
        "tunnelling_txt_query_proportion_threshold": 0.0,
        "tunnelling_minimum_indicators": 1,
        "tunnelling_minimum_severity": "HIGH",
        "query_anomaly_minimum_malformed_packets": None,
        "query_anomaly_minimum_invalid_query_names": None,
        "query_anomaly_minimum_empty_questions": None,
        "query_anomaly_minimum_severity": None,
        "alert_cooldown_seconds": 5,
        "deduplication_scope": "source_domain_category",
        "metrics_publish_interval_packets": 2,
        "maximum_retained_observations": 100,
        "maximum_retained_alerts": 100,
    }
    payload.update(changes)
    return payload


@pytest.fixture
def dns_db(monkeypatch):
    database_engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, expire_on_commit=False, bind=database_engine)
    monkeypatch.setattr(dns_service, "SessionLocal", factory)
    yield factory
    database_engine.dispose()


def _query_packet(name="example.com.", qtype=1, *, src="192.0.2.10", dst="198.51.100.53", sport=53000,
                  dport=53, transport="UDP", timestamp=1_700_000_000, flow_id="flow-1"):
    if ":" in src:
        if ":" not in dst:
            dst = "2001:db8::53"
        layer = IPv6(src=src, dst=dst)
    else:
        layer = IP(src=src, dst=dst)
    transport_layer = UDP(sport=sport, dport=dport) if transport == "UDP" else TCP(sport=sport, dport=dport, flags="PA")
    packet = layer / transport_layer / DNS(id=42, rd=1, qd=DNSQR(qname=name, qtype=qtype))
    packet.time = timestamp
    metadata = _dns_packet_metadata(packet)
    feature_packet = {
        "timestamp": timestamp, "source_ip": src, "destination_ip": dst, "source_port": sport,
        "destination_port": dport, "protocol": transport, "transport_protocol": transport,
        "packet_size_bytes": len(packet), "flow_id": flow_id, "dns_packet_metadata": metadata,
        "dns_queries": _dns_queries(packet),
    }
    return packet, feature_packet


async def _feed(engine, packets, source="PCAP_REPLAY", capture_id="capture-a"):
    started = await engine.start_source(source, f"run-{capture_id}", capture_id)
    assert started["started"], started
    accepted = [await engine.submit_packet(packet, source, capture_id=capture_id) for packet in packets]
    await asyncio.to_thread(engine.queue.join)
    snapshot = engine.source_status(source)
    await engine.stop_source(source)
    return accepted, snapshot


def test_dns_name_normalization_entropy_and_ngrams():
    assert normalize_dns_name("ExAmPlE.COM.")["normalized"] == "example.com"
    assert normalize_dns_name("café.example")["normalized"] == "xn--caf-dma.example"
    assert normalize_dns_name("example..com")["status"] == "INVALID"
    assert normalize_dns_name("")["status"] == "INVALID"
    assert normalize_dns_name(None)["status"] == "UNAVAILABLE"
    assert normalize_dns_name("a" * 64 + ".example")["status"] == "INVALID"
    assert normalize_dns_name("a" * 250 + ".com")["status"] == "INVALID"
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("ab") == 1
    assert character_ngrams("abcd", 2) == {"ab": 1, "bc": 1, "cd": 1}
    assert character_ngrams("abcd", 3) == {"abc": 1, "bcd": 1}
    with pytest.raises(ValueError):
        character_ngrams("abcd", 4)


def test_udp_tcp_ipv4_ipv6_and_dns_record_types_are_observed():
    cases = [
        ("example.test.", 1, "UDP", "192.0.2.1"),
        ("v6.example.test.", 28, "TCP", "2001:db8::1"),
        ("txt.example.test.", 16, "UDP", "192.0.2.2"),
        ("mx.example.test.", 15, "TCP", "192.0.2.3"),
    ]
    for name, qtype, transport, source in cases:
        packet, _ = _query_packet(name, qtype, transport=transport, src=source)
        metadata = _dns_packet_metadata(packet)
        assert metadata["candidate"] is True
        assert metadata["parse_status"] == "PARSED"
        assert metadata["message_type"] == "QUERY"
        assert metadata["transport_protocol"] == transport
        assert metadata["questions"][0]["qtype"] == qtype
        assert metadata["questions"][0]["qclass"] == 1


def test_dns_response_code_and_malformed_and_truncated_packets_are_explicit():
    response = IP(src="198.51.100.53", dst="192.0.2.10") / UDP(sport=53, dport=53000) / DNS(
        id=9, qr=1, rcode=3, qd=DNSQR(qname="missing.example", qtype="A"),
    )
    response_meta = _dns_packet_metadata(response)
    assert response_meta["message_type"] == "RESPONSE"
    assert response_meta["response_code"] == 3
    assert response_meta["questions"][0]["name"].startswith("missing.example")

    malformed = IP(src="192.0.2.10", dst="198.51.100.53") / UDP(sport=53000, dport=53) / Raw(load=b"bad")
    assert _dns_packet_metadata(malformed)["parse_status"] == "MALFORMED"
    no_question = IP(src="192.0.2.10", dst="198.51.100.53") / UDP(sport=53000, dport=53) / DNS(qr=0, qd=None)
    assert _dns_packet_metadata(no_question)["parse_status"] == "INSUFFICIENT_DATA"


def test_dns_configuration_requires_explicit_valid_thresholds_and_bounds():
    valid = DnsDetectionConfiguration.model_validate(_configuration())
    assert valid.ngram_sizes == [2, 3]
    with pytest.raises(Exception):
        DnsDetectionConfiguration.model_validate({key: value for key, value in _configuration().items() if key != "dga_entropy_threshold"})
    with pytest.raises(Exception):
        DnsDetectionConfiguration.model_validate(_configuration(ngram_sizes=[2, 2]))
    with pytest.raises(Exception):
        DnsDetectionConfiguration.model_validate(_configuration(observation_windows_seconds=[5, 5]))
    with pytest.raises(Exception):
        DnsDetectionConfiguration.model_validate(_configuration(metrics_publish_interval_packets=0))
    with pytest.raises(Exception):
        DnsDetectionConfiguration.model_validate(_configuration(maximum_retained_observations=250_001))


def test_configuration_persists_and_admin_api_keeps_analyst_restriction(dns_db, monkeypatch):
    admin = User(id=901, email="dns-admin@example.test", full_name="Admin", password_hash="unused", role="admin", is_active=True)
    analyst = User(id=902, email="dns-analyst@example.test", full_name="Analyst", password_hash="unused", role="analyst", is_active=True)
    current = {"user": admin}
    app = FastAPI()
    app.include_router(dns_endpoint.router, prefix="/api/v1/unidirectional/dns")
    app.dependency_overrides[get_current_user] = lambda: current["user"]
    def override_db():
        db = dns_db()
        try:
            yield db
        finally:
            db.close()
    app.dependency_overrides[get_db] = override_db
    client = TestClient(app)
    try:
        assert client.get("/api/v1/unidirectional/dns/configuration").json()["state"] == "UNCONFIGURED"
        saved = client.put("/api/v1/unidirectional/dns/configuration", json=_configuration())
        assert saved.status_code == 200, saved.text
        assert saved.json()["configuration_version"] == 1
        assert client.get("/api/v1/unidirectional/dns/configuration").json()["configuration"] == _configuration()
        assert client.get("/api/v1/unidirectional/dns/status").status_code == 200
        current["user"] = analyst
        analyst_config = client.get("/api/v1/unidirectional/dns/configuration")
        assert analyst_config.status_code == 200
        assert analyst_config.json()["configuration"] == _configuration()
        assert client.put("/api/v1/unidirectional/dns/configuration", json=_configuration()).status_code == 403
        current["user"] = admin
        invalid = client.put("/api/v1/unidirectional/dns/configuration", json={**_configuration(), "metrics_publish_interval_packets": 0})
        assert invalid.status_code == 422
        assert "metrics_publish_interval_packets" in invalid.text
        restarted = DnsDetectionEngine()
        assert restarted.load_configuration()[0].model_dump(mode="json") == _configuration()
        assert dns_db().query(DnsDetectionConfig).count() == 1
    finally:
        client.close()


def test_legacy_saved_configuration_loads_with_query_anomaly_disabled(dns_db):
    legacy = _configuration()
    for field in (
        "query_anomaly_enabled", "query_anomaly_minimum_malformed_packets",
        "query_anomaly_minimum_invalid_query_names", "query_anomaly_minimum_empty_questions",
        "query_anomaly_minimum_severity",
    ):
        legacy.pop(field, None)
    with dns_db() as db:
        db.add(DnsDetectionConfig(id=1, version=3, payload=legacy, updated_by="legacy-admin"))
        db.commit()
    loaded, version, errors = DnsDetectionEngine.load_configuration()
    assert errors == []
    assert version == 3
    assert loaded.query_anomaly_enabled is False
    assert loaded.query_anomaly_minimum_malformed_packets is None


def test_dga_and_tunnelling_alert_evidence_rates_types_and_cooldown(dns_db):
    engine = DnsDetectionEngine(queue_capacity=32)
    engine.persist_configuration(DnsDetectionConfiguration.model_validate(_configuration()), updated_by="test-admin")
    samples = []
    for index, timestamp in enumerate([1_700_000_000, 1_700_000_001, 1_700_000_003, 1_700_000_020]):
        domain = "x7k29asd91kqz8vn4m2.example.test."
        packet, metadata = _query_packet(domain, 16 if index == 3 else 1, timestamp=timestamp, flow_id=f"flow-{index}")
        samples.append(metadata)
    accepted, source = asyncio.run(_feed(engine, samples, capture_id="dga-capture"))
    assert all(accepted)
    assert source["metrics"]["dns_queries"] == 4
    assert source["metrics"]["duplicate_timestamps"] == 0
    assert source["observation_windows"]["60"]["query_count"] == 4
    assert source["observation_windows"]["60"]["queries_per_second_observed_span"] == pytest.approx(4 / 20)
    assert source["observation_windows"]["60"]["queries_per_second_window"] == pytest.approx(4 / 60)
    assert source["metrics"]["query_type_counts"] == {"1": 3, "16": 1}
    assert source["metrics"]["processing_errors"] == 0, source["metrics"].get("last_processing_error")
    records = engine.history(limit=20, capture_id="dga-capture")["items"]
    dga = next(alert for alert in records if alert["threat_class"] == "DGA_SUSPICIOUS_DOMAIN_INDICATOR")
    assert dga["observed_domain"] == "x7k29asd91kqz8vn4m2.example.test"
    assert set(dga["contributing_flow_ids"]) == {"flow-0", "flow-1", "flow-2", "flow-3"}
    assert dga["confidence_interpretation"].startswith("Heuristic evidence coverage")
    assert dga["evidence"]["domain_features"]["configured_ngram_sizes"] == [2, 3]
    assert dga["evidence"]["domain_features"]["digit_ratio"] > 0
    assert any(alert["threat_class"] == "DNS_TUNNELLING_INDICATOR" for alert in records), source
    tunnel = next(alert for alert in records if alert["threat_class"] == "DNS_TUNNELLING_INDICATOR")
    assert tunnel["evidence"]["txt_query_count"] == 1
    assert tunnel["source_type"] == "PCAP_REPLAY"
    assert tunnel["capture_id"] == "dga-capture"
    assert tunnel["simulated"] is False


def test_tunnelling_aggregation_uses_distinct_subdomains_and_actual_resolver_concentration(dns_db):
    config = _configuration(dga_enabled=False, tunnelling_enabled=True,
                            dga_entropy_threshold=None, dga_digit_ratio_threshold=None,
                            dga_maximum_vowel_ratio=None, dga_rare_ngram_ratio_threshold=None,
                            dga_minimum_label_length=None, dga_minimum_indicators=None)
    engine = DnsDetectionEngine(queue_capacity=32)
    engine.persist_configuration(DnsDetectionConfiguration.model_validate(config), updated_by="test-admin")
    packets = []
    for index, name in enumerate(["a91x.example.test", "b82y.example.test", "c73z.example.test", "d64w.example.test"]):
        _, item = _query_packet(name, 16 if index else 1, src="2001:db8::25", dst="2001:db8::53" if index < 2 else "2001:db8::54",
                                timestamp=1_700_000_000 + index, flow_id=f"dns-flow-{index}")
        packets.append(item)
    _, result = asyncio.run(_feed(engine, packets, capture_id="tunnel-capture"))
    alerts = engine.history(limit=20, capture_id="tunnel-capture")["items"]
    alert = next(item for item in alerts if item["threat_class"] == "DNS_TUNNELLING_INDICATOR")
    assert alert["source_ip"] == "2001:db8::25"
    assert alert["evidence"]["unique_subdomain_count"] >= 2
    assert alert["evidence"]["source_resolver_query_counts"] == {"2001:db8::53": 2, "2001:db8::54": 2}
    assert alert["evidence"]["resolver_concentration"] == 0.5
    assert len(alert["contributing_flow_ids"]) == 4
    assert result["metrics"]["dns_queries"] == 4


def test_duplicate_and_out_of_order_timestamps_and_bounded_observation_retention(dns_db):
    engine = DnsDetectionEngine(queue_capacity=256)
    engine.persist_configuration(DnsDetectionConfiguration.model_validate(_configuration(
        dga_enabled=False, tunnelling_enabled=True,
        dga_entropy_threshold=None, dga_digit_ratio_threshold=None, dga_maximum_vowel_ratio=None,
        dga_rare_ngram_ratio_threshold=None, dga_minimum_label_length=None, dga_minimum_indicators=None,
        maximum_retained_observations=100, observation_windows_seconds=[86_400],
    )), updated_by="test-admin")
    packets = []
    for index in range(105):
        _, item = _query_packet(f"n{index}.example.test", timestamp=1_700_000_000 + (0 if index in (2, 3) else index), flow_id=f"flow-{index}")
        packets.append(item)
    accepted, result = asyncio.run(_feed(engine, packets, capture_id="bounded-capture"))
    assert all(accepted)
    assert result["metrics"]["duplicate_timestamps"] >= 1
    assert result["metrics"]["out_of_order_timestamps"] >= 1
    assert result["bounded_observation_count"] == 100
    assert result["metrics"]["observation_capacity_drops"] == 5


def test_sliding_window_expires_old_query_state_by_capture_timestamp(dns_db):
    engine = DnsDetectionEngine(queue_capacity=16)
    config = _configuration(dga_enabled=False, tunnelling_enabled=True,
                            dga_entropy_threshold=None, dga_digit_ratio_threshold=None,
                            dga_maximum_vowel_ratio=None, dga_rare_ngram_ratio_threshold=None,
                            dga_minimum_label_length=None, dga_minimum_indicators=None,
                            observation_windows_seconds=[5])
    engine.persist_configuration(DnsDetectionConfiguration.model_validate(config), updated_by="test-admin")
    packets = []
    for index in range(6):
        _, item = _query_packet(f"n{index}.example.test", timestamp=1_700_000_000 + index * 2, flow_id=f"expire-{index}")
        packets.append(item)
    _, result = asyncio.run(_feed(engine, packets, capture_id="expire-capture"))
    assert result["bounded_observation_count"] == 3
    assert result["metrics"]["observations_expired"] == 3


def test_dns_query_anomaly_alerts_are_thresholded_and_evidence_backed(dns_db):
    config = _configuration(
        dga_enabled=False, tunnelling_enabled=False,
        dga_entropy_threshold=None, dga_digit_ratio_threshold=None, dga_maximum_vowel_ratio=None,
        dga_rare_ngram_ratio_threshold=None, dga_minimum_label_length=None, dga_minimum_indicators=None,
        tunnelling_maximum_label_length=None, tunnelling_maximum_query_length=None,
        tunnelling_minimum_unique_subdomains=None, tunnelling_minimum_queries_per_second=None,
        tunnelling_label_entropy_threshold=None, tunnelling_txt_query_proportion_threshold=None,
        tunnelling_minimum_indicators=None, query_anomaly_enabled=True,
        query_anomaly_minimum_malformed_packets=2, query_anomaly_minimum_invalid_query_names=2,
        query_anomaly_minimum_empty_questions=2, query_anomaly_minimum_severity="HIGH",
        observation_windows_seconds=[10], minimum_dns_queries=2,
    )
    engine = DnsDetectionEngine(queue_capacity=16)
    engine.persist_configuration(DnsDetectionConfiguration.model_validate(config), updated_by="test-admin")
    packets = []
    for index, anomaly_type in enumerate(("MALFORMED_DNS_PACKET", "INVALID_QUERY_NAME", "EMPTY_DNS_QUESTION") * 2):
        _, packet = _query_packet(timestamp=1_700_000_000 + index, flow_id=f"anomaly-{index}")
        metadata = {"candidate": True, "message_type": "QUERY", "parse_status": "PARSED", "questions": []}
        if anomaly_type == "MALFORMED_DNS_PACKET":
            metadata.update(parse_status="MALFORMED", reason="truncated DNS question")
        elif anomaly_type == "INVALID_QUERY_NAME":
            metadata["questions"] = [{"name": "bad..name", "qtype": 1}]
        packet["dns_packet_metadata"] = metadata
        packets.append(packet)
    accepted, result = asyncio.run(_feed(engine, packets, capture_id="anomaly-capture"))
    assert all(accepted)
    alerts = engine.history(limit=20, capture_id="anomaly-capture")["items"]
    assert len(alerts) == 3
    assert {item["threat_class"] for item in alerts} == {"DNS_QUERY_ANOMALY"}
    assert {item["evidence"]["anomaly_type"] for item in alerts} == {
        "MALFORMED_DNS_PACKET", "INVALID_QUERY_NAME", "EMPTY_DNS_QUESTION",
    }
    assert all(item["evidence"]["anomaly_count_in_window"] == 2 for item in alerts)
    assert all(len(item["contributing_flow_ids"]) == 2 for item in alerts)
    assert result["metrics"]["dns_query_anomaly_observations"] == 6


def test_simulated_inputs_are_excluded_and_encrypted_dns_is_not_decrypted(dns_db):
    engine = DnsDetectionEngine(queue_capacity=8)
    engine.persist_configuration(DnsDetectionConfiguration.model_validate(_configuration()), updated_by="test-admin")

    async def run():
        await engine.start_source("PCAP_REPLAY", "no-demo", "capture-demo")
        assert not await engine.submit_packet({"simulated": True, "dns_packet_metadata": {"candidate": True}}, "PCAP_REPLAY")
        tls = {"timestamp": 1_700_000_000, "source_ip": "192.0.2.2", "destination_ip": "198.51.100.53",
               "encrypted_dns_candidate": "DNS_OVER_TLS", "dns_packet_metadata": {"candidate": False}}
        assert await engine.submit_packet(tls, "PCAP_REPLAY")
        await asyncio.to_thread(engine.queue.join)
        status = engine.source_status("PCAP_REPLAY")
        await engine.stop_source("PCAP_REPLAY")
        return status

    status = asyncio.run(run())
    assert status["metrics"]["packets_received"] == 1
    assert status["metrics"]["dns_queries"] == 0
    assert status["metrics"]["encrypted_dns_candidates"]["dns_over_tls"] == 1

