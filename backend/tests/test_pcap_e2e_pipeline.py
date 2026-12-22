from __future__ import annotations

import asyncio
import hashlib
import json
import time
from datetime import datetime

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from scapy.all import Ether, IP, TCP, wrpcap
from scapy.utils import PcapNgWriter
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.api.deps import get_current_user
from app.api.v1.endpoints import traffic_ingestion, unidirectional
from app.db.session import Base, get_db
from app.models.ddos_detection import DdosDetectionAlert
from app.models.incident_management import IncidentEvidence, ManagedIncident
from app.models.threat_intelligence_ioc import ThreatIntelCorrelation
from app.models.traffic_capture import TrafficCapture
from app.models.unidirectional import UnidirectionalFlow
from app.models.user import User
from app.schemas.ddos_detection import DdosConfigurationPayload
from app.schemas.incident_management import IncidentCorrelationPolicyPayload
from app.schemas.threat_intelligence_ioc import ThreatIntelConfigurationPayload
from app.services import incident_management, sih_threat_intelligence
from app.services.copilot_capabilities import execute_capability
from app.services.sih_threat_intelligence import SihThreatIntelligence
from app.services.unidirectional import (
    ai_ml_engine, botnet_detection, ddos_detection, dns_detection,
    encrypted_traffic, engine as traffic_engine_module, exfiltration_detection,
    ingestion, recon_detection,
)
from app.services.unidirectional.ddos_detection import DdosDetectionEngine
from app.services.unidirectional.engine import PassiveTrafficEngine
from app.services.unidirectional.protected_networks import _parse_cidr_list
from app.services.unidirectional.replay import PcapReplayManager


@pytest.fixture
def isolated_pipeline(tmp_path, monkeypatch):
    database_engine = create_engine(
        f"sqlite:///{tmp_path / 'pcap-e2e.sqlite'}",
        connect_args={"check_same_thread": False},
    )
    modules = (
        ai_ml_engine, botnet_detection, ddos_detection, dns_detection,
        encrypted_traffic, exfiltration_detection, incident_management,
        recon_detection, sih_threat_intelligence, traffic_engine_module,
    )
    # Ensure every pipeline service touched by this test uses only its temporary SQLite DB.
    for module in modules:
        monkeypatch.setattr(module, "SessionLocal", sessionmaker(
            autocommit=False, autoflush=False, bind=database_engine,
        ))
    Base.metadata.create_all(database_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=database_engine)
    monkeypatch.setattr(ingestion, "SessionLocal", factory)
    monkeypatch.setattr(ingestion, "CAPTURE_STORAGE_DIR", tmp_path / "capture-files")
    _parse_cidr_list.cache_clear()
    monkeypatch.setattr(unidirectional, "traffic_engine", PassiveTrafficEngine())
    unidirectional.pcap_replay = PcapReplayManager(unidirectional.traffic_engine)

    user = User(
        id=1, email="phase5-admin@example.test", full_name="Phase 5 Test Admin",
        password_hash="unused-in-test", role="admin", is_active=True,
    )
    app = FastAPI()
    app.include_router(traffic_ingestion.router, prefix="/api/v1/unidirectional")
    app.include_router(unidirectional.router, prefix="/api/v1/unidirectional")
    app.dependency_overrides[get_current_user] = lambda: user

    def get_test_db():
        db = factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = get_test_db
    try:
        with TestClient(app) as client:
            yield client, factory, user, unidirectional.pcap_replay, unidirectional.traffic_engine
    finally:
        _parse_cidr_list.cache_clear()
        database_engine.dispose()


def _write_synthetic_pcap(path):
    packets = []
    first_timestamp = 1_700_000_000.0
    for index in range(5):
        packet = (
            Ether(src="02:00:00:00:00:01", dst="00:11:22:33:44:55")
            / IP(src="198.51.100.20", dst="192.0.2.10")
            / TCP(sport=41000, dport=80, flags="S")
        )
        packet.time = first_timestamp + index * 0.05
        packets.append(packet)
    if path.suffix.lower() == ".pcapng":
        writer = PcapNgWriter(str(path))
        for packet in packets:
            writer.write(packet)
        writer.close()
    else:
        wrpcap(str(path), packets)
    return packets


@pytest.mark.parametrize("capture_suffix", [".pcap", ".pcapng"])
def test_synthetic_pcap_links_feature1_feature2_detectors_iocs_incidents_and_copilot(
    isolated_pipeline, tmp_path, monkeypatch, capture_suffix,
):
    client, factory, user, replay, traffic = isolated_pipeline
    from app.services.unidirectional import replay as replay_module

    # This is an explicitly test-only CIDR. The application configuration remains untouched.
    from app.core.config import settings
    monkeypatch.setattr(settings, "protected_network_cidrs", "192.0.2.0/24")
    _parse_cidr_list.cache_clear()

    detector = DdosDetectionEngine(queue_capacity=64)
    detector.persist_configuration(DdosConfigurationPayload.model_validate({
        "observation_windows_seconds": [1, 5, 10, 60],
        "alert_cooldown_seconds": 1,
        "deduplication_scope": "destination_category",
        "metrics_publish_interval_packets": 1,
        "syn_flood": {
            "enabled": True,
            "minimum_packets": 3,
            "minimum_syn_packets_per_second": 1.0,
            "minimum_syn_ratio": 0.5,
            "severity": "HIGH",
        },
    }), updated_by=user.email)
    monkeypatch.setattr(ddos_detection, "ddos_detection_engine", detector)
    monkeypatch.setattr(replay_module, "ddos_detection_engine", detector)

    capture_path = tmp_path / f"synthetic-phase5-syn{capture_suffix}"
    packets = _write_synthetic_pcap(capture_path)
    with capture_path.open("rb") as source:
        response = client.post(
            "/api/v1/unidirectional/replay/pcap/start",
            files={"file": (capture_path.name, source, "application/vnd.tcpdump.pcap")},
            data={"speed": "0"},
        )
    assert response.status_code == 202, response.text
    started = response.json()
    capture_id = started["replay_id"]
    assert started["source"] == "OFFLINE_PCAP_REPLAY"
    assert started["label"] == "PCAP REPLAY \u2014 NOT LIVE SENSOR"

    deadline = time.monotonic() + 10
    capture = None
    while time.monotonic() < deadline:
        replay_state = client.get("/api/v1/unidirectional/replay/pcap/status").json()
        capture_response = client.get(f"/api/v1/unidirectional/captures/{capture_id}")
        assert capture_response.status_code == 200
        capture = capture_response.json()
        if replay_state["state"] not in {"STARTING", "RUNNING", "PAUSED"} and capture["status"] not in {"QUEUED", "PROCESSING"}:
            break
        time.sleep(0.01)
    assert replay_state["state"] == "COMPLETED", {
        "state": replay_state.get("state"), "error": replay_state.get("error"),
        "metrics": replay_state.get("metrics"), "capture_status": capture.get("status"),
    }
    assert capture["capture_id"] == capture_id
    assert capture["status"] == "COMPLETED"
    assert capture["source_provenance"] == "OFFLINE_REPLAY"
    assert capture["packet_count"] == len(packets)
    assert capture["byte_count"] == sum(len(packet) for packet in packets)
    assert capture["file_size_bytes"] == capture_path.stat().st_size
    assert capture["error_count"] == 0
    assert capture["packet_metadata_truncated"] is False
    if capture_suffix == ".pcap":
        assert capture["file_size_bytes"] == 374
    assert replay_state["metrics"]["queue_drops_total"] == 0
    assert replay_state["metrics"]["flow_records_dropped"] == 0
    assert replay_state["metrics"]["processing_errors_total"] == 0

    feature_response = client.get(f"/api/v1/unidirectional/captures/{capture_id}/features")
    assert feature_response.status_code == 200
    feature2 = feature_response.json()
    assert feature2["capture_id"] == capture_id
    assert feature2["retained_feature_count"] == 1
    assert feature2["items"]
    feature_record = feature2["items"][0]
    assert feature_record["source_capture"] == capture_id
    assert feature_record["source_provenance"] == "OFFLINE_REPLAY"
    assert feature_record["observation_classification"] == "HISTORICAL"
    assert feature_record["flow"] == {
        "source_ip": "198.51.100.20", "destination_ip": "192.0.2.10",
        "source_port": 41000, "destination_port": 80,
        "protocol": "TCP", "direction": "INBOUND",
    }
    traffic_volume = feature_record["feature_groups"]["traffic_volume"]["cumulative"]
    assert traffic_volume["packet_count"] == len(packets)
    assert traffic_volume["byte_count"] == sum(len(packet) for packet in packets)
    assert traffic_volume["duration_available"] is True
    assert traffic_volume["duration_seconds"] == pytest.approx(0.2, abs=0.001)
    assert traffic_volume["rate_available"] is True
    assert traffic_volume["packets_per_second"] == pytest.approx(25.0, abs=0.1)
    assert datetime.fromisoformat(feature_record["first_observation"].replace("Z", "+00:00")).timestamp() == pytest.approx(1_700_000_000.0)
    assert datetime.fromisoformat(feature_record["last_observation"].replace("Z", "+00:00")).timestamp() == pytest.approx(1_700_000_000.2, abs=0.001)

    assert detector.status()["source_metrics"]["PCAP_REPLAY"]["packets_processed"] == len(packets)
    ddos_alerts = detector.history(limit=20, source_type="PCAP_REPLAY", capture_id=capture_id)
    ddos_status = detector.status()
    assert ddos_alerts, {
        "configured": ddos_status.get("configured"),
        "metrics": ddos_status["source_metrics"].get("PCAP_REPLAY"),
        "latest_observations": ddos_status.get("latest_observations", {}).get("PCAP_REPLAY"),
    }
    assert len(ddos_alerts) == 1  # one destination/category incident across overlapping windows
    assert all(alert["capture_id"] == capture_id for alert in ddos_alerts)
    assert all(alert["evidence"] for alert in ddos_alerts)
    assert all(alert["timestamp"] and alert["flow_id"] for alert in ddos_alerts)
    assert all(alert["threat_class"] == "DDOS" for alert in ddos_alerts)
    assert all(alert["confidence_score"] is not None and alert["severity"] for alert in ddos_alerts)
    assert all(alert["detector_version"] and alert["source_type"] == "PCAP_REPLAY" for alert in ddos_alerts)
    assert all(alert["detection_method"] and alert["flow_ids"] and alert["directional_flow_references"] for alert in ddos_alerts)
    assert all("not a calibrated probability" in alert["evidence"]["confidence_interpretation"].lower() for alert in ddos_alerts)
    assert ddos_alerts[0]["observation_windows_seconds"] == [1, 5, 10, 60]
    assert set(ddos_alerts[0]["evidence"]["window_observations"]) == {"1", "5", "10", "60"}

    # Only the saved Feature 3 configuration is eligible in this synthetic test.
    # The replay status reports all other modules as unconfigured, not as zero alerts.
    replay_metrics = replay_state["metrics"]
    assert replay_metrics["reconnaissance"]["state"] == "UNCONFIGURED"
    assert replay_metrics["botnet_c2"]["state"] == "UNCONFIGURED"
    assert replay_metrics["dns_detection"]["state"] == "UNCONFIGURED"
    assert replay_metrics["encrypted_traffic"]["state"] == "UNCONFIGURED"
    assert replay_metrics["data_exfiltration_detection"]["state"] == "UNCONFIGURED"

    # The replayed Feature 2 flow now retains capture and source mode for persisted UI/Copilot queries.
    with factory() as db:
        flow = db.query(UnidirectionalFlow).filter(
            UnidirectionalFlow.flow_id == traffic.flows[0]["flow_id"],
        ).one()
        assert flow.features["capture_id"] == capture_id
        assert flow.features["source_type"] == "PCAP_REPLAY"
        flow_result = execute_capability(db, "flow_investigation", subject_value=flow.flow_id)
        assert flow_result["status"] == "AVAILABLE"
        assert flow_result["evidence"][0]["source_type"] == "PCAP_REPLAY"
        alert_result = execute_capability(
            db, "ddos_investigation", subject_value=ddos_alerts[0]["alert_id"],
        )
        assert alert_result["status"] == "AVAILABLE"
        assert alert_result["evidence"][0]["capture_id"] == capture_id

    # Locally supplied test IOC; correlation reads the exact Feature 1 sidecar under the replay ID.
    intel = SihThreatIntelligence()
    intel.save_configuration(ThreatIntelConfigurationPayload.model_validate({
        "max_upload_bytes": 1_000_000,
        "max_records_per_import": 100,
        "correlation_batch_size": 10,
        "max_correlations_per_run": 100,
        "correlation_retention_days": 90,
        "import_history_retention_days": 365,
        "invalid_ioc_retention_days": 30,
        "expired_ioc_retention_days": 30,
    }), updated_by=user.email)
    imported = intel.import_upload(
        json.dumps({"iocs": [{"type": "IPV4", "value": "198.51.100.20", "reference": "synthetic-pcap-test"}]}).encode(),
        file_name="synthetic-local-test-ioc.json", source_name="SYNTHETIC_FIXTURE local test IOC",
        requested_format="JSON", csv_mapping=None, imported_by=user.email,
    )
    with factory() as db:
        intel.approve_feed(db, imported["feed_id"], user.email)
        intel.set_feed_enabled(db, imported["feed_id"], True)

    async def correlate_ioc():
        job = await intel.create_correlation_job(capture_id=capture_id, requested_by=user.email)
        await intel._jobs[job["job_id"]]
        return job["job_id"]

    ioc_job_id = asyncio.run(correlate_ioc())
    with factory() as db:
        ioc_rows = db.query(ThreatIntelCorrelation).filter(
            ThreatIntelCorrelation.job_id == ioc_job_id,
            ThreatIntelCorrelation.capture_id == capture_id,
        ).all()
        assert any(row.match_status == "MATCH_CONFIRMED" for row in ioc_rows)
        assert execute_capability(db, "ioc_correlation", subject_value=capture_id)["status"] == "AVAILABLE"

        policy = IncidentCorrelationPolicyPayload.model_validate({
            "correlation_window_seconds": 60,
            "max_records_per_run": 800,
            "max_capture_flows_per_run": 1000,
            "correlation_rules": [
                "SHARED_FLOW_ID", "SHARED_IOC_ID", "EXPLICIT_EVIDENCE_REFERENCE",
                "SHARED_CAPTURE_IP_WITHIN_WINDOW", "SHARED_CAPTURE_DOMAIN_WITHIN_WINDOW",
                "SHARED_CAPTURE_TLS_WITHIN_WINDOW",
            ],
        })
        IncidentService = incident_management.IncidentService
        IncidentService.save_policy(db, policy, user)
        incident_run = IncidentService.run_correlation(db, user, "Phase 5 synthetic PCAP end-to-end verification")
        assert incident_run["incidents_created"] >= 1
        incident = db.query(ManagedIncident).order_by(ManagedIncident.created_at.desc()).first()
        assert incident is not None
        evidence = db.query(IncidentEvidence).filter(
            IncidentEvidence.incident_id == incident.incident_id,
            IncidentEvidence.capture_id == capture_id,
        ).all()
        assert evidence
        assert execute_capability(db, "incident_evidence_summary", subject_value=incident.incident_id)["status"] == "AVAILABLE"

    # Feature 4-8 remain explicitly unconfigured; the test does not invent operational thresholds.
    assert recon_detection.recon_detection_engine.status()["configuration_state"] == "UNCONFIGURED"
    assert botnet_detection.botnet_detection_engine.status()["configuration_state"] == "UNCONFIGURED"
    assert dns_detection.dns_detection_engine.status()["configuration_state"] == "UNCONFIGURED"
    assert encrypted_traffic.encrypted_traffic_engine.status()["configuration_state"] == "UNCONFIGURED"
    assert exfiltration_detection.exfiltration_detection_engine.status()["state"] == "UNCONFIGURED"
    assert not traffic.worker_tasks
    assert replay.task is None
    _parse_cidr_list.cache_clear()
