from __future__ import annotations

from app.services.unidirectional.live_detection_dispatch import LiveDetectionDispatcher


FEATURES = ("feature_3", "feature_4", "feature_5", "feature_6", "feature_7", "feature_8")


def _live_observation(sequence: int = 1) -> tuple[dict, dict]:
    capture_id = "live-session-fixture"
    packet = {
        "capture_id": capture_id,
        "live_observation_id": f"{capture_id}:{sequence}",
        "source_provenance": "LIVE_CAPTURE",
        "timestamp": "2026-12-17T09:30:00Z",
        "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20",
        "packet_size_bytes": 74,
        "protocol": "TCP",
    }
    feature_record = {
        "capture_id": capture_id,
        "source_type": "LIVE_CAPTURE",
        "source_provenance": "LIVE_CAPTURE",
        "observation_classification": "LIVE_CAPTURE",
        "flow_id": "flow-fixture",
        "first_observation": packet["timestamp"],
        "last_observation": packet["timestamp"],
        "feature_groups": {"traffic_volume": {"cumulative": {"packet_count": 1}}},
    }
    return packet, feature_record


def test_live_feature2_record_is_fanned_out_once_and_feature7_gets_transient_metadata():
    received = {name: [] for name in FEATURES}
    dispatcher = LiveDetectionDispatcher({
        name: (lambda packet, feature, name=name: received[name].append((packet, feature)) or True)
        for name in FEATURES
    })
    packet, feature = _live_observation()
    packet["_encrypted_transport_segment"] = b"TLS_RECORD_METADATA"
    result = dispatcher.dispatch(
        packet, feature,
        engine_packets={"feature_7": packet},
    )
    assert result["accepted"] is True
    assert result["engines"] == {name: True for name in FEATURES}
    assert all(len(received[name]) == 1 for name in FEATURES)
    assert all(received[name][0][1]["capture_id"] == packet["capture_id"] for name in FEATURES)
    assert received["feature_7"][0][0]["_encrypted_transport_segment"] == b"TLS_RECORD_METADATA"

    duplicate = dispatcher.dispatch(packet, feature)
    assert duplicate["duplicate"] is True
    assert all(len(received[name]) == 1 for name in FEATURES)
    status = dispatcher.status()
    assert status["observations_seen"] == 1
    assert status["duplicate_observations_suppressed"] == 1


def test_dispatch_rejects_missing_or_simulated_live_provenance():
    calls = []
    dispatcher = LiveDetectionDispatcher({"feature_3": lambda packet, feature: calls.append(packet) or True})
    packet, feature = _live_observation()
    packet["origin"] = "attack_simulator"
    assert dispatcher.dispatch(packet, feature)["accepted"] is False
    assert dispatcher.dispatch({**packet, "origin": "", "live_observation_id": ""}, feature)["accepted"] is False
    assert calls == []
    assert dispatcher.status()["rejected_missing_provenance"] == 2


def test_dispatch_deduplication_memory_is_bounded():
    calls = []
    dispatcher = LiveDetectionDispatcher({"feature_3": lambda packet, feature: calls.append(packet) or True},
                                         deduplication_capacity=1)
    first_packet, first_feature = _live_observation(1)
    second_packet, second_feature = _live_observation(2)
    dispatcher.dispatch(first_packet, first_feature)
    dispatcher.dispatch(second_packet, second_feature)
    assert dispatcher.status()["deduplication_capacity"] == 1
    assert dispatcher.dispatch(first_packet, first_feature)["accepted"] is True
    assert len(calls) == 3


def test_registered_live_engine_handoffs_accept_packet_feature_and_capture_provenance(monkeypatch):
    from app.services.unidirectional import live_detection_dispatch as dispatch_module
    from app.services.unidirectional import ddos_detection, recon_detection, botnet_detection
    from app.services.unidirectional import dns_detection, encrypted_traffic, exfiltration_detection
    monkeypatch.setattr(dispatch_module, "_live_source_matches", lambda _engine, _capture_id: True)

    engine_map = {
        "feature_3": ddos_detection.ddos_detection_engine,
        "feature_4": recon_detection.recon_detection_engine,
        "feature_5": botnet_detection.botnet_detection_engine,
        "feature_6": dns_detection.dns_detection_engine,
        "feature_7": encrypted_traffic.encrypted_traffic_engine,
        "feature_8": exfiltration_detection.exfiltration_detection_engine,
    }
    received = {name: [] for name in FEATURES}
    for name, engine in engine_map.items():
        monkeypatch.setattr(
            engine, "submit_packet_threadsafe",
            lambda packet, *args, _name=name, **kwargs: received[_name].append((packet, kwargs)) or True,
        )

    dispatcher = dispatch_module.live_detection_dispatcher
    dispatcher.begin_capture("live-session-fixture")
    try:
        packet, feature = _live_observation(5)
        packet["_encrypted_transport_segment"] = b"visible-segment"
        result = dispatcher.dispatch(packet, feature, engine_packets={"feature_7": packet})
        assert result["accepted"] is True
        assert all(len(received[name]) == 1 for name in FEATURES)
        assert all(received[name][0][0]["capture_id"] == "live-session-fixture" for name in FEATURES)
        assert all(received[name][0][1].get("feature_record") == feature for name in FEATURES)
    finally:
        dispatcher.end_capture("live-session-fixture")


def test_live_callback_builds_feature2_once_and_isolates_feature7_segment(monkeypatch):
    from app import main

    class Extractor:
        def consume(self, packet):
            return {"flow_id": "flow-callback", "first_observation": packet["timestamp"]}

    records = []
    handed_off = {}
    monkeypatch.setattr(main, "_live_feature_extractor", Extractor())
    monkeypatch.setattr(main, "_live_feature_capture_id", "live-session-fixture")
    monkeypatch.setattr(main.live_capture, "record_feature_record", records.append)
    monkeypatch.setattr(main.hybrid_ai_ml_engine, "submit_record_threadsafe", lambda *args, **kwargs: True)

    def dispatch(packet, feature_record, *, engine_packets=None):
        handed_off["packet"] = packet
        handed_off["feature"] = feature_record
        handed_off["feature7"] = engine_packets["feature_7"]
        return {"accepted": True}

    monkeypatch.setattr(main.live_detection_dispatcher, "dispatch", dispatch)
    packet = {
        "capture_id": "live-session-fixture", "source_provenance": "LIVE_CAPTURE",
        "timestamp": "2026-12-17T09:30:00Z", "capture_timestamp_available": False,
        "source_ip": "192.0.2.10", "destination_ip": "198.51.100.20",
        "source_port": 1234, "destination_port": 443, "protocol": "TLS",
        "_encrypted_transport_segment": b"visible-TLS-metadata",
    }
    assert main._submit_live_packet_to_sih(packet) is True
    assert records[0]["capture_id"] == "live-session-fixture"
    assert records[0]["source_provenance"] == "LIVE_CAPTURE"
    assert handed_off["packet"].get("_encrypted_transport_segment") is None
    assert handed_off["feature7"]["_encrypted_transport_segment"] == b"visible-TLS-metadata"
    assert handed_off["feature7"]["timestamp"] is None


def test_configured_detector_status_requires_processed_live_record_for_active_state():
    from app.api.v1.endpoints.unidirectional import _live_detector_component

    status = {
        "configuration_state": "CONFIGURED", "configuration_valid": True,
        "active_sources": ["LIVE_SENSOR"], "active_worker_count": 1,
        "sources": {"LIVE_SENSOR": {
            "capture_id": "live-session-fixture",
            "metrics": {"packets_received": 3, "packets_processed": 3,
                         "alerts_generated": 0, "queue_drops": 0,
                         "last_packet_timestamp": "2026-12-17T09:30:00Z"},
        }},
        "queue": {"depth": 0, "capacity": 128},
    }
    capture_prerequisites = {
        "provider_available": True, "approved_interface_available": True,
        "permission_status": "CAPTURE_ACCESS_VERIFIED",
    }
    component = _live_detector_component("feature_5", "Feature 5", status, "live-session-fixture",
                                         capture_prerequisites=capture_prerequisites)
    assert component["state"] == "ACTIVE"
    assert component["configuration_saved"] is True
    assert component["configuration_valid"] is True
    assert component["live_sensor_eligible"] is True
    assert "Feature 2 LIVE_CAPTURE packet metadata with the matching capture session ID" in component["required_dependencies"]
    assert component["worker_status"] == "ACTIVE"
    assert component["records_received"] == 3
    assert component["processing_errors"] is None
    assert component["last_processed_live_record"] == "2026-12-17T09:30:00Z"
    assert component["alert_state"] == "NO_ALERTS_OBSERVED"

    status["sources"]["LIVE_SENSOR"]["metrics"]["packets_processed"] = 0
    waiting = _live_detector_component("feature_5", "Feature 5", status, "live-session-fixture",
                                       capture_prerequisites=capture_prerequisites)
    assert waiting["state"] == "WAITING_FOR_TRAFFIC"

    status["active_worker_count"] = 0
    failed_worker = _live_detector_component("feature_5", "Feature 5", status, "live-session-fixture",
                                              capture_prerequisites=capture_prerequisites)
    assert failed_worker["state"] == "DEGRADED"
    assert failed_worker["worker_status"] == "FAILED"


def test_live_readiness_distinguishes_invalid_configuration_and_missing_direction_dependency():
    from app.api.v1.endpoints.unidirectional import _live_detector_component

    invalid = _live_detector_component("feature_5", "Feature 5", {
        "configuration_state": "INVALID", "configuration_valid": False,
        "configuration_version": 4, "configuration_errors": ["stored value did not validate"],
    }, None)
    assert invalid["state"] == "INVALID_CONFIGURATION"
    assert invalid["configuration_saved"] is True
    assert invalid["live_sensor_eligible"] is False

    ddos = _live_detector_component("feature_3", "Feature 3", {
        "configuration_valid": True, "configuration_version": 2,
        "enabled_detectors": ["syn_flood"], "protected_network_configuration": {
            "valid": True, "configured": False,
        }, "active_sources": [], "sources": {},
    }, None)
    assert ddos["state"] == "DEGRADED"
    assert ddos["live_sensor_eligible"] is False
    assert any("protected network cidr" in item.lower() for item in ddos["required_dependencies"])

    ready = _live_detector_component("feature_5", "Feature 5", {
        "configuration_valid": True, "configuration_version": 2,
        "configuration_enabled": True, "enabled_detectors": ["periodic_beaconing"],
        "active_sources": [], "sources": {},
    }, None)
    assert ready["state"] == "DEGRADED"
    assert ready["configuration_eligible_for_live_sensor"] is True
    assert ready["live_sensor_eligible"] is False
    assert ready["worker_status"] == "STOPPED"

    sensor_ready = _live_detector_component("feature_5", "Feature 5", {
        "configuration_valid": True, "configuration_version": 2,
        "configuration_enabled": True, "enabled_detectors": ["periodic_beaconing"],
        "active_sources": [], "sources": {},
    }, None, capture_prerequisites={
        "provider_available": True, "approved_interface_available": True,
        "permission_status": "CAPTURE_ACCESS_VERIFIED",
    })
    assert sensor_ready["state"] == "READY"
    assert sensor_ready["configuration_eligible_for_live_sensor"] is True
    assert sensor_ready["live_sensor_eligible"] is True

    disabled = _live_detector_component("feature_5", "Feature 5", {
        "configuration_valid": True, "configuration_version": 3,
        "configuration_enabled": False, "enabled_detectors": [],
        "active_sources": [], "sources": {},
    }, None)
    assert disabled["state"] == "DISABLED"
    assert disabled["live_sensor_eligible"] is False


def test_capture_processor_assigns_unique_per_session_observation_ids():
    from app.services.realtime.manager import LiveCaptureManager

    manager = LiveCaptureManager()
    manager.capture_session_id = "live-session-fixture"
    manager._stop.set()
    manager._normalize = lambda _packet: {
        "timestamp": "2026-12-17T09:30:00Z", "source_ip": "192.0.2.10",
        "destination_ip": "198.51.100.20", "flow_id": "same-flow",
    }
    manager._update_flow = lambda _packet: None
    observed = []
    manager.set_packet_sink(observed.append)
    manager._queue.put_nowait(object())
    manager._queue.put_nowait(object())

    manager._process_loop()

    assert [item["live_observation_id"] for item in observed] == [
        "live-session-fixture:1", "live-session-fixture:2",
    ]
    assert all(item["source_provenance"] == "LIVE_CAPTURE" for item in observed)
