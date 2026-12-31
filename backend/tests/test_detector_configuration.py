from app.services.detector_configuration import normalized_detector_status, readiness_state


def test_detector_status_normalizes_missing_invalid_and_disabled_configuration():
    assert normalized_detector_status({"state": "UNCONFIGURED"})["configuration_state"] == "NOT_CONFIGURED"
    assert normalized_detector_status({
        "configuration_version": 2,
        "configured": True,
        "configuration_valid": False,
    })["configuration_state"] == "INVALID_CONFIGURATION"
    assert normalized_detector_status({
        "configuration_version": 2,
        "configured": True,
        "enabled_detectors": [],
    })["configuration_state"] == "DISABLED"


def test_readiness_distinguishes_unavailable_error_running_and_processing():
    assert readiness_state({"parser": {"available": False}}, "CONFIGURED") == "UNAVAILABLE"
    assert readiness_state(
        {"direction_classification_available": False}, "CONFIGURED"
    ) == "UNAVAILABLE"
    assert readiness_state({"status": "DEGRADED"}, "CONFIGURED") == "ERROR"
    assert readiness_state({"active_sources": ["PCAP_REPLAY"], "records_processed": 0}, "CONFIGURED") == "RUNNING"
    assert readiness_state({"active_sources": ["PCAP_REPLAY"], "records_processed": 4}, "CONFIGURED") == "PROCESSING_RECORDS"
    assert readiness_state({}, "CONFIGURED") == "READY"
