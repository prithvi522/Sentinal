from collections.abc import Mapping
from typing import Any

from sqlalchemy.orm import Session


_STATE_ALIASES = {
    "UNCONFIGURED": "NOT_CONFIGURED",
    "NOT_CONFIGURED": "NOT_CONFIGURED",
    "INVALID": "INVALID_CONFIGURATION",
    "INVALID_CONFIGURATION": "INVALID_CONFIGURATION",
    "DISABLED": "DISABLED",
    "CONFIGURED": "CONFIGURED",
    "READY": "CONFIGURED",
    "RUNNING": "CONFIGURED",
    "PROCESSING_RECORDS": "CONFIGURED",
    "ERROR": "CONFIGURED",
    "UNAVAILABLE": "UNAVAILABLE",
}


def configuration_state(
    configuration: Any,
    version: int | None,
    errors: list[str] | None = None,
    enabled: bool | None = None,
) -> str:
    unavailable_markers = ("unavailable", "connection refused", "could not connect", "database error")
    if errors and any(any(marker in error.lower() for marker in unavailable_markers) for error in errors):
        return "UNAVAILABLE"
    if version is None:
        return "NOT_CONFIGURED"
    if configuration is None or errors:
        return "INVALID_CONFIGURATION"
    if enabled is False:
        return "DISABLED"
    return "CONFIGURED"


def visible_configuration_errors(errors: list[str], state: str) -> list[str]:
    return [] if state == "NOT_CONFIGURED" else errors


def readiness_state(status: Mapping[str, Any], config_state: str) -> str:
    if config_state in {
        "NOT_CONFIGURED",
        "INVALID_CONFIGURATION",
        "DISABLED",
        "UNAVAILABLE",
    }:
        return config_state

    if status.get("direction_classification_available") is False:
        return "UNAVAILABLE"

    for key in ("protected_network_configuration", "direction_classification"):
        network_status = status.get(key)
        if isinstance(network_status, Mapping) and network_status.get("configured") is False:
            return "UNAVAILABLE"

    parser = status.get("parser")
    if isinstance(parser, Mapping) and parser.get("available") is False:
        return "UNAVAILABLE"

    storage = status.get("metadata_storage")
    if isinstance(storage, Mapping) and storage.get("available") is False:
        return "UNAVAILABLE"

    raw_status = str(status.get("status", "")).upper()
    if raw_status in {"ERROR", "FAILED", "DEGRADED"}:
        return "ERROR"

    if status.get("processing_errors", 0):
        return "ERROR"

    active = status.get("active_sources", status.get("active_workers", 0))
    if isinstance(active, list):
        active = len(active)
    if active:
        records = status.get("records_processed", status.get("records_analyzed", 0))
        return "PROCESSING_RECORDS" if records else "RUNNING"

    return "READY"


def normalized_detector_status(status: Mapping[str, Any]) -> dict[str, Any]:
    result = dict(status)
    raw_configuration_state = str(
        result.get("configuration_state", result.get("state", ""))
    ).upper()
    normalized = _STATE_ALIASES.get(raw_configuration_state)
    if normalized is None:
        version = result.get("configuration_version")
        errors = result.get("configuration_errors") or []
        saved = result.get("configuration_saved", result.get("configured"))
        enabled_detectors = result.get("enabled_detectors")
        if errors and any("unavailable" in error.lower() for error in errors):
            normalized = "UNAVAILABLE"
        elif not saved and version is None:
            normalized = "NOT_CONFIGURED"
        elif errors or result.get("configuration_valid") is False:
            normalized = "INVALID_CONFIGURATION"
        elif isinstance(enabled_detectors, list) and not enabled_detectors:
            normalized = "DISABLED"
        else:
            normalized = "CONFIGURED"

    result["configuration_state"] = normalized
    result["configuration_saved"] = bool(
        result.get("configuration_saved", result.get("configured"))
        or result.get("configuration_version") is not None
    )
    result["readiness_state"] = readiness_state(result, normalized)
    return result


def configuration_reason(state: str) -> str:
    return {
        "NOT_CONFIGURED": "An administrator must save this detector's settings.",
        "INVALID_CONFIGURATION": "The saved configuration needs administrator review.",
        "DISABLED": "The detector is disabled in its saved configuration.",
        "UNAVAILABLE": "A required service or protected-network setting is unavailable.",
        "CONFIGURED": "Configuration is saved; runtime readiness is shown separately.",
    }.get(state, "Detector readiness is shown separately.")


def saved_configuration_metadata(
    db: Session,
    model: Any,
    version: int | None,
    include_actor: bool,
) -> dict[str, Any]:
    row = db.get(model, 1) if version is not None else None
    result: dict[str, Any] = {
        "configuration_updated_at": row.updated_at.isoformat() if row is not None else None,
    }
    if include_actor:
        result["configuration_updated_by"] = row.updated_by if row is not None else None
    return result
