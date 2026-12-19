from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from sqlalchemy.orm import Session

from app.api.deps import get_current_user, require_role
from app.db.session import get_db
from app.models.threat_event import ThreatEvent
from app.models.user import User
from app.schemas.security import ThreatHuntRequest
from app.services.threat_map import build_threat_map_response
from app.services.threat_hunter import ThreatHunter
from app.services.websocket_manager import ws_manager


router = APIRouter()


@router.get("/map")
async def get_threat_map_events(
    limit: int = Query(default=50, ge=1, le=100),
    offset: int = Query(default=0, ge=0, le=5000),
    severity: str | None = Query(default=None, max_length=32),
    threat_class: str | None = Query(default=None, max_length=100),
    engine: str | None = Query(default=None, max_length=32),
    source_type: str | None = Query(default=None, max_length=32),
    since: datetime | None = Query(default=None),
    _: User = Depends(require_role({"admin", "analyst"})),
    db: Session = Depends(get_db),
):
    """Return authenticated persisted detections, with verified or unknown locations."""
    allowed_source_types = {
        "LIVE", "LIVE_SENSOR", "LIVE_CAPTURE", "OFFLINE_REPLAY", "OFFLINE_PCAP_REPLAY",
        "PCAP_REPLAY", "REPLAY", "HISTORICAL", "MIXED", "UNKNOWN",
    }
    allowed_engines = {"FEATURE3", "FEATURE4", "FEATURE5", "FEATURE6", "FEATURE7", "FEATURE8", "FEATURE9", "FEATURE10", "FEATURE11", "SIH_EVENT"}
    if source_type and source_type.strip().upper() not in allowed_source_types:
        raise HTTPException(status_code=422, detail="source_type must be LIVE_CAPTURE, OFFLINE_REPLAY, or HISTORICAL")
    if engine and engine.strip().upper() not in allowed_engines:
        raise HTTPException(status_code=422, detail="engine is not a supported operational event source")
    return await build_threat_map_response(
        db,
        limit=limit,
        offset=offset,
        severity=severity,
        threat_class=threat_class,
        engine=engine,
        source_type=source_type,
        since=since,
    )


@router.post("/hunt")
async def hunt_threats(
    request: Request,
    _: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    # Accept JSON body or newline-delimited JSON text payloads.
    import json
    from datetime import datetime

    content_type = request.headers.get("content-type", "")
    logs_raw = None
    if "application/json" in content_type:
        try:
            payload = await request.json()
            logs_raw = payload.get("logs") if isinstance(payload, dict) else payload
        except Exception:
            raise HTTPException(status_code=400, detail="Invalid JSON payload")
    else:
        body_bytes = await request.body()
        text = body_bytes.decode("utf-8", errors="ignore").strip()
        # Try parse as JSON array or object
        try:
            parsed = json.loads(text)
            logs_raw = parsed.get("logs") if isinstance(parsed, dict) else parsed
        except Exception:
            # Fallback: newline-delimited JSON objects
            lines = [l.strip() for l in text.splitlines() if l.strip()]
            parsed_lines = []
            for l in lines:
                try:
                    parsed_lines.append(json.loads(l))
                except Exception:
                    # ignore non-json lines
                    continue
            logs_raw = parsed_lines

    if not logs_raw or not isinstance(logs_raw, list):
        raise HTTPException(status_code=400, detail="No valid logs provided; expect a JSON list of log entries or newline-delimited JSON objects.")

    # Normalize and validate entries
    normalized = []
    for entry in logs_raw:
        if not isinstance(entry, dict):
            continue
        # Ensure timestamp is ISO string or datetime
        ts = entry.get("timestamp")
        if isinstance(ts, str):
            try:
                entry["timestamp"] = datetime.fromisoformat(ts)
            except Exception:
                entry["timestamp"] = datetime.utcnow()
        elif ts is None:
            entry["timestamp"] = datetime.utcnow()

        # Ensure required keys exist
        for k in ("source_ip", "action", "status", "user_agent"):
            entry.setdefault(k, "")

        normalized.append(entry)

    result = await ThreatHunter.analyze_logs(normalized)

    for alert in result["alerts"]:
        event = ThreatEvent(
            event_type=alert["type"],
            source_ip=alert["source_ip"],
            severity=alert["severity"],
            confidence=alert["confidence"],
            description=alert["description"],
            event_metadata={"origin": "threat_hunter", "predicted_next_severity": result["predicted_next_severity"]},
        )
        db.add(event)
        await ws_manager.broadcast_json({"channel": "threat_alert", "payload": alert})

    db.commit()
    return result
