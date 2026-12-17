from __future__ import annotations

import asyncio
import ast
import json
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.deps import get_current_user
from app.api.v1.endpoints import feature_demos as demo_endpoint
from app.services.feature_demo_center import DemoJobConflict, FeatureDemoCoordinator


def _user(role: str):
    from app.models.user import User
    return User(id=1, email=f"{role}@example.invalid", full_name=role.title(),
                password_hash="test-only", role=role, is_active=True)


def test_demo_api_allows_authenticated_read_and_restricts_mutations_to_admin(monkeypatch):
    app = FastAPI()
    app.include_router(demo_endpoint.router, prefix="/api/v1/unidirectional/demos")
    current = {"user": _user("analyst")}
    app.dependency_overrides[get_current_user] = lambda: current["user"]
    client = TestClient(app)

    assert client.get("/api/v1/unidirectional/demos/state").status_code == 200
    assert client.post("/api/v1/unidirectional/demos/runs", json={"feature_number": 1}).status_code == 403
    assert client.post("/api/v1/unidirectional/demos/runs/abc/cancel").status_code == 403
    assert client.delete("/api/v1/unidirectional/demos/results").status_code == 403

    async def start(**kwargs):
        assert kwargs["requested_by"] == "admin@example.invalid"
        return {"job_id": "isolated-test-job", "status": "RUNNING"}

    monkeypatch.setattr(demo_endpoint.feature_demo_coordinator, "start", start)
    current["user"] = _user("admin")
    response = client.post("/api/v1/unidirectional/demos/runs", json={"feature_number": 1})
    assert response.status_code == 202
    assert response.json()["job_id"] == "isolated-test-job"
    assert client.post("/api/v1/unidirectional/demos/runs", json={"feature_number": 14}).status_code == 422


def test_demo_jobs_prevent_duplicates_cancel_and_clear_only_demo_history():
    async def run():
        coordinator = FeatureDemoCoordinator()
        entered = asyncio.Event()

        async def child(job_id, number):
            entered.set()
            while job_id not in coordinator._cancelled:
                await asyncio.sleep(0.005)
            return {"status": "PASSED", "source_type": "SYNTHETIC_FIXTURE"}

        coordinator._run_child = child
        job = await coordinator.start(feature_number=2, requested_by="admin@example.invalid")
        await entered.wait()
        with pytest.raises(DemoJobConflict):
            await coordinator.start(feature_number=2, requested_by="admin@example.invalid")
        cancelled = await coordinator.cancel(job["job_id"])
        assert cancelled["status"] == "CANCELLED"
        assert cancelled["features"][0]["status"] == "CANCELLED"
        cleared = await coordinator.clear()
        assert cleared["operational_data_modified"] == 0
        assert cleared["cleared_demo_runs"] == 1
        assert coordinator.state()["history"] == []

    asyncio.run(run())


def test_all_thirteen_examples_execute_real_services_in_sequential_isolated_workers():
    async def run():
        coordinator = FeatureDemoCoordinator()
        started = await coordinator.start(feature_number=None, requested_by="admin@example.invalid")
        deadline = time.monotonic() + 600
        while time.monotonic() < deadline:
            job = await coordinator.get_job(started["job_id"])
            if job["status"] != "RUNNING":
                break
            await asyncio.sleep(0.2)
        else:
            await coordinator.cancel(started["job_id"])
            pytest.fail("The bounded Run All job exceeded the test deadline.")

        assert [item["feature_number"] for item in job["features"]] == list(range(1, 14))
        assert {item["status"] for item in job["features"]} == {"PASSED"}, [
            {"feature": item["feature_number"], "status": item["status"], "error": item.get("error")}
            for item in job["features"]
        ]
        for item in job["features"]:
            result = item["result"]
            assert result["source_type"] in {"SYNTHETIC_FIXTURE", "ISOLATED_TEST"}
            assert result["demonstration_mode"] == "DEMONSTRATION MODE"
            assert result["operational_database_touched"] is False
            assert result["network_guard"]["attempts_blocked"] == 0
        feature1 = job["features"][0]["result"]["result"]
        assert feature1["packet_count"] == 4
        assert feature1["status"] == "COMPLETED"
        feature4 = job["features"][3]["result"]["result"]["results"]
        assert feature4["packets_processed"] == 10
        assert feature4["alerts_generated"] > 0
        feature9 = job["features"][8]["result"]["result"]
        assert feature9["observation_count"] == 36
        assert feature9["capture_overlap"] is False
        feature7 = job["features"][6]["result"]["result"]
        assert feature7["quic_header_parser_result"]["status"] == "AVAILABLE"
        assert feature7["tls_parser_result"]["metrics"]["ja3_calculated"] > 0
        feature10 = job["features"][9]["result"]["result"]
        assert set(feature10["correlation_statuses"]) >= {"MATCH_CONFIRMED", "NO_MATCH", "IOC_EXPIRED"}
        assert feature10["production_feed_approved"] is False
        feature11 = job["features"][10]["result"]["result"]["incident"]
        assert feature11["assignment_history"]
        assert feature11["notes"]
        feature13 = job["features"][12]["result"]["result"]
        assert feature13["hardware"]["status"] == "NOT_VERIFIED"

    asyncio.run(run())


def test_worker_source_has_no_packet_transmission_or_external_client_calls():
    from pathlib import Path
    source = Path(__file__).resolve().parents[1] / "app" / "services" / "feature_demo_worker.py"
    tree = ast.parse(source.read_text(encoding="utf-8"))
    forbidden = {"send", "sendp", "sendpfast", "sr", "sr1", "srp", "srp1", "inject", "urlopen", "requests"}
    calls = {
        node.func.id for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert calls.isdisjoint(forbidden)


def test_invalid_fixture_is_rejected_by_feature1_reader_in_isolated_database(tmp_path, monkeypatch):
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "scapy-config"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "scapy-cache"))
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from app.db.session import Base
    from app.models.traffic_capture import TrafficCapture
    from app.services.unidirectional import ingestion

    test_engine = create_engine(f"sqlite:///{(tmp_path / 'feature1-invalid.sqlite').as_posix()}",
                                connect_args={"check_same_thread": False})
    Base.metadata.create_all(test_engine)
    factory = sessionmaker(autocommit=False, autoflush=False, bind=test_engine)
    monkeypatch.setattr(ingestion, "SessionLocal", factory)
    monkeypatch.setattr(ingestion, "CAPTURE_STORAGE_DIR", tmp_path / "sidecars")
    capture_id = "fixture-invalid-pcap"
    invalid = tmp_path / "invalid.pcap"
    invalid.write_bytes(b"not a pcap")
    with factory() as db:
        db.add(TrafficCapture(capture_id=capture_id, file_name=invalid.name, status="UPLOADED",
                              file_size_bytes=invalid.stat().st_size))
        db.commit()
    ingestion._process_capture(capture_id, invalid, __import__("threading").Event())
    with factory() as db:
        row = db.get(TrafficCapture, capture_id)
        assert row.status == "FAILED"
        assert row.error_count >= 1
        assert "Scapy" in " ".join(row.errors) or "Pcap" in " ".join(row.errors)
    test_engine.dispose()
