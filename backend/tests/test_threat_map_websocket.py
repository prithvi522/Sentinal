import asyncio
from types import SimpleNamespace

from app.models.threat_intelligence_ioc import ThreatIntelCorrelationJob
from app.services import sih_threat_intelligence
from app.services.sih_threat_intelligence import SihThreatIntelligence
from app.services.websocket_manager import ws_manager


def test_confirmed_feature10_completion_publishes_map_invalidation(monkeypatch):
    job = SimpleNamespace(state="COMPLETED", matches=1)

    class FakeSession:
        def get(self, model, job_id):
            assert model is ThreatIntelCorrelationJob
            assert job_id == "job-1"
            return job

        def close(self):
            pass

    messages = []

    async def broadcast(message):
        messages.append(message)

    monkeypatch.setattr(sih_threat_intelligence, "SessionLocal", FakeSession)
    monkeypatch.setattr(ws_manager, "broadcast_json", broadcast)
    asyncio.run(SihThreatIntelligence()._publish_map_refresh_if_confirmed("job-1"))

    assert messages == [{
        "type": "threat_map_refresh",
        "channel": "threat_map_refresh",
        "payload": {"source_module": "FEATURE10", "job_id": "job-1"},
    }]


def test_feature10_without_confirmed_matches_does_not_publish_map_event(monkeypatch):
    job = SimpleNamespace(state="COMPLETED", matches=0)

    class FakeSession:
        def get(self, model, job_id):
            return job

        def close(self):
            pass

    async def unexpected_broadcast(_message):
        raise AssertionError("no confirmed match should emit a map update")

    monkeypatch.setattr(sih_threat_intelligence, "SessionLocal", FakeSession)
    monkeypatch.setattr(ws_manager, "broadcast_json", unexpected_broadcast)
    asyncio.run(SihThreatIntelligence()._publish_map_refresh_if_confirmed("job-2"))
