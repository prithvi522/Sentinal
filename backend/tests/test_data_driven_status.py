from __future__ import annotations

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.session import Base
from app.services.security_dashboard import SecurityDashboard
from app.services.threat_predictor import predict_threat
from app.services.unidirectional.engine import PassiveTrafficEngine


def test_threat_forecast_is_unavailable_without_records_or_explicit_input(tmp_path):
    database = create_engine(f"sqlite:///{tmp_path / 'empty.sqlite'}")
    Base.metadata.create_all(database)
    session = sessionmaker(bind=database)()
    try:
        result = predict_threat(session)
        assert result["available"] is False
        assert result["probability_score"] is None
        assert result["severity"] == "UNAVAILABLE"
        assert result["prediction_cards"] == []
    finally:
        session.close()
        database.dispose()


def test_explicit_zero_telemetry_is_distinguished_from_no_input(tmp_path):
    database = create_engine(f"sqlite:///{tmp_path / 'telemetry.sqlite'}")
    Base.metadata.create_all(database)
    session = sessionmaker(bind=database)()
    try:
        result = predict_threat(session, {"failed_logins": 0, "suspicious_ips": 0, "active_threats": 0})
        assert result["available"] is True
        assert result["source"] == "operator_supplied_telemetry"
        assert result["probability_score"] == 0
        assert result["method"] == "local_rule_thresholds"
    finally:
        session.close()
        database.dispose()


def test_empty_engine_does_not_report_invented_rates_or_workers():
    overview = PassiveTrafficEngine().overview()
    assert overview["traffic"]["packets_per_second"] is None
    assert overview["traffic"]["bytes_per_second"] is None
    assert overview["traffic"]["flows_per_second"] is None
    assert overview["pipeline"]["workers"] == 0
    assert overview["source_status"]["state"] == "UNAVAILABLE"


def test_security_score_is_unavailable_without_scans_or_events():
    assert SecurityDashboard.derive_security_score(0, None, 0) is None


def test_security_score_formula_uses_supplied_database_counts():
    assert SecurityDashboard.derive_security_score(1, 60, 4) == 48
