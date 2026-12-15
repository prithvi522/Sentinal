"""Administrator configuration and local fingerprint-intelligence schemas."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator, model_validator


Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class EncryptedTrafficConfiguration(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_default=True)

    enabled: StrictBool
    tls_enabled: StrictBool
    quic_enabled: StrictBool
    fingerprint_analysis_enabled: StrictBool
    ja3_enabled: StrictBool
    ja3s_enabled: StrictBool
    ja4_enabled: StrictBool
    behavior_analysis_enabled: StrictBool
    observation_windows_seconds: list[StrictInt] = Field(min_length=1, max_length=16)
    minimum_observation_count: StrictInt = Field(ge=2, le=1_000_000)
    maximum_tracked_flows: StrictInt = Field(ge=100, le=250_000)
    maximum_retained_observations: StrictInt = Field(ge=100, le=250_000)
    maximum_retained_alerts: StrictInt = Field(ge=1, le=100_000)
    alert_cooldown_seconds: StrictInt = Field(ge=0, le=86_400)
    deduplication_scope: Literal["directional_flow_category"]
    metrics_publish_interval_packets: StrictInt = Field(ge=1, le=1_000_000)
    rare_fingerprint_maximum_occurrences: StrictInt | None = Field(default=None, ge=1, le=1_000_000)
    fingerprint_severity: Severity | None = None
    metadata_anomaly_analysis_enabled: StrictBool
    tls_metadata_anomaly_minimum_observations: StrictInt | None = Field(default=None, ge=1, le=1_000_000)
    tls_metadata_anomaly_severity: Severity | None = None
    minimum_packets_for_behavior: StrictInt | None = Field(default=None, ge=2, le=1_000_000)
    packet_size_cv_threshold: float | None = Field(default=None, ge=0, le=100_000)
    interarrival_cv_threshold: float | None = Field(default=None, ge=0, le=100_000)
    destination_concentration_threshold: float | None = Field(default=None, ge=0, le=1)
    behavior_severity: Severity | None = None
    quic_metadata_anomaly_minimum_observations: StrictInt | None = Field(default=None, ge=1, le=1_000_000)
    quic_severity: Severity | None = None

    @field_validator("observation_windows_seconds")
    @classmethod
    def validate_windows(cls, value: list[int]) -> list[int]:
        if len(value) != len(set(value)) or any(item < 1 or item > 86_400 for item in value):
            raise ValueError("observation windows must be unique whole seconds from 1 to 86400")
        return sorted(value)

    @field_validator("packet_size_cv_threshold", "interarrival_cv_threshold", "destination_concentration_threshold")
    @classmethod
    def reject_non_finite_floats(cls, value):
        if value is not None and (value != value or value in (float("inf"), float("-inf"))):
            raise ValueError("threshold must be a finite number")
        return value

    @model_validator(mode="after")
    def validate_detector_requirements(self):
        if self.enabled != (self.tls_enabled or self.quic_enabled or self.behavior_analysis_enabled):
            raise ValueError("enabled must be true exactly when at least one traffic detector is enabled")
        if self.fingerprint_analysis_enabled and not self.tls_enabled:
            raise ValueError("fingerprint analysis requires tls_enabled=true")
        if (self.ja3_enabled or self.ja3s_enabled or self.ja4_enabled) and not self.fingerprint_analysis_enabled:
            raise ValueError("JA3/JA3S/JA4 calculation requires fingerprint_analysis_enabled=true")
        if self.fingerprint_analysis_enabled and (self.rare_fingerprint_maximum_occurrences is None or self.fingerprint_severity is None):
            raise ValueError("fingerprint analysis requires an explicit rarity threshold and severity")
        if self.metadata_anomaly_analysis_enabled and (not self.tls_enabled or self.tls_metadata_anomaly_minimum_observations is None or self.tls_metadata_anomaly_severity is None):
            raise ValueError("TLS metadata anomaly analysis requires TLS enabled plus an explicit count threshold and severity")
        behavior_values = (self.minimum_packets_for_behavior, self.packet_size_cv_threshold,
                           self.interarrival_cv_threshold, self.destination_concentration_threshold,
                           self.behavior_severity)
        if self.behavior_analysis_enabled and any(item is None for item in behavior_values):
            raise ValueError("behavior analysis requires explicit packet-count, packet-size, timing, concentration thresholds, and severity")
        if self.quic_enabled and (self.quic_metadata_anomaly_minimum_observations is None or self.quic_severity is None):
            raise ValueError("QUIC analysis requires an explicit metadata anomaly count threshold and severity")
        return self


class FingerprintIntelligenceRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")

    fingerprint_type: Literal["JA3", "JA3S", "JA4"]
    fingerprint_value: str = Field(min_length=1, max_length=256)
    source: str = Field(min_length=1, max_length=200)
    dataset_version: str = Field(min_length=1, max_length=100)
    known_application_label: str = Field(min_length=1, max_length=200)
    provenance: str = Field(min_length=1, max_length=1000)
    reliability: float = Field(ge=0, le=1)

    @field_validator("reliability")
    @classmethod
    def validate_finite_reliability(cls, value: float) -> float:
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("reliability must be a finite value from 0 to 1")
        return value
