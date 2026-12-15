"""Explicit administrator settings for passive transfer anomaly indicators."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, field_validator


Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]


class ExfiltrationDetectionConfiguration(BaseModel):
    """All operational thresholds and bounds must be supplied by an administrator."""

    model_config = ConfigDict(extra="forbid")

    enabled: StrictBool
    observation_windows_seconds: list[StrictInt] = Field(min_length=1, max_length=16)
    minimum_observation_count: StrictInt = Field(ge=2, le=1_000_000)
    minimum_outbound_bytes: StrictInt = Field(ge=1, le=2**63 - 1)
    minimum_outbound_bytes_per_second: StrictFloat = Field(gt=0, le=1e15)
    outbound_to_inbound_ratio_threshold: StrictFloat = Field(ge=1, le=1e12)
    destination_concentration_threshold: StrictFloat = Field(gt=0, le=1)
    minimum_repeated_large_transfers: StrictInt = Field(ge=2, le=100_000)
    burst_minimum_outbound_bytes: StrictInt = Field(ge=1, le=2**63 - 1)
    burst_maximum_duration_seconds: StrictInt = Field(ge=1, le=86_400)
    minimum_baseline_samples: StrictInt = Field(ge=3, le=100_000)
    baseline_deviation_multiplier: StrictFloat = Field(gt=0, le=1_000_000)
    alert_cooldown_seconds: StrictInt = Field(ge=0, le=86_400)
    deduplication_scope: Literal["source_destination_category"]
    metrics_publish_interval_packets: StrictInt = Field(ge=1, le=1_000_000)
    maximum_tracked_flows: StrictInt = Field(ge=100, le=250_000)
    maximum_retained_observations: StrictInt = Field(ge=100, le=250_000)
    maximum_retained_alerts: StrictInt = Field(ge=1, le=100_000)
    maximum_retained_runs: StrictInt = Field(ge=1, le=100_000)
    volume_severity: Severity
    byte_rate_severity: Severity
    asymmetry_severity: Severity
    repeated_transfer_severity: Severity
    destination_concentration_severity: Severity
    baseline_deviation_severity: Severity
    burst_severity: Severity

    @field_validator("observation_windows_seconds")
    @classmethod
    def validate_windows(cls, windows: list[int]) -> list[int]:
        if len(windows) != len(set(windows)):
            raise ValueError("observation_windows_seconds must contain unique windows")
        if any(window < 1 or window > 86_400 for window in windows):
            raise ValueError("observation windows must be whole seconds from 1 to 86400")
        return sorted(windows)

    @field_validator(
        "minimum_outbound_bytes_per_second", "outbound_to_inbound_ratio_threshold",
        "destination_concentration_threshold", "baseline_deviation_multiplier",
    )
    @classmethod
    def validate_finite_thresholds(cls, value: float) -> float:
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("threshold must be a finite number")
        return value

