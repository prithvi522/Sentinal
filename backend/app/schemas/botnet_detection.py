"""Explicit administrator settings for passive C2 beaconing indicators."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator, model_validator


Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
DeduplicationScope = Literal["source_destination", "source_destination_service"]
MAX_CONFIGURED_EVENT_REFERENCES = 250_000


class BotnetDetectionConfiguration(BaseModel):
    """No operational detection setting is defaulted or inferred."""

    model_config = ConfigDict(extra="forbid")

    enabled: StrictBool
    observation_windows_seconds: list[StrictInt] = Field(min_length=1, max_length=16)
    minimum_observation_count: int = Field(strict=True, ge=3, le=100_000)
    minimum_communication_events: int = Field(strict=True, ge=3, le=100_000)
    maximum_coefficient_of_variation: float = Field(strict=True, ge=0, le=2)
    maximum_median_absolute_deviation_ratio: float = Field(strict=True, ge=0, le=2)
    maximum_timing_jitter_seconds: float = Field(strict=True, ge=0, le=86_400)
    minimum_periodicity_score: float = Field(strict=True, ge=0, le=1)
    minimum_repeated_destination_count: int = Field(strict=True, ge=2, le=100_000)
    minimum_destination_concentration: float = Field(strict=True, ge=0, le=1)
    alert_cooldown_seconds: int = Field(strict=True, ge=0, le=86_400)
    deduplication_scope: DeduplicationScope
    metrics_publish_interval_packets: int = Field(strict=True, ge=1, le=1_000_000)
    maximum_tracked_sources: int = Field(strict=True, ge=1, le=100_000)
    maximum_communication_keys: int = Field(strict=True, ge=1, le=1_000_000)
    maximum_observations_per_key: int = Field(strict=True, ge=3, le=100_000)
    maximum_retained_alerts: int = Field(strict=True, ge=1, le=100_000)
    severity: Severity

    @field_validator("observation_windows_seconds")
    @classmethod
    def validate_windows(cls, windows: list[int]) -> list[int]:
        if not windows or len(windows) != len(set(windows)):
            raise ValueError("observation_windows_seconds must contain unique windows")
        if any(window < 1 or window > 86_400 for window in windows):
            raise ValueError("observation windows must be between 1 and 86400 seconds")
        return windows

    @model_validator(mode="after")
    def retention_covers_required_observations(self):
        if self.maximum_observations_per_key < max(
            self.minimum_observation_count, self.minimum_communication_events,
        ):
            raise ValueError("maximum_observations_per_key must retain at least the configured minimum event counts")
        if self.maximum_communication_keys * self.maximum_observations_per_key > MAX_CONFIGURED_EVENT_REFERENCES:
            raise ValueError("maximum_communication_keys × maximum_observations_per_key exceeds the bounded 250000 event-reference limit")
        if self.maximum_tracked_sources * self.maximum_observations_per_key * len(self.observation_windows_seconds) > MAX_CONFIGURED_EVENT_REFERENCES:
            raise ValueError("maximum_tracked_sources × maximum_observations_per_key × observation window count exceeds the bounded 250000 event-reference limit")
        return self
