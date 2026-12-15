"""Explicit administrator settings for passive DNS indicators."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, field_validator, model_validator


Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
MAX_DNS_WINDOWS = 16
MAX_DNS_OBSERVATIONS = 250_000


class DnsDetectionConfiguration(BaseModel):
    """No operational detection threshold is supplied by the application."""

    model_config = ConfigDict(extra="forbid", validate_default=True)

    enabled: StrictBool
    dga_enabled: StrictBool
    tunnelling_enabled: StrictBool
    # Legacy records predate query anomaly detection. It is disabled only when
    # upgrading those records; enabling it requires explicit thresholds below.
    query_anomaly_enabled: StrictBool = False
    observation_windows_seconds: list[StrictInt] = Field(min_length=1, max_length=MAX_DNS_WINDOWS)
    minimum_dns_queries: StrictInt = Field(ge=2, le=1_000_000)
    dga_entropy_threshold: float | None = Field(default=None, ge=0, le=8)
    dga_digit_ratio_threshold: float | None = Field(default=None, ge=0, le=1)
    dga_maximum_vowel_ratio: float | None = Field(default=None, ge=0, le=1)
    dga_rare_ngram_ratio_threshold: float | None = Field(default=None, ge=0, le=1)
    dga_minimum_label_length: StrictInt | None = Field(default=None, ge=1, le=63)
    dga_minimum_indicators: StrictInt | None = Field(default=None, ge=1, le=5)
    dga_minimum_severity: Severity
    tunnelling_maximum_label_length: StrictInt | None = Field(default=None, ge=1, le=63)
    tunnelling_maximum_query_length: StrictInt | None = Field(default=None, ge=1, le=253)
    tunnelling_minimum_unique_subdomains: StrictInt | None = Field(default=None, ge=2, le=1_000_000)
    tunnelling_minimum_queries_per_second: float | None = Field(default=None, gt=0, le=1_000_000)
    tunnelling_label_entropy_threshold: float | None = Field(default=None, ge=0, le=8)
    tunnelling_txt_query_proportion_threshold: float | None = Field(default=None, ge=0, le=1)
    tunnelling_minimum_indicators: StrictInt | None = Field(default=None, ge=1, le=6)
    query_anomaly_minimum_malformed_packets: StrictInt | None = Field(default=None, ge=1, le=1_000_000)
    query_anomaly_minimum_invalid_query_names: StrictInt | None = Field(default=None, ge=1, le=1_000_000)
    query_anomaly_minimum_empty_questions: StrictInt | None = Field(default=None, ge=1, le=1_000_000)
    query_anomaly_minimum_severity: Severity | None = None
    ngram_sizes: list[StrictInt] = Field(min_length=1, max_length=2)
    tunnelling_minimum_severity: Severity
    alert_cooldown_seconds: StrictInt = Field(ge=0, le=86_400)
    deduplication_scope: Literal["source_domain_category"]
    metrics_publish_interval_packets: StrictInt = Field(ge=1, le=1_000_000)
    maximum_retained_observations: StrictInt = Field(ge=100, le=MAX_DNS_OBSERVATIONS)
    maximum_retained_alerts: StrictInt = Field(ge=1, le=100_000)

    @field_validator("observation_windows_seconds")
    @classmethod
    def validate_windows(cls, values: list[int]) -> list[int]:
        if len(values) != len(set(values)) or any(value < 1 or value > 86_400 for value in values):
            raise ValueError("observation windows must be unique whole seconds from 1 to 86400")
        return sorted(values)

    @field_validator("ngram_sizes")
    @classmethod
    def validate_ngram_sizes(cls, values: list[int]) -> list[int]:
        if not values or len(values) != len(set(values)) or any(value not in {2, 3} for value in values):
            raise ValueError("ngram_sizes must contain unique supported values 2 and/or 3")
        return sorted(values)

    @field_validator(
        "dga_entropy_threshold", "dga_digit_ratio_threshold", "dga_maximum_vowel_ratio",
        "dga_rare_ngram_ratio_threshold", "dga_minimum_label_length", "dga_minimum_indicators",
    )
    @classmethod
    def require_dga_threshold_when_enabled(cls, value, info):
        if info.data.get("dga_enabled") and value is None:
            raise ValueError("field is required when dga_enabled is true")
        return value

    @field_validator(
        "tunnelling_maximum_label_length", "tunnelling_maximum_query_length",
        "tunnelling_minimum_unique_subdomains", "tunnelling_minimum_queries_per_second",
        "tunnelling_label_entropy_threshold", "tunnelling_txt_query_proportion_threshold",
        "tunnelling_minimum_indicators",
    )
    @classmethod
    def require_tunnelling_threshold_when_enabled(cls, value, info):
        if info.data.get("tunnelling_enabled") and value is None:
            raise ValueError("field is required when tunnelling_enabled is true")
        return value

    @field_validator("query_anomaly_minimum_severity")
    @classmethod
    def require_query_anomaly_severity_when_enabled(cls, value, info):
        if info.data.get("query_anomaly_enabled") and value is None:
            raise ValueError("field is required when query_anomaly_enabled is true")
        return value

    @model_validator(mode="after")
    def require_thresholds_for_enabled_detectors(self):
        anomaly_thresholds = (
            self.query_anomaly_minimum_malformed_packets,
            self.query_anomaly_minimum_invalid_query_names,
            self.query_anomaly_minimum_empty_questions,
        )
        if self.query_anomaly_enabled and not any(value is not None for value in anomaly_thresholds):
            raise ValueError("query anomaly detection requires at least one anomaly count threshold")
        if not self.enabled and (self.dga_enabled or self.tunnelling_enabled or self.query_anomaly_enabled):
            raise ValueError("enabled child detectors require enabled=true")
        if self.enabled and not (self.dga_enabled or self.tunnelling_enabled or self.query_anomaly_enabled):
            raise ValueError("at least one DNS detector must be enabled")
        return self
