"""Validated administrator configuration for the SIH26145 DDoS detector."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
DeduplicationScope = Literal["destination_category", "source_destination_category"]
SUPPORTED_WINDOWS_SECONDS = {1, 5, 10, 60}


class _DetectorBase(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool
    minimum_packets: int | None = Field(default=None, ge=1)
    severity: Severity | None = None

    @model_validator(mode="after")
    def require_common_fields_when_enabled(self):
        if self.enabled and (self.minimum_packets is None or self.severity is None):
            raise ValueError("enabled detectors require minimum_packets and severity")
        return self


class VolumetricThresholds(_DetectorBase):
    minimum_packets_per_second: float | None = Field(default=None, gt=0)
    minimum_bytes_per_second: float | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def require_rate_threshold(self):
        if self.enabled and self.minimum_packets_per_second is None and self.minimum_bytes_per_second is None:
            raise ValueError("volumetric detection requires a packet-rate or byte-rate threshold")
        return self


class SynFloodThresholds(_DetectorBase):
    minimum_syn_packets_per_second: float | None = Field(default=None, gt=0)
    minimum_syn_ratio: float | None = Field(default=None, gt=0, le=1)

    @model_validator(mode="after")
    def require_syn_thresholds(self):
        if self.enabled and (self.minimum_syn_packets_per_second is None or self.minimum_syn_ratio is None):
            raise ValueError("SYN flood detection requires minimum_syn_packets_per_second and minimum_syn_ratio")
        return self


class UdpFloodThresholds(_DetectorBase):
    minimum_udp_packets_per_second: float | None = Field(default=None, gt=0)
    minimum_udp_bytes_per_second: float | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def require_udp_rate_threshold(self):
        if self.enabled and self.minimum_udp_packets_per_second is None and self.minimum_udp_bytes_per_second is None:
            raise ValueError("UDP flood detection requires a UDP packet-rate or byte-rate threshold")
        return self


class FanInThresholds(_DetectorBase):
    minimum_unique_sources: int | None = Field(default=None, ge=2)
    minimum_packets_per_second: float | None = Field(default=None, gt=0)
    minimum_bytes_per_second: float | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def require_fanin_threshold(self):
        if self.enabled and self.minimum_unique_sources is None:
            raise ValueError("destination fan-in detection requires minimum_unique_sources")
        return self


class DestinationConcentrationThresholds(_DetectorBase):
    minimum_destination_share: float | None = Field(default=None, gt=0, le=1)

    @model_validator(mode="after")
    def require_share(self):
        if self.enabled and self.minimum_destination_share is None:
            raise ValueError("destination concentration detection requires minimum_destination_share")
        return self


class FlowSurgeThresholds(_DetectorBase):
    minimum_flows_per_second: float | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def require_flow_rate(self):
        if self.enabled and self.minimum_flows_per_second is None:
            raise ValueError("flow surge detection requires minimum_flows_per_second")
        return self


class SourceDistributionThresholds(_DetectorBase):
    minimum_unique_sources: int | None = Field(default=None, ge=2)
    minimum_entropy_bits: float | None = Field(default=None, ge=0)
    maximum_top_source_share: float | None = Field(default=None, gt=0, le=1)

    @model_validator(mode="after")
    def require_distribution_threshold(self):
        if self.enabled and self.minimum_unique_sources is None:
            raise ValueError("source distribution detection requires minimum_unique_sources")
        if self.enabled and self.minimum_entropy_bits is None and self.maximum_top_source_share is None:
            raise ValueError("source distribution detection requires an entropy or top-source threshold")
        return self


class UdpReflectionThresholds(_DetectorBase):
    service_source_ports: list[int] | None = None
    minimum_unique_destinations: int | None = Field(default=None, ge=2)
    minimum_bytes_per_second: float | None = Field(default=None, gt=0)

    @model_validator(mode="after")
    def require_reflection_thresholds(self):
        if self.enabled:
            if not self.service_source_ports:
                raise ValueError("UDP reflection indicators require configured service_source_ports")
            if any(port < 1 or port > 65535 for port in self.service_source_ports):
                raise ValueError("service_source_ports values must be between 1 and 65535")
            if self.minimum_packets is None or self.minimum_unique_destinations is None or self.minimum_bytes_per_second is None:
                raise ValueError("UDP reflection indicators require minimum_packets, minimum_unique_destinations, and minimum_bytes_per_second")
        return self


class BaselineBurstThresholds(_DetectorBase):
    baseline_minimum_samples: int | None = Field(default=None, ge=2)
    minimum_rate_multiplier: float | None = Field(default=None, gt=1)

    @model_validator(mode="after")
    def require_baseline_thresholds(self):
        if self.enabled and (self.baseline_minimum_samples is None or self.minimum_rate_multiplier is None):
            raise ValueError("baseline burst detection requires baseline_minimum_samples and minimum_rate_multiplier")
        return self


class DdosConfigurationPayload(BaseModel):
    """No operational threshold has a source-code default; admins provide each enabled rule."""
    model_config = ConfigDict(extra="forbid")

    observation_windows_seconds: list[int]
    alert_cooldown_seconds: int = Field(ge=0, le=86400)
    deduplication_scope: DeduplicationScope
    metrics_publish_interval_packets: int = Field(
        strict=True, ge=1, le=1000000,
        description="Required positive packet count for incremental metrics publication (maximum 1,000,000).",
    )
    volumetric: VolumetricThresholds | None = None
    syn_flood: SynFloodThresholds | None = None
    udp_flood: UdpFloodThresholds | None = None
    destination_fan_in: FanInThresholds | None = None
    destination_concentration: DestinationConcentrationThresholds | None = None
    flow_surge: FlowSurgeThresholds | None = None
    source_distribution: SourceDistributionThresholds | None = None
    udp_reflection_indicator: UdpReflectionThresholds | None = None
    baseline_burst: BaselineBurstThresholds | None = None

    @field_validator("observation_windows_seconds")
    @classmethod
    def validate_observation_windows(cls, windows: list[int]) -> list[int]:
        if not windows or len(windows) != len(set(windows)):
            raise ValueError("observation_windows_seconds must contain unique supported windows")
        if any(window not in SUPPORTED_WINDOWS_SECONDS for window in windows):
            raise ValueError("supported observation windows are 1, 5, 10, and 60 seconds")
        return windows

    @model_validator(mode="after")
    def validate_enabled_detector(self):
        if not any(getattr(self, name) is not None and getattr(self, name).enabled for name in (
            "volumetric", "syn_flood", "udp_flood", "destination_fan_in",
            "destination_concentration", "flow_surge", "source_distribution",
            "udp_reflection_indicator", "baseline_burst",
        )):
            raise ValueError("at least one detector must be enabled and configured")
        return self


class DdosConfigurationResponse(BaseModel):
    configured: bool
    configuration_valid: bool
    configuration_version: int | None = None
    configuration: DdosConfigurationPayload | None = None
    errors: list[str] = Field(default_factory=list)

