"""Administrator-controlled configuration for passive reconnaissance indicators."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


Severity = Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"]
SUPPORTED_WINDOWS_SECONDS = {1, 5, 10, 60}


class _Rule(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool
    minimum_packets: int | None = Field(default=None, strict=True, ge=1, le=10_000_000)
    severity: Severity | None = None

    @model_validator(mode="after")
    def enabled_rule_has_common_values(self):
        if self.enabled and (self.minimum_packets is None or self.severity is None):
            raise ValueError("enabled rules require minimum_packets and severity")
        return self


class TcpPortScanRule(_Rule):
    minimum_unique_destination_ports: int | None = Field(default=None, strict=True, ge=2, le=65535)
    minimum_port_exploration_rate: float | None = Field(default=None, gt=0, le=65535)

    @model_validator(mode="after")
    def has_port_threshold(self):
        if self.enabled and self.minimum_unique_destination_ports is None and self.minimum_port_exploration_rate is None:
            raise ValueError("TCP port scanning requires a unique-port count or port-exploration rate threshold")
        return self


class HorizontalScanRule(_Rule):
    minimum_unique_destination_hosts: int | None = Field(default=None, strict=True, ge=2, le=10_000_000)
    minimum_host_exploration_rate: float | None = Field(default=None, gt=0, le=10_000_000)
    minimum_dominant_destination_port_share: float | None = Field(default=None, gt=0, le=1)

    @model_validator(mode="after")
    def has_host_threshold(self):
        if self.enabled and self.minimum_unique_destination_hosts is None and self.minimum_host_exploration_rate is None:
            raise ValueError("horizontal scanning requires a unique-host count or host-exploration rate threshold")
        return self


class VerticalScanRule(_Rule):
    minimum_unique_destination_ports: int | None = Field(default=None, strict=True, ge=2, le=65535)
    minimum_port_exploration_rate: float | None = Field(default=None, gt=0, le=65535)

    @model_validator(mode="after")
    def has_port_threshold(self):
        if self.enabled and self.minimum_unique_destination_ports is None and self.minimum_port_exploration_rate is None:
            raise ValueError("vertical scanning requires a unique-port count or port-exploration rate threshold")
        return self


class UdpScanRule(_Rule):
    minimum_unique_destination_ports: int | None = Field(default=None, strict=True, ge=2, le=65535)
    minimum_unique_destination_hosts: int | None = Field(default=None, strict=True, ge=2, le=10_000_000)
    minimum_port_entropy_bits: float | None = Field(default=None, ge=0, le=16)

    @model_validator(mode="after")
    def has_udp_threshold(self):
        if self.enabled and all(value is None for value in (
            self.minimum_unique_destination_ports,
            self.minimum_unique_destination_hosts,
            self.minimum_port_entropy_bits,
        )):
            raise ValueError("UDP scanning requires at least one configured port, host, or entropy threshold")
        return self


class HostDiscoveryRule(_Rule):
    minimum_unique_destination_hosts: int | None = Field(default=None, strict=True, ge=2, le=10_000_000)
    minimum_host_exploration_rate: float | None = Field(default=None, gt=0, le=10_000_000)
    protocols: list[str] | None = Field(default=None, min_length=1, max_length=16)

    @field_validator("protocols")
    @classmethod
    def normalize_protocols(cls, protocols: list[str] | None) -> list[str] | None:
        if protocols is None:
            return None
        normalized = [item.strip().upper() for item in protocols]
        if any(not item or len(item) > 16 for item in normalized) or len(set(normalized)) != len(normalized):
            raise ValueError("protocols must contain unique non-empty protocol names")
        return normalized

    @model_validator(mode="after")
    def has_host_threshold(self):
        if self.enabled:
            if self.minimum_unique_destination_hosts is None and self.minimum_host_exploration_rate is None:
                raise ValueError("host discovery requires a unique-host count or host-exploration rate threshold")
            if not self.protocols:
                raise ValueError("host discovery requires explicitly selected observed protocols")
        return self


class ReconConfigurationPayload(BaseModel):
    """No detector threshold or observation interval has a production default."""
    model_config = ConfigDict(extra="forbid")

    observation_windows_seconds: list[int]
    alert_cooldown_seconds: int = Field(strict=True, ge=0, le=86400)
    deduplication_scope: Literal["source_category", "source_destination_category"]
    metrics_publish_interval_packets: int = Field(strict=True, ge=1, le=1_000_000)
    tcp_port_scan: TcpPortScanRule | None = None
    horizontal_scan: HorizontalScanRule | None = None
    vertical_scan: VerticalScanRule | None = None
    udp_scan: UdpScanRule | None = None
    host_discovery: HostDiscoveryRule | None = None

    @field_validator("observation_windows_seconds")
    @classmethod
    def validate_windows(cls, windows: list[int]) -> list[int]:
        if not windows or len(windows) != len(set(windows)):
            raise ValueError("observation_windows_seconds must contain unique supported windows")
        if any(window not in SUPPORTED_WINDOWS_SECONDS for window in windows):
            raise ValueError("supported observation windows are 1, 5, 10, and 60 seconds")
        return windows

    @model_validator(mode="after")
    def require_enabled_detector(self):
        rules = (self.tcp_port_scan, self.horizontal_scan, self.vertical_scan, self.udp_scan, self.host_discovery)
        if not any(rule is not None and rule.enabled for rule in rules):
            raise ValueError("at least one reconnaissance detector must be enabled and configured")
        return self

