"""Strict administrator and query contracts for SIH Feature 10."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, field_validator, model_validator


IocType = Literal["IPV4", "IPV6", "CIDR", "DOMAIN", "URL", "MD5", "SHA1", "SHA256", "JA3", "JA3S", "JA4"]
ImportFormat = Literal["AUTO", "STIX", "JSON", "CSV"]
ThreatIntelProvider = Literal["threatfox", "virustotal", "abuseipdb", "shodan"]
CorrelationStatus = Literal[
    "MATCH_CONFIRMED", "NO_MATCH", "INSUFFICIENT_DATA", "INTELLIGENCE_UNAVAILABLE",
    "IOC_EXPIRED", "IOC_INVALID", "IOC_NOT_VALID_AT_EVENT_TIME",
]


class ThreatIntelConfigurationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    max_upload_bytes: StrictInt = Field(ge=1024, le=100_000_000)
    max_records_per_import: StrictInt = Field(ge=1, le=250_000)
    correlation_batch_size: StrictInt = Field(ge=1, le=1000)
    max_correlations_per_run: StrictInt = Field(ge=100, le=1_000_000)
    correlation_retention_days: StrictInt = Field(ge=1, le=3650)
    import_history_retention_days: StrictInt = Field(ge=1, le=3650)
    invalid_ioc_retention_days: StrictInt = Field(ge=1, le=3650)
    expired_ioc_retention_days: StrictInt = Field(ge=1, le=3650)
    external_enrichment_enabled: StrictBool = False
    external_provider_allowlist: list[ThreatIntelProvider] = Field(default_factory=list, max_length=4)
    external_ioc_allowlist: list[StrictStr] = Field(default_factory=list, max_length=500)
    external_requests_per_minute: StrictInt = Field(default=0, ge=0, le=60)

    @field_validator("external_provider_allowlist")
    @classmethod
    def unique_providers(cls, values: list[str]) -> list[str]:
        if len(values) != len(set(values)):
            raise ValueError("external_provider_allowlist must not contain duplicates")
        return values

    @field_validator("external_ioc_allowlist")
    @classmethod
    def valid_ioc_ids(cls, values: list[str]) -> list[str]:
        if any(not value.strip() or value != value.strip() or len(value) > 64 for value in values):
            raise ValueError("external_ioc_allowlist must contain non-empty IOC identifiers of at most 64 characters")
        if len(values) != len(set(values)):
            raise ValueError("external_ioc_allowlist must not contain duplicates")
        return values

    @model_validator(mode="after")
    def validate_external_policy(self):
        if self.external_enrichment_enabled and not self.external_provider_allowlist:
            raise ValueError("external_provider_allowlist is required when external enrichment is enabled")
        if self.external_enrichment_enabled and not self.external_ioc_allowlist:
            raise ValueError("external_ioc_allowlist is required when external enrichment is enabled")
        if self.external_enrichment_enabled and self.external_requests_per_minute < 1:
            raise ValueError("external_requests_per_minute must be positive when external enrichment is enabled")
        return self


class FeedStatePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: StrictBool


class CsvColumnMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: StrictStr = Field(min_length=1, max_length=255)
    ioc_type: StrictStr = Field(min_length=1, max_length=255)
    source_reference: StrictStr | None = Field(default=None, max_length=255)
    first_seen: StrictStr | None = Field(default=None, max_length=255)
    last_seen: StrictStr | None = Field(default=None, max_length=255)
    expires_at: StrictStr | None = Field(default=None, max_length=255)
    confidence: StrictStr | None = Field(default=None, max_length=255)
    severity: StrictStr | None = Field(default=None, max_length=255)


class CorrelationRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    capture_id: StrictStr = Field(min_length=1, max_length=64)
    analysis_mode: Literal["PCAP_REPLAY", "HISTORICAL_ANALYSIS"] = "PCAP_REPLAY"
    start_at: datetime | None = None
    end_at: datetime | None = None

    @model_validator(mode="after")
    def validate_time_range(self):
        if self.analysis_mode == "PCAP_REPLAY" and (self.start_at is not None or self.end_at is not None):
            raise ValueError("start_at and end_at are supported only for HISTORICAL_ANALYSIS")
        if self.analysis_mode == "HISTORICAL_ANALYSIS" and self.start_at is None:
            raise ValueError("HISTORICAL_ANALYSIS requires explicit start_at and end_at values")
        if (self.start_at is None) != (self.end_at is None):
            raise ValueError("start_at and end_at must be supplied together")
        if self.start_at is not None and self.end_at is not None and self.end_at <= self.start_at:
            raise ValueError("end_at must be after start_at")
        return self


class ProviderLookupRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    ioc_id: StrictStr = Field(min_length=1, max_length=64)


class CancelCorrelationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: StrictStr = Field(min_length=3, max_length=500)

