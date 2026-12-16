"""Strict administrator and query contracts for SIH Feature 10."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr


IocType = Literal["IPV4", "IPV6", "DOMAIN", "URL", "MD5", "SHA1", "SHA256", "JA3", "JA3S", "JA4"]
ImportFormat = Literal["AUTO", "STIX", "JSON", "CSV"]
CorrelationStatus = Literal[
    "MATCH_CONFIRMED", "NO_MATCH", "INSUFFICIENT_DATA", "INTELLIGENCE_UNAVAILABLE",
    "IOC_EXPIRED", "IOC_INVALID",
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


class CancelCorrelationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: StrictStr = Field(min_length=3, max_length=500)

