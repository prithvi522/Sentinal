"""Strict request contracts for SIH incident administration and investigation."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictInt, StrictStr, field_validator


IncidentStatus = Literal[
    "NEW", "OPEN", "INVESTIGATING", "CONTAINMENT_RECOMMENDED", "RESOLVED", "CLOSED", "REOPENED",
]
CorrelationRule = Literal[
    "SHARED_FLOW_ID", "SHARED_IOC_ID", "EXPLICIT_EVIDENCE_REFERENCE",
    "SHARED_CAPTURE_IP_WITHIN_WINDOW", "SHARED_CAPTURE_DOMAIN_WITHIN_WINDOW",
    "SHARED_CAPTURE_TLS_WITHIN_WINDOW",
]
EvidenceModule = Literal[
    "FEATURE1", "FEATURE2", "FEATURE3", "FEATURE4", "FEATURE5", "FEATURE6", "FEATURE7", "FEATURE8",
    "FEATURE9", "FEATURE10",
]


class IncidentCorrelationPolicyPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    correlation_window_seconds: StrictInt = Field(ge=1, le=604800)
    max_records_per_run: StrictInt = Field(ge=1, le=50000)
    max_capture_flows_per_run: StrictInt = Field(ge=1, le=100000)
    correlation_rules: list[CorrelationRule] = Field(min_length=1, max_length=6)

    @field_validator("correlation_rules")
    @classmethod
    def unique_rules(cls, rules: list[str]) -> list[str]:
        if len(rules) != len(set(rules)):
            raise ValueError("correlation_rules must not contain duplicates")
        return rules


class CorrelationRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: StrictStr = Field(min_length=3, max_length=500)


class IncidentAssignmentPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    analyst_id: StrictInt | None
    reason: StrictStr = Field(min_length=3, max_length=500)


class IncidentStatusPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: IncidentStatus
    reason: StrictStr = Field(min_length=3, max_length=2000)


class IncidentNotePayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: StrictStr = Field(min_length=1, max_length=10000)


class IncidentEvidenceLinkPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    source_module: EvidenceModule
    source_record_id: StrictStr = Field(min_length=1, max_length=255)
    capture_id: StrictStr | None = Field(default=None, min_length=1, max_length=64)
    reason: StrictStr = Field(min_length=3, max_length=1000)


class IncidentSearchQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    q: StrictStr | None = Field(default=None, max_length=255)
    status: IncidentStatus | None = None
    severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNAVAILABLE"] | None = None
    category: StrictStr | None = Field(default=None, max_length=128)
    assigned_analyst_id: StrictInt | None = None
    start_time: StrictStr | None = Field(default=None, max_length=64)
    end_time: StrictStr | None = Field(default=None, max_length=64)
