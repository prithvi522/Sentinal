"""Request contracts for one-way safety verification and hardware evidence."""
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictStr


class VerificationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: StrictStr = Field(min_length=3, max_length=500)


class ReportFinalizationRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: StrictStr = Field(min_length=10, max_length=2000)


class HardwareEvidenceSubmission(BaseModel):
    model_config = ConfigDict(extra="forbid")

    manufacturer: StrictStr | None = Field(default=None, max_length=255)
    model: StrictStr | None = Field(default=None, max_length=255)
    device_identifier: StrictStr | None = Field(default=None, max_length=255)
    sender_topology: StrictStr | None = Field(default=None, max_length=5000)
    receiver_topology: StrictStr | None = Field(default=None, max_length=5000)
    approved_connection_path: StrictStr | None = Field(default=None, max_length=5000)
    vendor_documentation_reference: StrictStr | None = Field(default=None, max_length=1000)
    physical_inspection_status: Literal["NOT_PERFORMED", "PASS", "FAIL", "UNKNOWN"] = "NOT_PERFORMED"
    independent_validation_status: Literal["NOT_PERFORMED", "PASS", "FAIL", "UNKNOWN"] = "NOT_PERFORMED"
    authorized_verifier: StrictStr | None = Field(default=None, max_length=255)
    verification_date: datetime | None = None
    evidence_references: list[StrictStr] = Field(default_factory=list, max_length=30)
    outstanding_risks: StrictStr | None = Field(default=None, max_length=10000)
    operator_attestation: StrictBool = False


class HardwareEvidenceReviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: Literal[
        "UNDER_REVIEW", "VERIFIED_BY_AUTHORIZED_REVIEW", "FAILED", "INCONCLUSIVE",
    ]
    reason: StrictStr = Field(min_length=10, max_length=4000)


class VerificationListQuery(BaseModel):
    limit: int = Field(default=25, ge=1, le=100)
    offset: int = Field(default=0, ge=0)
