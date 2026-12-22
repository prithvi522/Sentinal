from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field, field_validator
from typing import Literal


class PromptAnalysisRequest(BaseModel):
    prompt: str


class LogEntry(BaseModel):
    timestamp: datetime
    source_ip: str
    action: str
    status: str
    user_agent: str


class ThreatHuntRequest(BaseModel):
    logs: list[LogEntry]


class IncidentPlanRequest(BaseModel):
    threat_type: str
    severity: str
    context: str


class CopilotMessage(BaseModel):
    role: str
    content: str


class CopilotChatRequest(BaseModel):
    message: str
    context: dict | None = None
    history: list[CopilotMessage] | None = None
    provider: str | None = None


class CopilotCapabilityRunRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    capability_id: Literal[
        "alert_explanation", "flow_investigation", "ip_reputation_investigation",
        "domain_reputation_investigation", "hash_ioc_investigation", "ioc_correlation",
        "ddos_investigation", "reconnaissance_investigation", "botnet_beaconing_investigation",
        "dns_anomaly_investigation", "tls_fingerprint_investigation", "encrypted_session_risk",
        "exfiltration_investigation", "mitre_attack_mapping", "incident_timeline",
        "threat_hunting_query", "incident_evidence_summary", "security_report_generation",
        "passive_response_recommendations",
    ]
    subject_value: str | None = Field(default=None, max_length=2048)
    filters: dict[str, str] = Field(default_factory=dict, max_length=5)

    @field_validator("filters")
    @classmethod
    def validate_filter_values(cls, values: dict[str, str]) -> dict[str, str]:
        if any(not key or len(key) > 64 or len(value) > 256 for key, value in values.items()):
            raise ValueError("Filter names and values exceed the supported length.")
        return values


class VulnerabilityAnalysisRequest(BaseModel):
    filename: str
    content: str


class ThreatIntelRequest(BaseModel):
    indicator: str
    kind: str = "ip"
    user_agent: str | None = None


class PhishingAnalysisRequest(BaseModel):
    content: str


class LogAnalysisRequest(BaseModel):
    logs: str | list[str]


class MalwareAnalysisRequest(BaseModel):
    content: str
    filename: str | None = None
