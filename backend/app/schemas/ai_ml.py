"""Request contracts for the administrator-controlled Feature 9 engine."""
from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictBool, StrictFloat, StrictInt, StrictStr, field_validator, model_validator


MODEL_TYPES = ("ISOLATION_FOREST", "RANDOM_FOREST")
THREAT_CLASSES = (
    "DDOS", "BOTNET_C2", "DGA_DNS_TUNNELLING", "ENCRYPTED_TRAFFIC_ANOMALY",
        "RECONNAISSANCE", "DATA_EXFILTRATION", "ANOMALOUS_NETWORK_BEHAVIOR",
)


class AiMlConfigurationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    inference_enabled: StrictBool
    enabled_model_types: list[Literal["ISOLATION_FOREST", "RANDOM_FOREST"]] = Field(min_length=1, max_length=2)
    enabled_threat_categories: list[Literal[
        "DDOS", "BOTNET_C2", "DGA_DNS_TUNNELLING", "ENCRYPTED_TRAFFIC_ANOMALY",
        "RECONNAISSANCE", "DATA_EXFILTRATION", "ANOMALOUS_NETWORK_BEHAVIOR",
    ]]
    anomaly_threshold: StrictFloat = Field(gt=0, le=1)
    classification_minimum_raw_vote_fraction: StrictFloat = Field(gt=0, le=1)
    minimum_observations: StrictInt = Field(ge=10, le=1_000_000)
    maximum_training_observations: StrictInt = Field(ge=10, le=1_000_000)
    minimum_capture_groups: StrictInt = Field(ge=3, le=10_000)
    model_estimators: StrictInt = Field(ge=10, le=1000)
    model_max_samples: StrictInt = Field(ge=10, le=1_000_000)
    model_max_depth: StrictInt = Field(ge=1, le=64)
    inference_batch_size: StrictInt = Field(ge=1, le=4096)
    maximum_queue_size: StrictInt = Field(ge=1, le=100_000)
    model_retention: StrictInt = Field(ge=1, le=100)
    maximum_model_artifact_bytes: StrictInt = Field(ge=10_000, le=1_073_741_824)
    maximum_labelled_records: StrictInt = Field(ge=10, le=1_000_000)
    assessment_retention: StrictInt = Field(ge=100, le=1_000_000)
    alert_cooldown_seconds: StrictInt = Field(ge=0, le=86_400)
    evidence_correlation_window_seconds: StrictInt = Field(ge=1, le=86_400)
    metrics_publish_interval_vectors: StrictInt = Field(ge=1, le=1_000_000)
    random_seed: StrictInt = Field(ge=0, le=2_147_483_647)

    @field_validator("enabled_model_types", "enabled_threat_categories")
    @classmethod
    def unique_values(cls, values: list[str]) -> list[str]:
        if len(values) != len(set(values)):
            raise ValueError("values must be unique")
        return values

    @model_validator(mode="after")
    def require_inference_model(self):
        if self.maximum_training_observations < self.minimum_observations:
            raise ValueError("maximum_training_observations must be at least minimum_observations")
        if self.inference_enabled and not self.enabled_model_types:
            raise ValueError("inference_enabled requires at least one enabled model type")
        return self


class AnomalyTrainingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    capture_ids: list[StrictStr] = Field(min_length=3, max_length=500)
    dataset_version: StrictStr = Field(min_length=1, max_length=128)
    baseline_reviewed: StrictBool
    baseline_description: StrictStr = Field(min_length=20, max_length=2000)

    @field_validator("capture_ids")
    @classmethod
    def unique_captures(cls, values: list[str]) -> list[str]:
        if len(values) != len(set(values)):
            raise ValueError("capture_ids must be unique")
        return values

    @model_validator(mode="after")
    def baseline_attestation(self):
        if not self.baseline_reviewed:
            raise ValueError("baseline_reviewed must be true after administrator review")
        return self


class ClassifierTrainingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dataset_versions: list[StrictStr] = Field(min_length=1, max_length=100)
    model_version: StrictStr = Field(min_length=1, max_length=64)

    @field_validator("dataset_versions")
    @classmethod
    def unique_dataset_versions(cls, values: list[str]) -> list[str]:
        if len(values) != len(set(values)):
            raise ValueError("dataset_versions must be unique")
        return values


class DatasetSourceFileHash(BaseModel):
    model_config = ConfigDict(extra="forbid")
    file_name: StrictStr = Field(min_length=1, max_length=255)
    sha256: StrictStr = Field(pattern=r"^[a-fA-F0-9]{64}$")

    @field_validator("sha256")
    @classmethod
    def normalized_sha256(cls, value: str) -> str:
        return value.lower()


class DatasetRegistrationRequest(BaseModel):
    """Manifest metadata for independently labelled Feature 2 capture records."""

    model_config = ConfigDict(extra="forbid")
    dataset_version: StrictStr = Field(min_length=1, max_length=128)
    dataset_name: StrictStr = Field(min_length=2, max_length=255)
    original_source: StrictStr = Field(min_length=3, max_length=1000)
    data_format: Literal["FEATURE2_FLOW_JSON"]
    license_provenance: StrictStr = Field(min_length=10, max_length=4000)
    source_file_hashes: list[DatasetSourceFileHash] = Field(default_factory=list, max_length=1000)
    provenance_attested: StrictBool

    @model_validator(mode="after")
    def validate_provenance(self):
        if not self.provenance_attested:
            raise ValueError("provenance_attested must be true after administrator review")
        names = [item.file_name.casefold() for item in self.source_file_hashes]
        if len(names) != len(set(names)):
            raise ValueError("source_file_hashes file_name values must be unique")
        evidence = f"{self.original_source} {self.license_provenance}".lower()
        restricted = ("synthetic", "simulated", "attack simulator", "demo fixture", "generated test")
        if any(term in evidence for term in restricted):
            raise ValueError("Synthetic, demo, and simulated sources cannot be registered as genuine Feature 9 datasets")
        return self


class LabelledCaptureRows(BaseModel):
    model_config = ConfigDict(extra="forbid")
    capture_id: StrictStr = Field(min_length=1, max_length=64)
    flow_labels: dict[StrictStr, Literal[
        "BENIGN", "DDOS", "BOTNET_C2", "DGA_DNS_TUNNELLING",
        "ENCRYPTED_TRAFFIC_ANOMALY", "RECONNAISSANCE", "DATA_EXFILTRATION",
    ]] = Field(min_length=1, max_length=100_000)


class LabelledDatasetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    dataset_version: StrictStr = Field(min_length=1, max_length=128)
    label_source: StrictStr = Field(min_length=3, max_length=255)
    provenance_description: StrictStr = Field(min_length=20, max_length=2000)
    ground_truth_attested: StrictBool
    captures: list[LabelledCaptureRows] = Field(min_length=1, max_length=500)

    @model_validator(mode="after")
    def require_independent_ground_truth(self):
        if not self.ground_truth_attested:
            raise ValueError("ground_truth_attested must be true for independently reviewed labels")
        restricted = ("heuristic", "detector output", "rule-based", "weak supervision", "synthetic", "simulated", "demo", "attack simulator")
        evidence = f"{self.label_source} {self.provenance_description}".lower()
        if any(term in evidence for term in restricted):
            raise ValueError("Feature 3–8 detector outputs, simulated records, and weak labels cannot be used as independent ground truth")
        return self


class CancelTrainingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: StrictStr = Field(min_length=3, max_length=500)


class RejectModelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    reason: StrictStr = Field(min_length=3, max_length=1000)
