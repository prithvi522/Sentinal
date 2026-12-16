"""Strict administrator-controlled contracts for Feature 12 benchmarking."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator


SourceClassification = Literal[
    "REAL_PCAP", "REAL_PCAPNG", "LIVE_CAPTURE", "SYNTHETIC_FIXTURE", "ISOLATED_TEST", "SOURCE_UNVERIFIED",
]
RunnableSourceClassification = Literal["REAL_PCAP", "REAL_PCAPNG", "LIVE_CAPTURE", "SYNTHETIC_FIXTURE"]
FeatureCode = Literal[
    "FEATURE1", "FEATURE2", "FEATURE3", "FEATURE4", "FEATURE5", "FEATURE6",
    "FEATURE7", "FEATURE8", "FEATURE9", "FEATURE10", "FEATURE11",
]
BenchmarkStage = Literal["METADATA_SCAN", "FEATURE2_EXTRACTION", "LIVE_CAPTURE_SNAPSHOT", "EXISTING_RUNTIME_METRICS"]


class BenchmarkConfigurationPayload(BaseModel):
    model_config = ConfigDict(extra="forbid")

    maximum_records_per_run: StrictInt = Field(ge=1, le=100_000)
    maximum_duration_seconds: StrictInt = Field(ge=1, le=3600)
    progress_update_interval_records: StrictInt = Field(ge=1, le=10_000)
    resource_sample_interval_ms: StrictInt = Field(ge=100, le=10_000)

    @model_validator(mode="after")
    def progress_interval_fits(self):
        if self.progress_update_interval_records > self.maximum_records_per_run:
            raise ValueError("progress_update_interval_records cannot exceed maximum_records_per_run")
        return self


class BenchmarkStartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_classification: RunnableSourceClassification
    capture_id: StrictStr | None = Field(default=None, min_length=1, max_length=64)
    feature_code: FeatureCode
    stages: list[BenchmarkStage] = Field(min_length=1, max_length=4)
    record_limit: StrictInt = Field(ge=1, le=100_000)
    duration_seconds: StrictInt = Field(ge=1, le=3600)

    @model_validator(mode="after")
    def validate_source_and_stages(self):
        if len(self.stages) != len(set(self.stages)):
            raise ValueError("stages must not contain duplicates")
        stages = set(self.stages)
        if self.source_classification in {"REAL_PCAP", "REAL_PCAPNG"}:
            if not self.capture_id:
                raise ValueError("capture_id is required for real PCAP benchmarks")
            if self.feature_code == "FEATURE1" and stages != {"METADATA_SCAN"}:
                raise ValueError("Feature 1 capture benchmarks support METADATA_SCAN only")
            if self.feature_code == "FEATURE2" and not {"METADATA_SCAN", "FEATURE2_EXTRACTION"}.issuperset(stages):
                raise ValueError("Feature 2 capture benchmarks support metadata scan and extraction stages")
            if self.feature_code not in {"FEATURE1", "FEATURE2"} and stages != {"EXISTING_RUNTIME_METRICS"}:
                raise ValueError("Features 3-11 can only snapshot matching, already-exposed runtime metrics")
        elif self.source_classification == "SYNTHETIC_FIXTURE":
            if self.capture_id is not None:
                raise ValueError("capture_id must be omitted for synthetic fixtures")
            if self.feature_code != "FEATURE2" or stages != {"FEATURE2_EXTRACTION"}:
                raise ValueError("synthetic fixtures currently benchmark the isolated Feature 2 extractor only")
        elif self.source_classification == "LIVE_CAPTURE":
            if self.feature_code != "FEATURE1":
                raise ValueError("live sampling currently measures passive capture counters only; per-feature extraction timings are unavailable")
            if stages != {"LIVE_CAPTURE_SNAPSHOT"}:
                raise ValueError("live capture runs support LIVE_CAPTURE_SNAPSHOT only")
        return self


class BenchmarkComparisonRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    baseline_run_id: StrictStr = Field(min_length=1, max_length=64)
    candidate_run_id: StrictStr = Field(min_length=1, max_length=64)

    @model_validator(mode="after")
    def require_distinct_runs(self):
        if self.baseline_run_id == self.candidate_run_id:
            raise ValueError("baseline_run_id and candidate_run_id must refer to different runs")
        return self

