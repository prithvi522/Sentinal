"""Strict administrator-controlled contracts for Feature 12 benchmarking."""
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, StrictInt, StrictStr, model_validator


SourceClassification = Literal[
    "REAL_PCAP", "REAL_PCAPNG", "LIVE_CAPTURE", "SYNTHETIC_BENCHMARK", "SYNTHETIC_PIPELINE_BENCHMARK",
    "REAL_PCAP_PIPELINE", "SYNTHETIC_FIXTURE", "ISOLATED_TEST", "SOURCE_UNVERIFIED",
]
RunnableSourceClassification = Literal[
    "REAL_PCAP", "REAL_PCAPNG", "LIVE_CAPTURE", "SYNTHETIC_BENCHMARK",
    "SYNTHETIC_PIPELINE_BENCHMARK", "REAL_PCAP_PIPELINE", "SYNTHETIC_FIXTURE",
]
FeatureCode = Literal[
    "FEATURE1", "FEATURE2", "FEATURE3", "FEATURE4", "FEATURE5", "FEATURE6",
    "FEATURE7", "FEATURE8", "FEATURE9", "FEATURE10", "FEATURE11", "END_TO_END",
]
BenchmarkStage = Literal[
    "METADATA_SCAN", "FEATURE2_EXTRACTION", "LIVE_CAPTURE_SNAPSHOT", "EXISTING_RUNTIME_METRICS",
    "PCAP_PARSER", "FEATURE1_INGESTION", "FEATURE3_DETECTION", "FEATURE4_DETECTION",
    "FEATURE5_DETECTION", "FEATURE6_DETECTION", "FEATURE7_DETECTION", "FEATURE8_DETECTION",
    "ALERT_PERSISTENCE", "FEATURE11_INCIDENT_CORRELATION", "END_TO_END_REPLAY",
]


class SyntheticWorkloadPayload(BaseModel):
    """Bounded deterministic input profile for the isolated Feature 2 benchmark."""

    model_config = ConfigDict(extra="forbid")

    workload_id: StrictStr = Field(min_length=1, max_length=128)
    random_seed: StrictInt = Field(ge=0, le=2_147_483_647)
    flow_count: StrictInt = Field(ge=1, le=20_000)
    packets_per_flow: StrictInt = Field(ge=1, le=20_000)
    protocol_weights: dict[Literal["TCP", "UDP", "ICMP", "OTHER"], StrictInt] = Field(min_length=1, max_length=4)
    packet_size_min_bytes: StrictInt = Field(ge=1, le=65_535)
    packet_size_max_bytes: StrictInt = Field(ge=1, le=65_535)
    warmup_records: StrictInt = Field(default=0, ge=0, le=1_000)
    capture_format: Literal["PCAP", "PCAPNG"] = "PCAP"
    application_weights: dict[Literal["GENERIC", "DNS", "TLS", "QUIC"], StrictInt] = Field(
        default_factory=lambda: {"GENERIC": 1}, min_length=1, max_length=4,
    )
    source_count: StrictInt = Field(default=1, ge=1, le=10_000)
    destination_count: StrictInt = Field(default=1, ge=1, le=10_000)
    direction_mode: Literal["EXTERNAL", "PROTECTED_TO_EXTERNAL", "EXTERNAL_TO_PROTECTED", "INTERNAL"] = "EXTERNAL"
    packet_interval_microseconds: StrictInt = Field(default=20_000, ge=1, le=60_000_000)

    @model_validator(mode="after")
    def validate_bounds(self):
        if sum(self.protocol_weights.values()) <= 0:
            raise ValueError("protocol_weights must contain a positive total weight")
        if any(weight < 0 or weight > 1_000_000 for weight in self.protocol_weights.values()):
            raise ValueError("protocol weights must be between 0 and 1,000,000")
        if self.packet_size_min_bytes > self.packet_size_max_bytes:
            raise ValueError("packet_size_min_bytes cannot exceed packet_size_max_bytes")
        if self.flow_count * self.packets_per_flow > 20_000:
            raise ValueError("synthetic benchmark workloads are limited to 20,000 packet records per run")
        if self.warmup_records > self.flow_count * self.packets_per_flow:
            raise ValueError("warmup_records cannot exceed the generated workload record count")
        if sum(self.application_weights.values()) <= 0:
            raise ValueError("application_weights must contain a positive total weight")
        if any(weight < 0 or weight > 1_000_000 for weight in self.application_weights.values()):
            raise ValueError("application weights must be between 0 and 1,000,000")
        return self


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
    stages: list[BenchmarkStage] = Field(min_length=1, max_length=15)
    record_limit: StrictInt = Field(ge=1, le=100_000)
    duration_seconds: StrictInt = Field(ge=1, le=3600)
    synthetic_workload: SyntheticWorkloadPayload | None = None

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
        elif self.source_classification == "REAL_PCAP_PIPELINE":
            supported = {
                "PCAP_PARSER", "FEATURE1_INGESTION", "FEATURE2_EXTRACTION", "FEATURE3_DETECTION",
                "FEATURE4_DETECTION", "FEATURE5_DETECTION", "FEATURE6_DETECTION", "FEATURE7_DETECTION",
                "FEATURE8_DETECTION", "ALERT_PERSISTENCE", "FEATURE11_INCIDENT_CORRELATION", "END_TO_END_REPLAY",
            }
            if self.capture_id is not None or self.feature_code != "END_TO_END" or not stages.issubset(supported):
                raise ValueError("REAL_PCAP_PIPELINE uploads require END_TO_END and supported pipeline stages")
            if "PCAP_PARSER" not in stages:
                raise ValueError("REAL_PCAP_PIPELINE uploads require the PCAP_PARSER stage for bounded input validation")
            if self.synthetic_workload is not None:
                raise ValueError("synthetic_workload must be omitted for REAL_PCAP_PIPELINE uploads")
        elif self.source_classification in {"SYNTHETIC_FIXTURE", "SYNTHETIC_BENCHMARK", "SYNTHETIC_PIPELINE_BENCHMARK"}:
            if self.capture_id is not None:
                raise ValueError("capture_id must be omitted for synthetic fixtures")
            if self.source_classification == "SYNTHETIC_PIPELINE_BENCHMARK":
                supported = {
                    "PCAP_PARSER", "FEATURE1_INGESTION", "FEATURE2_EXTRACTION", "FEATURE3_DETECTION",
                    "FEATURE4_DETECTION", "FEATURE5_DETECTION", "FEATURE6_DETECTION", "FEATURE7_DETECTION",
                    "FEATURE8_DETECTION", "ALERT_PERSISTENCE", "FEATURE11_INCIDENT_CORRELATION", "END_TO_END_REPLAY",
                }
                if self.feature_code != "END_TO_END" or not stages.issubset(supported):
                    raise ValueError("synthetic pipeline runs require END_TO_END and supported pipeline stages")
                if self.synthetic_workload is None:
                    raise ValueError("synthetic_workload is required for SYNTHETIC_PIPELINE_BENCHMARK")
                if self.record_limit != self.synthetic_workload.flow_count * self.synthetic_workload.packets_per_flow:
                    raise ValueError("record_limit must equal flow_count multiplied by packets_per_flow")
            elif self.feature_code != "FEATURE2" or stages != {"FEATURE2_EXTRACTION"}:
                raise ValueError("synthetic fixtures currently benchmark the isolated Feature 2 extractor only")
            if self.source_classification == "SYNTHETIC_BENCHMARK":
                if self.synthetic_workload is None:
                    raise ValueError("synthetic_workload is required for SYNTHETIC_BENCHMARK")
                if self.record_limit != self.synthetic_workload.flow_count * self.synthetic_workload.packets_per_flow:
                    raise ValueError("record_limit must equal flow_count multiplied by packets_per_flow")
            elif self.source_classification == "SYNTHETIC_FIXTURE" and self.synthetic_workload is not None:
                raise ValueError("synthetic_workload is only valid for SYNTHETIC_BENCHMARK")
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

