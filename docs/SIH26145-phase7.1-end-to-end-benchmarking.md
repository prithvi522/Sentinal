# SentinelAI Phase 7.1: multi-stage and end-to-end performance benchmarking

**Date:** 2026-12-23 (Asia/Calcutta)  
**Implementation scope:** Feature 12 only. The former Feature 2 benchmark path and its historical results are retained.

## Result

Feature 12 now has two explicit pipeline workload sources:

- `SYNTHETIC_PIPELINE_BENCHMARK` creates a bounded deterministic PCAP or PCAPNG with the existing generator and runs actual project processing services.
- `REAL_PCAP_PIPELINE` accepts an administrator-uploaded PCAP or PCAPNG and runs the same offline processing stages.

Both execute in the single existing Feature 12 worker. Pipeline packet metadata, capture rows, detector alerts, and incidents are written to fresh temporary SQLite for that run. The temporary database and input directory are disposed after the run. These jobs do not start a live sensor and do not write pipeline outputs to the operational database. The existing direct Feature 2 benchmark and historical Feature 2 measurements remain unchanged.

## API and UI

The existing JSON endpoint remains available:

```text
POST /api/v1/unidirectional/performance/benchmarks
```

The new upload endpoint is administrator-only:

```text
POST /api/v1/unidirectional/performance/benchmarks/pcap
Content-Type: multipart/form-data
  file: <.pcap or .pcapng>
  request_json: <BenchmarkStartRequest JSON>
```

Example `request_json`:

```json
{
  "source_classification": "REAL_PCAP_PIPELINE",
  "feature_code": "END_TO_END",
  "stages": [
    "PCAP_PARSER",
    "FEATURE1_INGESTION",
    "FEATURE2_EXTRACTION",
    "END_TO_END_REPLAY"
  ],
  "record_limit": 1000,
  "duration_seconds": 60
}
```

The Feature 12 page has a distinct file picker for this source, shows the selected name and byte size, and sends the file and explicit stage configuration only after the administrator selects **Start benchmark**. No file path or upload body is exposed in public benchmark responses. The private staging path is removed from the persisted request when the worker completes or fails.

## Input bounds and safety

- Existing saved administrator limits bound run record count and duration; the existing server upload-size setting bounds file bytes.
- The upload endpoint accepts only `.pcap` and `.pcapng`, validates the file signature, streams chunks to a temporary file, and hashes bytes during upload.
- Pipeline parsing reads up to the requested `record_limit`, then checks one additional packet. If that packet exists, the run fails before Feature 1 or replay; the implementation does not silently truncate a file and call the partial result complete.
- PCAP processing is offline. There are no sockets, packet sends, scans, or live-interface access in this path.
- Temporary capture, Feature 1 metadata, detector output and incident data use per-run temporary storage. Existing operational Feature 1–11 tables are not used for this pipeline’s processing output.
- The run may snapshot saved detector configurations for reproducibility. It does not create missing settings, add thresholds, or enable a detector. Only explicitly selected, valid, enabled engines process replay records.

## Stage semantics

| Stage | Existing path used | Measurements and limits |
|---|---|---|
| PCAP parser | Existing Scapy `PcapReader` used by ingestion | Incremental records, per-record parser latency, duration, errors, thread CPU time. The packet-count boundary is checked before downstream processing. |
| Feature 1 ingestion | Existing `ingestion._process_capture` with temporary metadata storage | Actual parsed packet and byte counters, Feature 1 metadata extraction and commit samples, capture state and errors. This does not persist the benchmark capture into the operational database. |
| Feature 2 | Existing `PcapReplayManager` and `StreamingFeatureExtractor` | Actual replayed packets, byte totals, submitted flow records, per-call Feature 2 latency, processing duration and exposed queue/drop values. Replay processing rate is not capture-time traffic rate. |
| Features 3–8 | Existing DDoS, reconnaissance, botnet, DNS, encrypted traffic and exfiltration engines | Engine state, actual records received/processed, exposed latency/errors/drops, configuration version/digest and persisted alert counts. Missing, invalid or disabled configurations remain not measured/not selected. |
| Alert persistence | Existing detector alert commits against isolated SQLite | Actual alert persistence commit samples. A run with no alert commit does not count as measured alert persistence for a full-pipeline claim. |
| Feature 11 | Existing incident correlation service, only when a valid saved policy exists | Correlation duration, records considered, incident decisions and commit samples. A missing policy is reported as a blocker. |
| Selected-stage end-to-end | Monotonic duration beginning before parsing and ending after selected downstream stages | Total duration for the actual selected offline run. Replay-only duration is separately available. Total rate is unavailable unless the required full path is measured. |

CPU and memory are reported only within the measurement scope the existing workers expose. Queue depth and dropped records remain unavailable when a stage does not expose those counters. Missing measurements remain unavailable; no zero is substituted for missing timing, CPU, memory or queue evidence.

## Full-pipeline claim policy

The result includes `stage_coverage.full_pipeline_claim_allowed` and specific `full_pipeline_blockers`. A full claim requires a measured parser, Feature 1 ingestion, Feature 2 extraction, replay, all six Features 3–8 with valid saved configuration and measured engine output, measured alert persistence, and a valid/measured Feature 11 correlation policy. A partial stage run cannot be interpreted as a full path. Feature 9 remains unavailable while its production model is `MODEL_NOT_READY`. Feature 10 IOC correlation is not called by the existing replay path. This benchmark does not establish detection accuracy, representativeness, live sensor throughput, physical NIC line rate or physical one-way isolation.

## Comparison policy

Pipeline runs are comparable only when source class, requested stages, saved benchmark bounds, detector configuration snapshots, and selected environment fields match. Synthetic runs must also match their complete workload definition. Real upload runs must match the uploaded capture SHA-256 and byte size. A per-run temporary capture ID is intentionally ignored for otherwise compatible pipeline comparisons. Incompatible or unavailable values have no computed difference or percentage.

## Verification evidence

`backend/tests/test_performance_evaluation.py` includes bounded PCAP and PCAPNG pipeline tests. The upload test exercises the HTTP multipart route, validates original file hash and source provenance, verifies actual parser/Feature 1/Feature 2/replay counts, confirms operational capture and alert tables remain empty, and checks private temporary paths are removed from persisted request data. A record-limit test confirms overflow is rejected before ingestion.

All captures used by these new automated tests are generated temporary fixtures. No genuine user capture, real deployment database, live sensor, or detector accuracy dataset was used. The historical Feature 2-only figures in [Feature 12 performance validation](SIH26145-feature12-performance-validation.md) remain unchanged and must not be presented as Phase 7.1 end-to-end measurements.

Final verification on 2026-12-23:

- Focused Feature 12 backend suite: **27 passed**.
- Full backend regression suite: **491 passed, 235 warnings**. Pytest used a command-scoped temporary SQLite `DATABASE_URL` and temporary Scapy config directory; no configured database was contacted.
- Frontend tests: **88 passed**.
- Frontend production build: **passed** (Vite 6.4.2, 2,971 modules transformed). The existing stale Browserslist data notice remains.
- `git diff --check`: passed after the documentation updates, with only Git line-ending normalization notices.

## Implementation files

- `backend/app/services/performance_pipeline.py` — isolated parser/ingestion/replay/detector/incident runner and measured stage report.
- `backend/app/services/performance_pcap.py` — deterministic PCAP and PCAPNG workload creation.
- `backend/app/services/performance_evaluation.py` — explicit source validation, job lifecycle, temporary upload ownership, configuration snapshots and comparison compatibility.
- `backend/app/api/v1/endpoints/performance_evaluation.py` — administrator-only streamed upload endpoint and source/capability reporting.
- `backend/app/schemas/performance_evaluation.py` — bounded pipeline request and stage contract.
- `backend/app/db/session.py` plus existing unidirectional ingestion/detector/replay services — context-bound isolated session factory and measurement hooks; default `SessionLocal` remains unchanged.
- `backend/tests/test_performance_evaluation.py` — generator, pipeline, upload, isolation and comparison regression tests.
- `frontend/src/pages/PerformanceEvaluation.jsx` — explicit source/file/stage controls and benchmark-ID-bound results.

No database migration, dependency, environment-file change or commit is part of this phase.
