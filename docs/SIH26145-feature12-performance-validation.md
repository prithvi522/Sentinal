# Feature 12 performance validation

**Validation date:** 2026-12-23 (Asia/Calcutta)  
**Scope:** bounded benchmark support, local Feature 2 measurement, and Phase 7.1 multi-stage offline PCAP pipeline benchmarking.
**Readiness:** Feature 12 can now run explicit synthetic or uploaded PCAP/PCAPNG input through selected existing parser, Feature 1, Feature 2, Features 3–8, alert persistence and Feature 11 stages in isolated per-run SQLite. Full-pipeline claims remain conditional on valid saved configurations and all required stages actually completing.

## Benchmark design

Feature 12 has an authenticated historical API and a sequential, bounded worker. Administrators save explicit limits, request a source/stage set, and start or cancel a run. Analysts can read status/history and completed reports. Runs, configuration snapshots, environment, provenance, progress, results, errors and warnings persist in the existing Feature 12 tables. Startup marks persisted `QUEUED`/`RUNNING` jobs from an earlier process `FAILED`; it never resumes an unknown partial run.

```mermaid
flowchart LR
  A[Admin explicit request] --> B{Input source}
  B -->|completed PCAP metadata| C[Feature 1 retained sidecar scan]
  B -->|completed PCAP metadata + selected stage| D[Separate Feature 2 extractor]
  B -->|SYNTHETIC_BENCHMARK| E[Seeded reserved-address workload]
  B -->|already active sensor| F[Counter sampling only]
  C --> G[Persist run and measured stage results]
  D --> G
  E --> D
  F --> G
  G --> H[History, compatible comparison, JSON/CSV/PDF]
```

Feature 12 does not start sensors, does not send or inject packets, and does not run Feature 9 inference while Feature 9 reports `MODEL_NOT_READY`. The existing `REAL_PCAP` and `REAL_PCAPNG` source selections continue to scan retained Feature 1 metadata. The separate `REAL_PCAP_PIPELINE` upload route runs the actual file parser, Feature 1 ingestion and incremental replay through selected existing detection services. Its capture, metadata, alert and incident writes use temporary per-run SQLite and are deleted when execution ends. Operational Feature 1–11 tables are not used for detector output.

## Workloads and provenance

Supported API source modes:

- `REAL_PCAP` / `REAL_PCAPNG`: an existing completed Feature 1 capture with a matching filename suffix and readable metadata sidecars. The original upload is deleted by the existing ingestion path. The API hashes canonical metadata records it actually iterates; it cannot provide an independently verified hash of the original PCAP bytes.
- `LIVE_CAPTURE`: samples an already active approved passive sensor session. Feature 12 cannot start/stop it. Received bytes are reported separately from processed bytes and do not establish processing throughput.
- `SYNTHETIC_BENCHMARK`: explicitly requested, deterministic metadata for the isolated Feature 2 extractor. Each request records workload ID, seed, weighted protocol distribution, flow/packet counts, packet-size distribution, warm-up, concurrency, generated input SHA-256 and generation duration. Addresses are documentation-only reserved ranges. There are no sockets, sends, detector/alert writes, or external network access.
- `SYNTHETIC_PIPELINE_BENCHMARK`: seeded bounded PCAP/PCAPNG passed through the actual parser, Feature 1 ingestion, Feature 2 replay and selected configured detector/incident stages in isolated temporary SQLite.
- `REAL_PCAP_PIPELINE`: an administrator uploads a `.pcap` or `.pcapng` for offline pipeline processing. The upload is size-bounded by existing server configuration, hashed, copied to a run-owned temporary directory, parsed incrementally, and rejected before Feature 1/replay if its actual packet count exceeds the administrator-supplied `record_limit`. Temporary upload and detector outputs are removed after the run. This source does not create a production capture record.
- `SYNTHETIC_FIXTURE`: backward-compatible small test fixture; not a capacity workload.

Synthetic workload limits: at most 20,000 packet records per run and one sequential benchmark worker. All pipeline sources also obey the saved administrator record and duration limits and existing upload-size bound. The parser reads at most `record_limit` records plus one boundary record to detect overflow; an oversized-by-record-count file fails before later pipeline stages. Warm-up remains separate and applies only to the isolated Feature 2 extractor benchmark. API history allows repeated independent runs; the local script reports mean and sample standard deviation across a bounded number of repetitions.

## Measurement definitions

- Packet processing PPS is successfully processed metadata records divided by monotonic scan/extraction duration. For Feature 2 runs, final extractor snapshot materialization is included.
- Flow processing rate is tracked Feature 2 directional flow outputs divided by that same monotonic duration. Feature 2 untracked packet records are reported separately; a unique dropped-flow count is unavailable for real captures when the extractor only exposes untracked packet counts.
- Processing Mbps is processed packet bytes multiplied by 8, divided by monotonic processing seconds and 1,000,000. It is an offline processing measure, not NIC line rate or live sensor capacity.
- Capture-time rate uses observed packet timestamp span only. Synthetic workloads and live counter samples do not have a completed capture-time span. Missing/zero spans remain unavailable.
- Per-record Feature 2 latency measures only the extractor `consume` call. Stage summaries include p50, p95 and p99; p95/p99 remain `INSUFFICIENT_SAMPLES` below 20 samples. Snapshot materialization has its own measured timing.
- CPU is benchmark worker thread CPU divided by wall duration, normalized to one logical CPU. It is not whole-system utilization.
- Process memory is the maximum of OS working-set samples at the configured interval. Available system RAM is a point-in-time OS measurement. Sampling overhead is not independently benchmarked.
- Queue and drop metrics are available only when the existing passive sensor exposes counters. Offline extractor has no queue; its queue metrics are `UNAVAILABLE`. Feature 2 flow-state losses are reported from actual tracked/untracked state evidence.
- Failed, cancelled or interrupted runs are persisted but excluded from completed-run charts and report export. Interrupted work is not resumed after restart.

Pipeline results identify requested and measured stages separately: parser, Feature 1 ingestion and metadata storage, Feature 2 extraction/replay, each configured selected detector, alert persistence, Feature 11 correlation, and total selected-stage end-to-end elapsed time. Unconfigured/disabled engines remain unavailable or not selected. Feature 9 remains `MODEL_NOT_READY`; Feature 10 correlation is not part of replay. A completed parser or replay stage alone does not permit a full-pipeline claim. Full-pipeline readiness requires parser, Feature 1, Feature 2, end-to-end replay, valid configurations and measured results for Features 3–8, alert persistence, and Feature 11 policy/correlation. The exact blockers are retained in `stage_coverage.full_pipeline_blockers`.

## Bounded local practical benchmark

Reproduction command from `E:\sentinel\backend`:

```powershell
$env:PYTHONPATH='.'
$env:XDG_CONFIG_HOME=Join-Path $env:TEMP 'sentinel-phase7-scapy'
python scripts/benchmark_feature12_reproducible.py `
  --workload-id phase7-local-4000-flow --seed 20261223 `
  --flows 4000 --packets-per-flow 5 `
  --protocol-weights '{"TCP":80,"UDP":20}' `
  --packet-size-min 64 --packet-size-max 1400 `
  --warmup-records 100 --repetitions 3
```

This runs the actual `StreamingFeatureExtractor` in process with an in-memory generated input. It does not use the application database or exercise the API persistence worker. This is a synthetic Feature 2-only capacity observation, not a PCAP replay or live network result.

Measured environment:

| Item | Observed value |
|---|---|
| OS | Windows 11, platform `Windows-11-10.0.26300-SP0` |
| Python | 3.12.10 |
| CPU string reported by Windows | `Intel64 Family 6 Model 151 Stepping 2, GenuineIntel` |
| Logical CPU count | 12 |
| Available system RAM at environment sample | 5,196,730,368 bytes (point-in-time) |
| Application revision | `5dc66de` |
| Workload | 4,000 flows × 5 packets, 20,000 metadata records per repetition |
| Protocol distribution | TCP:UDP weights 80:20; deterministic seed `20261223` |
| Packet-size distribution | Uniform integer 64–1,400 bytes |
| Input SHA-256 | `5446f431a4f97d4f43f0bdbb4b2c03b9457b858597cc733a37779c001d060337` |
| Warm-up setting | 100 records on a separate extractor |
| Concurrency | 1 sequential worker |
| Input generation time | 0.3520 seconds |
| Warm-up | 100 records; 0.0071 seconds on a separate extractor |

Measured runs:

| Repetition | Duration (s) | Flows/s | Packets/s | Processing Mbps | Feature 2 p50 (ms) | p95 (ms) | p99 (ms) | CPU (% one core) | Average working set (bytes) | Sampled peak working set (bytes) | Errors | Untracked packet records |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1.6696 | 2,395.80 | 11,978.98 | 70.1110 | 0.0649 | 0.0858 | 0.1338 | 100.14 | 239,556,794 | 277,618,688 | 0 | 0 |
| 2 | 1.6544 | 2,417.73 | 12,088.67 | 70.7530 | 0.0642 | 0.0783 | 0.1245 | 100.11 | 275,834,430 | 304,766,976 | 0 | 0 |
| 3 | 1.6477 | 2,427.56 | 12,137.82 | 71.0407 | 0.0641 | 0.0791 | 0.1299 | 100.52 | 285,707,508 | 308,928,512 | 0 | 0 |

Mean flow processing rate was **2,413.70 flows/s** (sample standard deviation **16.26 flows/s**); mean packet throughput was **12,068.49 packets/s**; mean processing bandwidth was **70.6349 Mbps**. All 4,000 flow outputs and 20,000 input packets were processed in every repetition. Queue metrics are not applicable to the direct sequential extractor run; queue depth and wait time were not measured. Average and peak working set are sampled OS process measurements, not memory allocated solely to the extractor.

Proposal comparison for this workload: the **15,000 flows/s** target was **not reached** (2,413.70 measured flows/s). The **100 Mbps processing** target was **not reached** (70.6349 measured Mbps). Physical NIC line rate, actual live sensor throughput, detection/alert latency, PCAP parser throughput and full end-to-end performance were **not measured**. Offline results do not imply physical network capability.

## Verification

Verification on 2026-12-23: focused Feature 12 tests **19 passed**; full backend regression suite **483 passed**; frontend tests **88 passed**; Vite production build passed; `git diff --check` passed with only Git line-ending normalization notices. The full backend run used a temporary SQLite database and did not contact PostgreSQL. The direct practical benchmark above does not write historical API records.

## Known limitations

1. Feature 1 removes original capture bytes after ingestion; raw parser/upload throughput cannot be reconstructed from retained metadata.
2. Feature 12 does not dispatch benchmark input to detection engines or persist generated detections. It will not alter operational Features 1–11 records.
3. No production-approved Feature 9 model exists; inference benchmarking is unavailable.
4. Live sensor sampling depends on an independently authorized active sensor, which was not started for this measurement.
5. Concurrency is fixed to one worker. Parallel load behavior and system-wide contention are not evaluated.
6. The bounded synthetic workload cannot establish real capture distributions, detector behavior, NIC line rate, physical one-way isolation, or production capacity.
7. Measurements are specific to this development machine, current Python process/runtime, workload, and Feature 2 implementation.

## Phase 7.1 multi-stage and end-to-end benchmarking

`SYNTHETIC_PIPELINE_BENCHMARK` builds a reproducible PCAP or PCAPNG from a validated seed/profile. `REAL_PCAP_PIPELINE` accepts an explicit administrator upload at `POST /api/v1/unidirectional/performance/benchmarks/pcap` as multipart fields `file` and `request_json`. `request_json` uses the same `BenchmarkStartRequest` schema, with source `REAL_PCAP_PIPELINE`, feature `END_TO_END`, selected stages, an administrator-bounded `record_limit`, and duration. Example request JSON:

```json
{
  "source_classification": "REAL_PCAP_PIPELINE",
  "feature_code": "END_TO_END",
  "stages": ["PCAP_PARSER", "FEATURE1_INGESTION", "FEATURE2_EXTRACTION", "END_TO_END_REPLAY"],
  "record_limit": 1000,
  "duration_seconds": 60
}
```

The upload endpoint requires administrator authorization, rejects unsupported signatures/extensions, streams to a temporary file while enforcing the existing maximum upload size, and computes SHA-256. The coordinator keeps a private temporary copy only for the run. Public run responses omit temporary filesystem paths. The parser reads at most the configured record limit plus one packet; overflow fails before Feature 1 or replay so the pipeline cannot silently process beyond its requested cap. A source file is never treated as `LIVE_CAPTURE`.

All detector output for these pipeline runs is directed to a fresh temporary SQLite database. The isolated session factory follows pipeline work into the ingestion thread and existing async replay/detector services. It is disposed and its temporary directory removed when the run ends. No production capture, detection alert or incident rows are created. Pipeline duration is measured with a monotonic clock from parser start through the selected stages; replay-only throughput is reported separately. Comparisons require the same source class, stage selection, saved benchmark limits, detector configuration snapshots and environment. Real upload comparisons additionally require matching file SHA-256 and byte size; unique temporary capture IDs do not make otherwise identical runs incomparable.

Feature 9 remains `MODEL_NOT_READY`; Feature 10 IOC correlation is not called by the replay path. Missing detector configuration, no alert persistence samples, missing Feature 11 policy, parser/replay errors, cancellation, or incomplete required stages prevent `full_pipeline_claim_allowed`. A zero-alert run can show measured detector processing and zero persisted alerts where those counters are available, but that is not proof of detection efficacy.

The upload integration tests use temporary generated PCAP/PCAPNG input and temporary SQLite, not a genuine production capture. They verify upload provenance/hash, parser/Feature 1/Feature 2/replay counts, operational table isolation, and rejection of a file exceeding its declared packet record limit. These checks establish software-path behavior only; they are not throughput observations or an independent detector accuracy evaluation.

Final Phase 7.1 regression verification on 2026-12-23: focused Feature 12 tests **27 passed**; full backend suite **491 passed, 235 warnings** using temporary SQLite and Scapy cache locations; frontend tests **88 passed**; Vite production build passed (2,971 modules); and `git diff --check` passed. No genuine capture or live sensor was used for a throughput result.
