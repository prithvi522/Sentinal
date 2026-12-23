# Feature 12: Performance Evaluation

Feature 12 is a read-only measurement module plus a bounded, administrator-started benchmark worker. It does not tune detection settings, run detectors on benchmark data, start live capture, or feed generated records into production detection. Run history is stored additively in `sih_performance_configuration` and `sih_performance_runs`; normal application startup creates these tables with the existing `Base.metadata.create_all` setup. No existing rows or tables are reset.

## Source classifications

- `REAL_PCAP` and `REAL_PCAPNG` require a completed Feature 1 capture row, a matching `.pcap` or `.pcapng` filename suffix, and retained packet metadata/offset sidecars. The original uploaded PCAP is not retained by Feature 1. These runs measure sidecar reads and, when selected, a separate Feature 2 extraction pass; they do not measure upload or raw PCAP parsing time.
- `LIVE_CAPTURE` samples counters from the already-active approved passive sensor. Feature 12 will not start or stop that sensor. Live sampling is identified separately from offline processing and from capture-time rate.
- `SYNTHETIC_BENCHMARK` generates a seeded, bounded in-memory Feature 2 workload with an input hash, protocol weights, packet-size range, warm-up and sequential concurrency. It is labelled separately from captures, uses reserved documentation-only addresses, and makes no network calls. The maximum is 20,000 packet records per run.
- `SYNTHETIC_FIXTURE` is a deterministic, in-memory Feature 2 extractor fixture. It makes no network calls and is not a production-capacity measurement. It does not call Features 3–11.
- `ISOLATED_TEST` is reserved for tests and is not accepted as a production API benchmark source. If a stored capture cannot be verified, the run is stored as `SOURCE_UNVERIFIED` and fails without a measurement.

Offline PCAP and synthetic jobs are refused while Feature 1 ingestion, PCAP replay, or the live passive sensor is active. Benchmarks are queued one at a time and never start at application startup. Administrator role checks use the existing database-backed `require_role` dependency. Analysts can read status, captures, run details, history and reports; only administrators can configure, start and cancel.

## Reproducible workflow

API namespace: `/api/v1/unidirectional/performance`.

1. An administrator saves all four safety limits through `PUT /configuration`. No operational values are preconfigured by this module.
2. Select a completed verified capture, or select the deterministic Feature 2 fixture. `LIVE_CAPTURE` is available only when an authorized sensor is already active.
3. Submit `POST /benchmarks` with a source, feature, supported stages, record limit and duration. Every run gets a new ID and persists its source, capture reference, configuration snapshot/version, environment, stage progress, metrics, errors and warnings.
4. Poll `GET /benchmarks/{run_id}` for progress/results. `POST /benchmarks/{run_id}/cancel` requests cancellation; the worker checks between records and during live sampling.
5. Browse `GET /benchmarks` with source, feature and date filters; compare two runs with `POST /benchmarks/compare`; export completed reports as JSON, CSV or PDF.

Configuration bounds enforced by the API are 1–100,000 records, 1–3,600 seconds, a progress interval from 1–10,000 records that cannot exceed the record bound, and a resource sampling interval from 100–10,000 milliseconds. The benchmark request must also fit within the administrator-saved record and duration limits.

Progress is persisted no more than 100 times per run, even if the configured record interval is smaller. This bounds database writes; the terminal state and final progress are still persisted.

## Metric definitions

- **Offline processing duration** is monotonic `time.perf_counter_ns()` time around the bounded metadata/extraction work, including Feature 2 snapshot materialization when selected. Processing PPS is successfully processed metadata records divided by that elapsed time. Processing bytes/s and Mbps are calculated only when processed byte counts are available. Processing flows/s counts tracked Feature 2 flow outputs over that same elapsed interval; untracked state is reported separately.
- **Capture-time rate** is the successfully processed record/byte count divided by the span from the minimum to maximum valid packet timestamps retained in the capture sidecar. Fewer than two timestamps or a zero span yields `UNAVAILABLE`. Replay speed is never used.
- **Live receive rate** is the change in actual sensor received counters over the monotonic sample duration. It is presented under live sensor counters, not as offline processing throughput or original capture-time traffic rate. Received bytes are never reported as processed bytes. The sensor exposes queue depth/capacity and captured, processed, validated and dropped deltas; queue wait time and backpressure-event counts are unavailable.
- **Stage latency** is measured with the monotonic clock around the actual per-record call. Min, mean, median and max are reported for any sample count. p95/p99 use linear interpolation and require at least 20 samples; otherwise they show `INSUFFICIENT_SAMPLES`.
- **CPU** is the benchmark worker thread CPU time divided by elapsed benchmark time, normalized to one logical CPU. It excludes other server threads and total system CPU.
- **Memory** uses Windows PSAPI process working set, Linux `/proc/self/status`, or macOS peak RSS where available. Sampled peak is the maximum of values read at the configured interval; on macOS the OS counter itself is a peak. System available memory is reported only where the OS API is supported.
- **Database timings** include the capture lookup, persisted feature snapshot query, benchmark-row insert flush, progress commit count, and initial final-summary commit. The measured final-summary commit is saved in a follow-up update, whose duration is not included. Unsupported per-feature query/insert breakdowns remain unavailable.
- **Drops and queue metrics** are taken from the active passive sensor counters. Offline metadata iteration and the isolated extractor do not expose a packet-drop queue, so their drops and queue metrics are unavailable rather than zero.
- **Per-stage throughput** is calculated separately from measured metadata-read and Feature 2 `consume` call durations. Input generation and warm-up are recorded outside timed Feature 2 extraction. The local reproduction script reports run-to-run mean and sample deviation.
- **Measurement overhead** is `NOT_EVALUATED`; the module does not claim a measured instrumentation overhead.

## Feature-wise coverage

For a verified completed capture, the adapter reads Feature 1 packet/byte/flow/error counts and retained metadata status; Feature 2 persisted flow summaries; Feature 3–8 capture-correlated alerts and available persisted observations/flows; Feature 9 capture-correlated assessments and stored inference latencies; Feature 10 capture-correlated IOC correlation job counts; and Feature 11 incidents linked through capture evidence. Where a module does not persist a monotonic per-capture timing, duration is explicitly `UNAVAILABLE`. These adapters do not execute the detection engines.

The optional benchmark Feature 2 stage re-extracts retained packet metadata in a separate bounded `StreamingFeatureExtractor` instance. It does not modify the saved capture or feed detection modules. `SYNTHETIC_BENCHMARK` uses an explicit reproducible workload profile and is restricted to this extractor stage. Feature 1 parser/ingestion, Features 3–8 detection, Feature 9 inference, Feature 10–11 alert/incident creation, and full end-to-end processing are reported as not measured by the current benchmark architecture.

## Comparison and exports

Comparison requires matching source classification, capture reference, feature, stages, record/duration workload, saved safety configuration and relevant environment fields. Incompatible runs are shown without improvement percentages. A zero or unavailable baseline never gets a percentage. No pass/fail score is generated. JSON/CSV/PDF exports contain the run provenance, environment, measurement values/availability, errors and warnings.

## Verification notes and limitations

The original capture bytes are deleted after Feature 1 ingestion, so Feature 12 cannot currently time the original upload/parser pass. It does not execute detection engines against generated benchmark records or create operational alerts/incidents. Detection and incident durations are available only if those existing modules persisted monotonic stage samples; wall-clock start/end timestamps are not converted into durations. Live queue counters are global to one active sensor session, not attributed to individual source IPs or packets. The module samples the local application environment; it does not establish deployment capacity or physical data-diode isolation. Persisted queued/running jobs found at process startup are marked failed and are not automatically resumed.

To verify locally, start the backend and frontend through the existing launchers, sign in as an administrator, save explicit bounds, upload and complete a harmless PCAP/PCAPNG, then benchmark its verified retained metadata. Use `SYNTHETIC_BENCHMARK` for explicitly configured, isolated Feature 2 load; label and interpret those runs as synthetic. For a reproducible 3-run profile, use `backend/scripts/benchmark_feature12_reproducible.py`; measured development-machine results and settings are in `docs/SIH26145-feature12-performance-validation.md`. Check status and history as an analyst to confirm read-only permissions. Stop the existing capture/replay workers before running offline benchmarks.
