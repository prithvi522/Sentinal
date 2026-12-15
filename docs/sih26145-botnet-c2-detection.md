# SIH26145 Feature 5: passive Botnet C2 beaconing indicators

## Scope and claim

Feature 5 analyzes passive Feature 2 packet metadata for repeated, relatively regular communication between one observed source and destination. It reports a **periodic beaconing indicator**, not proof of malware, botnet membership, or command-and-control attribution. No active probe, scan, packet injection, or mitigation action is part of this detector. Threat-intelligence and DNS reputation enrichment are reported as `NOT_AVAILABLE` until an existing trusted source is integrated.

Attack Simulator and demo events are excluded when their metadata is marked simulated or carries a recognized demo origin. The three source classes remain separate: `LIVE_SENSOR`, `PCAP_REPLAY`, and `HISTORICAL_CAPTURE`. Historical analysis reads retained Feature 1 packet metadata and is started only by an explicit request; it does not reopen or reparse the PCAP.

## Architecture and lifecycle

- `BotnetDetectionEngine` is a separate Feature 5 service. It consumes packet metadata and the corresponding Feature 2 flow snapshot when available.
- One bounded queue and worker serve explicit source runs. Each source run has separate state, source provenance, counters, and alerts. The worker is started only by an authorized live-capture/replay action, or while an administrator-saved enabled configuration exists for that action. Ordinary application startup does not start the detector worker.
- Replay submits the actual parsed packet and its Feature 2 snapshot incrementally. Live capture submits the observed packet metadata through the existing passive sink. Historical analysis consumes the retained Feature 1 sidecar through its iterator.
- The existing authenticated WebSocket manager carries `unidirectional_alert` and packet-count `botnet_metrics` messages. Feature 5 does not create a socket or authentication mechanism of its own.
- Feature 5 adds `botnet_detection_config` and `botnet_detection_alerts`. They are additive SQLAlchemy tables created by the existing `Base.metadata.create_all` startup path; existing tables and rows are not reset. Configuration is versioned, and each alert keeps its JSON evidence plus indexed provenance fields.

## APIs and access

The router prefix is `/api/v1/unidirectional/botnet`.

| Method and path | Access | Purpose |
|---|---|---|
| `GET /status` | Authenticated user | Health, source state, processing metrics, latest observations. Non-admins do not receive the configured memory-limit values. |
| `GET /configuration` | Administrator | `UNCONFIGURED`, `CONFIGURED`, `DISABLED`, `INVALID`, or `UNAVAILABLE` state and saved version/payload. |
| `PUT /configuration` | Administrator | Validate and persist the complete explicit configuration. Changes are rejected while live or replay detection is active. |
| `GET /history` | Authenticated user | Paginated evidence-backed incidents, optionally filtered by source or capture. |
| `POST /captures/{capture_id}/analyze` | Authenticated user | Explicitly analyze a completed capture's retained Feature 1 metadata. |

The frontend route is `/unidirectional-defense/botnet-detection`. The configuration editor starts empty when no configuration exists. It sends a PUT only after an explicit administrator action. Background GET responses do not replace a dirty draft; failed validation retains it.

## Configuration schema

The backend Pydantic model rejects unknown fields and has no operational defaults. All fields are required:

| Field | Type and validation |
|---|---|
| `enabled` | Boolean |
| `observation_windows_seconds` | 1–16 unique positive integers, each at most 86400 |
| `minimum_observation_count` | Integer, 3–100000 |
| `minimum_communication_events` | Integer, 3–100000 |
| `maximum_coefficient_of_variation` | Number, 0–2 |
| `maximum_median_absolute_deviation_ratio` | Number, 0–2 |
| `maximum_timing_jitter_seconds` | Number, 0–86400 |
| `minimum_periodicity_score` | Number, 0–1 |
| `minimum_repeated_destination_count` | Integer, 2–100000 |
| `minimum_destination_concentration` | Number, 0–1 |
| `alert_cooldown_seconds` | Integer, 0–86400 |
| `deduplication_scope` | `source_destination` or `source_destination_service` |
| `metrics_publish_interval_packets` | Explicit integer, 1–1000000 |
| `maximum_tracked_sources` | Integer, 1–100000 |
| `maximum_communication_keys` | Integer, 1–1000000 |
| `maximum_observations_per_key` | Integer, 3–100000 and at least both minimum counts |
| `maximum_retained_alerts` | Integer, 1–100000; bounds Feature 5 database history |
| `severity` | `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL` |

The combined configured event references are capped at 250000 for each of the key-retention and source/window-retention products. These are memory safety limits, not detection thresholds. No interval, threshold, CIDR, or enabled setting is inserted when configuration is absent.

Example API shape (values below must be chosen by the administrator; they are not defaults):

```json
{
  "enabled": true,
  "observation_windows_seconds": ["administrator-selected integer windows"],
  "minimum_observation_count": "administrator-selected integer",
  "minimum_communication_events": "administrator-selected integer",
  "maximum_coefficient_of_variation": "administrator-selected number",
  "maximum_median_absolute_deviation_ratio": "administrator-selected number",
  "maximum_timing_jitter_seconds": "administrator-selected number",
  "minimum_periodicity_score": "administrator-selected number",
  "minimum_repeated_destination_count": "administrator-selected integer",
  "minimum_destination_concentration": "administrator-selected number",
  "alert_cooldown_seconds": "administrator-selected integer",
  "deduplication_scope": "source_destination_service",
  "metrics_publish_interval_packets": "administrator-selected positive integer",
  "maximum_tracked_sources": "administrator-selected integer",
  "maximum_communication_keys": "administrator-selected integer",
  "maximum_observations_per_key": "administrator-selected integer",
  "maximum_retained_alerts": "administrator-selected integer",
  "severity": "administrator-selected severity"
}
```

The quoted placeholders explain the API shape and are intentionally invalid values. Save a real payload with JSON booleans, numbers, integer arrays, and valid literal enum values.

## Timing and feature engineering

`packet.timestamp` from Scapy `packet.time` is the primary observation time. When absent, a Feature 2 `last_observation` may be used and the source is recorded. Numeric packet times are Unix epoch seconds. Naive ISO timestamps are interpreted as UTC; aware timestamps are converted to UTC. Missing or invalid times are counted and excluded from timing calculations.

Within each configured sliding window, timestamped events are sorted chronologically before differences are calculated. Duplicate times remain observations and contribute a zero-second interval. Out-of-order arrival is counted; an event older than the retained maximum window is excluded and counted as late. There are no inferred timestamps. For fewer than two timing observations, interval metrics are `INSUFFICIENT_DATA`/unavailable; a zero-span set is labeled `ZERO_DURATION`, with no division by zero.

The detector correlates a communication stream by the capture-scoped directional five-tuple, independent of Feature 2's per-window flow-ID reset. This prevents the same long-lived five-tuple from becoming a new connection every time a Feature 2 window rolls over. Alerts still retain the actual Feature 2 flow IDs observed in each window. It does not count every packet in a stream as a new connection. If only one directional communication stream is present, at least two packets from it can provide a separate `WITHIN_FLOW_PACKET_TIMING` series. This fallback can establish observed timing regularity, but its communication-event count remains one. If a service reuses the same five-tuple for independent sessions and packet metadata has no session boundary, those sessions cannot be distinguished. Missing bidirectional traffic, handshakes, and responses are not inferred.

For interval values `d_i`:

- mean, median, min, max, and population standard deviation are calculated from the ordered observed intervals;
- `CV = population_standard_deviation / mean`, unavailable when mean is zero;
- `MAD = median(abs(d_i - median(d)))` and `MAD ratio = MAD / median(d)`, unavailable when the median is zero;
- reported timing jitter is the observed MAD in seconds;
- `periodicity_score = max(0, 1 - max(CV, MAD ratio))` when both ratios exist.

Destination concentration is the current source's observed packet share to a destination within the same observation window. Entropy is calculated from observed destination packet counts. Those measures are supporting context and cannot independently trigger an alert. Detection requires the configured minimum observation count, periodicity limits, repeat count, and destination concentration together.

Metrics are recalculated over bounded retained sliding-window observations, not over the source capture file. Packet-count metrics publication uses the administrator's `metrics_publish_interval_packets`; it never uses replay speed as a communication rate. Replay-processing throughput uses wall-clock processing time and is labeled separately from capture-timestamp packet rate.

## Evidence, confidence, severity, and aggregation

Alerts carry UTC creation time, aggregate incident ID, first/last observed times, actual flow references, threat class, source type/run/capture, endpoint/service metadata, window, detector version, and the actual intervals and measured features. The class is `PERIODIC_BEACONING_INDICATOR`.

`confidence_score` is an **uncalibrated evidence-strength heuristic**, not a probability. Its exact calculation is the arithmetic mean, rounded to four decimals, of:

1. `periodicity_score`;
2. `max(0, 1 - CV)`;
3. `max(0, 1 - MAD_ratio)`;
4. `min(1, observation_count / minimum_observation_count)`;
5. `min(1, destination_concentration / minimum_destination_concentration)` (the concentration itself when the configured minimum is zero).

Alert severity comes directly from the administrator's configured `severity` policy; this detector does not infer or raise severity. Repeated observations for the same source, destination, threat class, window, and source run update an incident during cooldown and merge actual flow references. Service/protocol is additionally included for `source_destination_service`. A later qualifying observation outside cooldown starts a new incident. Alert updates are persisted and published at the configured packet-count cadence; pending changes are flushed when a replay/live source stops and when explicit historical analysis completes.

## Bounded state, cancellation, and queue behavior

Queue capacity is 10000 items. Source, communication-key, and observation limits are required administrator settings; combined retention is checked against the 250000 event-reference safety bound. Metrics expose queue drops, state-capacity drops, observation-capacity drops, late observations, malformed/missing metadata, and processing errors. Old events expire at the source's maximum configured timestamp window. Stopping a source drains accepted queue work, flushes incident updates, then clears its active worker state. Queue-full submissions are rejected and counted; packets are not silently represented as processed.

## Tests and offline benchmark

Backend tests live in `backend/tests/test_botnet_detection.py` and `backend/tests/test_botnet_replay_integration.py`. Frontend schema/draft reducer tests live in `frontend/tests/botnetConfiguration.test.js`. The replay integration fixture writes a local PCAP with Scapy and verifies that the real replay manager, Feature 2 extractor, Feature 5 queue, alert evidence, and isolated persistence work together. The fixture packets are not sent to any interface.

Run the benchmark from `backend/` with an explicit complete administrator configuration and a local capture:

```powershell
python scripts/benchmark_botnet_detection.py --pcap path\to\capture.pcapng --configuration-json path\to\botnet-config.json --speed 0 --output botnet-benchmark.json
```

The script uses the actual Feature 2 extractor and Feature 5 engine, records the PCAP SHA-256, host/Python details, capture-time span, replay packets/s, flow starts/s, communication events/s, Mbps, calculation/generation/publication latency, CPU, sampled working-set memory, queue peak and dropped records. It uses a temporary SQLite database and in-process broadcaster; it does not write to the operational database or make network connections. `--speed 0` means process as fast as possible. A positive speed preserves packet timestamp spacing for replay delay, but it does not alter the observed timestamps used by the detector.

### Verification run recorded with this change

The harness was run on a generated, offline-only four-packet TCP fixture using documentation-only IP addresses (`203.0.113.20` to `198.51.100.10`). The packets had capture timestamps 10 seconds apart and one stable directional flow. Separately, the replay integration test ran the existing `PcapReplayManager` and Feature 2 extractor on the same fixture and produced one `PERIODIC_BEACONING_INDICATOR`, with an actual median interval of 10 seconds, one flow reference, and no queue/state/retention drops. This verifies the pipeline path; it is synthetic test input and is **not** a real-world detection or capacity benchmark.

| Measurement | Recorded result |
|---|---:|
| Dataset | 296 bytes; 4 packets; SHA-256 `28d936a1bf3b82f77fd68603b943eaf434b73461ec3c1898ccf37d084f4e3aef` |
| Capture timestamp span / packet rate | 30 seconds / 0.133333 packets per capture second |
| Replay processing duration / throughput | 0.037215 seconds / 107.483 packets per processing second |
| Feature 2 flow starts / processing second | 26.871 (one flow in this four-packet fixture) |
| Communication observations / processing second | 107.483 |
| Processed data rate | 0.044713 Mbps |
| Worker processing latency | 4.968750 ms average; 18.627400 ms maximum |
| Periodicity calculation latency | 0.183000 ms average; 0.228900 ms maximum |
| Alert generation from queue submission | 21.515150 ms average; 21.525000 ms maximum |
| In-process broadcaster call | 0.009250 ms average; 0.011600 ms maximum |
| CPU | 0.046875 CPU seconds; 125.956% of one core for the short run |
| Working set | 203653120 bytes baseline; 204197888 bytes sampled peak; 544768-byte sampled increase |
| Queue / drops | Peak depth 4 of 10000; 0 queue, state, or observation-capacity drops |
| Alert output | 1 generated; 1 cooldown update; 2 in-process alert-channel callback calls (not network delivery measurement) |

Hardware/software: Windows 11, AMD64, 12 logical CPUs, Python 3.12.10; processor reported by the host as Intel64 Family 6 Model 151 Stepping 2. This run is too short and too small to make a capacity claim; CPU percentage and memory delta are especially sensitive to process startup and sampling. Use representative, approved capture data and retain the harness JSON report before making operational capacity decisions.

The host's live-capture provider check reported Windows, Scapy 2.6.1, `Npcap (not detected)`, `wpcap.dll` unavailable to Scapy, and the process not elevated. Offline PCAP parsing was available. No live interface capture was attempted or verified.

## Limitations

- Timing regularity is not attribution. Benign update checks and monitoring systems can be periodic.
- Encrypted content is not inspected or decrypted. Destination reputation and external intelligence are unavailable unless separately integrated.
- Packet loss before ingestion, truncated Feature 1 metadata, queue drops, and configured retention limits can remove evidence; status and analysis output report these conditions.
- Live capture depends on the existing approved interface/provider setup and privileges. The detector itself does not verify physical one-way isolation.
- The destination concentration calculation is passive packet metadata context and does not identify ownership or intent.
- The evidence-strength value is not statistically calibrated and should not be read as a likelihood of infection.
