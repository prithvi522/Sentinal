# SIH26145 Feature 3: DDoS Detection

Feature 3 consumes Feature 2 packet updates from explicit passive live capture and PCAP replay actions. Historical analysis streams the retained Feature 1 packet metadata sidecar and does not reopen or reparse the source PCAP. Sources stay separated as `LIVE_SENSOR`, `PCAP_REPLAY`, and `HISTORICAL_CAPTURE`.

## Configuration

Configure `PROTECTED_NETWORK_CIDRS` with the networks the sensor is responsible for. The detector only treats observed external-to-protected traffic as inbound. Missing or invalid CIDRs leave directional detection unavailable; private IP space is not inferred as protected.

An administrator configures thresholds at `PUT /api/v1/unidirectional/ddos/configuration`. `GET /api/v1/unidirectional/ddos/configuration` is administrator-only. Configuration is stored in the existing database using additive tables; changing it increments `configuration_version`. No operational detector threshold is supplied by source code.

The JSON body requires:

- `observation_windows_seconds`: unique choices from 1, 5, 10, and 60.
- `alert_cooldown_seconds`, `deduplication_scope`, and the required positive integer `metrics_publish_interval_packets` (1–1,000,000).
- One or more configured detector sections. Each enabled section must include its required thresholds and a selected severity. Disabled or omitted detectors do not run.
- Optional rules include `volumetric`, `syn_flood`, `udp_flood`, `destination_fan_in`, `destination_concentration`, `flow_surge`, `source_distribution`, `udp_reflection_indicator`, and `baseline_burst`.

`deduplication_scope` can be `destination_category` or `source_destination_category`. Incidents are grouped by source run/capture, destination, threat category, and observation-window size. The second scope also separates source IPs. Matching observations within the active incident interval update one alert and its actual flow/feature references; a new incident is emitted after observations are quiet for longer than the greater of the configured cooldown and that window. Different configured window sizes remain distinct incidents.

Metrics are published after each configured count of processed packets for that active source run. The counter is source-specific and resets when a new live or replay source run starts. There is no packet-count default. Older JSON records that contain only `metrics_publishing_interval_seconds` remain stored and are reported as invalid until an administrator supplies `metrics_publish_interval_packets`; seconds are never converted to packets. The database uses a JSON configuration column, so this field correction requires no destructive schema migration.

Baseline burst rules remain `INSUFFICIENT_DATA` until the configured number of observed baseline samples exists. A single packet or tied packet timestamps do not yield a packet rate. Window rates use actual capture timestamps: packet count divided by the positive span from the earliest to latest included packet timestamp. Rates are unavailable when that span is zero. Replay wall-clock processing throughput is reported separately and is never used as observed network PPS. SYN counts use observed TCP flags; SYN-only means the captured flag string is exactly `S`. Invalid, missing, or unknown direction never becomes inbound evidence.

## Runtime and API

- `GET /api/v1/unidirectional/ddos/status` reports health, configuration version, source-specific observation counters, bounded queue depth and drops, and last measured window features. It does not expose protected CIDR values.
- `GET /api/v1/unidirectional/ddos/history` returns retained DDoS alerts; optional filters are `source_type` and `capture_id`.
- `POST /api/v1/unidirectional/ddos/captures/{capture_id}/analyze` explicitly analyzes a successfully completed capture from retained metadata.
- Both the one-shot `/api/v1/unidirectional/analyze-pcap` upload and streaming `/api/v1/unidirectional/replay/pcap/start` use the packet-level replay path and the same Feature 3 window detector. The upload response's alert count is aggregated Feature 3 incidents, not per-flow heuristic events.
- Starting live capture or PCAP replay starts the DDoS worker only when thresholds and protected networks are valid. Stopping the source drains and cancels the worker. Ordinary backend startup creates no DDoS worker.

Alerts use the shared SIH `unidirectional_alert` channel and persist to the existing SIH alert and threat-event stores plus Feature 3 history. They include actual Feature 2 references and measured values, configured thresholds, flow/capture references, detector version, source provenance, severity, and a deterministic evidence-strength score. That score is not a statistically calibrated probability. SYN-ACK absence is never interpreted as a failed handshake. UDP reflection output is an indicator; no amplification ratio or attribution is claimed without request/response evidence.

The legacy flow heuristic's confidence formula is `min(0.99, 0.45 + 0.5 * highest_detector_score + min(0.03 * detector_count, 0.09))`, rounded to three decimals. Its SYN rate score is `min(1, packets_per_second / 1500)` for the explicitly simulated path; a 1,000 PPS flow score with one detector yields 0.813 heuristic confidence and risk 67 (MEDIUM). This is an uncalibrated rule score, not a probability. Real packet/replay SYN-flood incidents are produced by Feature 3's configured destination windows, not this per-flow demo heuristic.

Shannon source-IP entropy, unique sources, top-source contribution, and destination-port/flow distributions are descriptive measurements. High or low entropy alone is not treated as malicious. Payload decryption, active scans, packet injection, and network-side mitigation are not part of this module. Software passivity does not verify physical one-way isolation.

## Reproducible benchmark

From `backend/`, run `python scripts/benchmark_ddos_detection.py path\to\capture.pcapng`. The script requires the configured detector and a real capture, records the SHA-256, host and runtime information, measured packet/flow rates, Mbps, replay latency, DDoS alert latency, CPU time, working set, queue depth, and drops. It writes no synthetic workload or assumed measurement. Use a capture whose use is authorized; benchmark output is an observation of that run, not a general capacity claim.

