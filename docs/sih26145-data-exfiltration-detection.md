# SIH26145 Feature 8: Data Exfiltration Detection

Feature 8 is a passive, independent transfer-anomaly engine. It reports
measured suspicious transfer indicators; a large or unusual transfer is not
proof that data was exfiltrated.

## Architecture and inputs

The engine, DataExfiltrationDetectionEngine, is in
backend/app/services/unidirectional/exfiltration_detection.py. It consumes
packet metadata and, when replay or historical Feature 2 records are available,
keeps a bounded subset of flow-feature aggregates. It does not retain packet
payloads. Sources are kept separate as LIVE_SENSOR, PCAP_REPLAY, and
HISTORICAL_CAPTURE, with distinct run IDs and capture IDs.

Live packets enter through the existing passive packet sink. Incremental replay
submits each parsed packet as it is read; historical analysis is an explicit
authenticated action on a successfully completed Feature 1 capture. No Feature
8 worker starts during ordinary application startup. Configuration must be
valid and a caller must explicitly start a source. Queue capacity, tracked
flows, observation windows, and retained database rows are bounded.

## Direction and ratios

Feature 8 reuses the existing protected-network CIDR parser and packet
classifier. CIDRs must be configured through the existing administrator
configuration. Private address space does not imply protected ownership.
Protected-to-external is OUTBOUND, external-to-protected is INBOUND, both
protected is INTERNAL, neither protected is EXTERNAL; missing endpoints or
unavailable configuration result in UNKNOWN.

When the CIDR configuration is missing or invalid, direction-dependent
transfers and ratios are unavailable. A ratio is calculated only when both
directions have observed packets and complete byte counts in the same source
run and configured capture-time window. Zero inbound bytes makes the
outbound/inbound ratio undefined. The engine never synthesizes reverse traffic.

## Metrics and detector rules

Packet timestamps are interpreted as observation times from the capture and
normalized to UTC. Replay speed is not used as observed network rate. Flow
rates require at least two distinct capture timestamps and a positive elapsed
duration. Aggregate rates use the observed timestamp span in the configured
sliding window; incomplete byte metadata makes byte rates unavailable.

The configured rules report:

- SUSPICIOUS_OUTBOUND_VOLUME_INDICATOR
- UNUSUAL_OUTBOUND_BYTE_RATE
- ASYMMETRIC_TRAFFIC_INDICATOR
- REPEATED_LARGE_TRANSFER
- DESTINATION_CONCENTRATION_ANOMALY
- BASELINE_TRANSFER_DEVIATION
- SUSPICIOUS_TRANSFER_BURST

Destination concentration and Shannon entropy use observed outbound bytes.
Destination rows state whether the address appears in retained earlier
completed Feature 8 outbound observations; when that history is empty, the
field is unavailable. A previously unseen destination is descriptive evidence,
not a maliciousness verdict. Baseline samples are complete outbound flow
records from earlier completed runs, grouped by source IP and protocol. The
current run is excluded. Baseline reports average, standard deviation, median,
and median absolute deviation; deviation uses median plus the configured
multiplier times MAD and requires the configured minimum sample count. An
unavailable baseline is reported as
BASELINE_UNAVAILABLE; it is not replaced with a synthetic normal value.

Alerts are accumulated by source run, category, endpoint scope, and observation
window. A configured cooldown updates the existing incident with new evidence
and contributing flow references; observations after cooldown can create a
new incident. Confidence is unavailable: these rule thresholds have not been
calibrated as probabilities. Severity comes from the explicit administrator
configuration. Evidence includes measured values, thresholds, source
provenance, capture/run IDs, timestamps, window, and flow references.

## Configuration

The administrator-only API is
/api/v1/unidirectional/exfiltration/configuration (GET and PUT). GET returns
UNCONFIGURED until an administrator saves a complete configuration. PUT
requires all fields and rejects unknown names. It does not invent defaults.
Analysts retain authorized access to status, flow history, alerts, and alert
evidence, but cannot read or change administrator settings.

The required JSON fields are:

enabled, observation_windows_seconds, minimum_observation_count,
minimum_outbound_bytes, minimum_outbound_bytes_per_second,
outbound_to_inbound_ratio_threshold, destination_concentration_threshold,
minimum_repeated_large_transfers, burst_minimum_outbound_bytes,
burst_maximum_duration_seconds, minimum_baseline_samples,
baseline_deviation_multiplier, alert_cooldown_seconds,
deduplication_scope, metrics_publish_interval_packets,
maximum_tracked_flows, maximum_retained_observations,
maximum_retained_alerts, maximum_retained_runs, volume_severity, byte_rate_severity, asymmetry_severity,
repeated_transfer_severity, destination_concentration_severity,
baseline_deviation_severity, and burst_severity.

deduplication_scope currently accepts source_destination_category.
metrics_publish_interval_packets is a positive packet count. No seconds to
packets conversion exists. All thresholds, windows, severity policies, and
retention values must be selected by an administrator. The React draft is
preserved across polling and failed validation, and is replaced only on a
confirmed successful save.

The three retention limits are independent and explicit: retained flow
observations, evidence alerts, and source runs. Expiring a source run also
removes its Feature 8 flow and alert rows; it does not delete Feature 1 captures
or records from other modules.

## Persistence and APIs

Three additive tables store the current versioned configuration, run summaries and
metadata-only flow observations, and evidence-backed incidents. Existing
database tables and records are not reset. The application’s existing
Base.metadata.create_all startup path creates the new tables when the module
is imported.

Routes under /api/v1/unidirectional/exfiltration:

- GET /status
- GET /configuration and PUT /configuration (administrator only)
- GET /flows and GET /history (bounded pagination and source filters)
- GET /alerts/{alert_id}/evidence
- POST /captures/{capture_id}/analyze (explicit completed-capture analysis)
- POST /sources/{source_type}/stop (cancellation)

Alert and metric events use the existing authenticated, short-lived ticket
WebSocket and shared socket manager.

## Tests and benchmark

Deterministic backend tests cover strict configuration, IPv4/IPv6 protected
network classification, incremental counters, timestamps, unknown direction,
directional ratios, sliding-window expiry, baseline exclusion, evidence,
cooldown, cancellation, queue backpressure, retention, Feature 2 consumption,
API authorization, and real Scapy PCAP replay. Frontend tests cover exact
configuration field names and draft preservation.

To measure a real capture, provide a complete administrator-selected Feature 8
configuration JSON and run from backend:

    python scripts/benchmark_exfiltration_detection.py --pcap path\to\capture.pcapng --config path\to\feature8-config.json

The harness reads PCAP/PCAPNG incrementally, writes only to a temporary SQLite
database, and reports the dataset hash, host, configuration, elapsed time,
packets/second, flow records opened/second, bytes/second, processing and alert
callback latency, CPU, sampled working set, queue depth, and drops. It does not
capture from an interface or transmit packets. Flow-record creation counts can
include a flow reopened after state eviction; memory sampling is every 50 ms;
callback latency does not include remote WebSocket delivery. Results describe
only the supplied capture, configuration, storage, and host. No benchmark
number is considered valid until the harness is run with a real input file.

## Limitations

- Live sensor operation depends on the existing approved passive interface and
  its OS capture provider; this Feature 8 work does not establish provider or
  hardware data-diode availability.
- Unknown or incomplete endpoint, timestamp, or byte metadata suppresses
  dependent direction, rate, or ratio calculations.
- Baselines contain only retained, prior completed Feature 8 runs and may be
  insufficient.
- The destination analysis describes observed destinations only. It performs
  no reputation lookup and does not label an unfamiliar address malicious.
- Alerts are anomaly indicators, not a confirmed exfiltration verdict.
