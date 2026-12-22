# Feature 3–8 detection readiness and validation

**Review date:** 2026-12-22

**Scope:** source-level configuration, persistence, dispatch, evidence, readiness, and deterministic regression tests. This is not a real-world detection efficacy assessment.

## Executive assessment

Features 3–8 have administrator-controlled Pydantic configuration, additive configuration tables, persisted detector evidence, and replay paths. Live dispatch accepts only non-simulated Feature 2 records with `LIVE_CAPTURE` provenance and the active capture-session ID. A readiness result of `READY` means configuration and capture prerequisites pass; `ACTIVE` requires a matching live detector run and at least one processed live record. No capture or detector is started by this report.

The DDoS audit found a defect: `destination_category` deduplication included the observation window in its key. One destination/category incident therefore persisted once for each configured overlapping window. Its merge path also replaced evidence from earlier windows and incremented the packet count once per alert update. The key now omits the window for this scope, evidence is retained per window, flow references are unioned, and the legacy packet count is the maximum measured window count instead of a sum across overlapping packets/windows. `source_destination_category` continues to preserve separate incidents per source. Source mode, capture, source run, target, and category remain part of the identity. A later independent incident remains possible after the configured quiet/cooldown interval.

The six configuration models persist a monotonically increasing version and UTC `updated_at` value in the existing database. The admin live-operations readiness response now exposes each saved version and update time. Missing configuration returns `null` version/time and remains unconfigured; no configuration rows or operational thresholds were added.

## Configuration and API matrix

Configuration `GET` and `PUT` endpoints are administrator-only. Status and evidence/history access retain their existing authenticated access policy. Each request schema forbids unknown top-level and nested properties unless its schema explicitly allows them. Configuration is not loaded from defaults to make a detector eligible.

| Feature | Configuration API | Persistence model/table | Live input dependency | Additional prerequisite |
|---|---|---|---|---|
| 3 DDoS | `/api/v1/unidirectional/ddos/configuration` | `DdosDetectionConfig` / `ddos_detection_config` | Feature 2 packet metadata, capture timestamp, endpoints, protocol, size and TCP flags as applicable | Valid configured protected CIDRs for direction-aware inbound/outbound checks |
| 4 Reconnaissance | `/api/v1/unidirectional/recon/configuration` | `ReconDetectionConfig` / `recon_detection_config` | Feature 2 endpoints, ports, protocol, flow identity and ordered timestamps | None beyond a matching capture/run |
| 5 Botnet C2 | `/api/v1/unidirectional/botnet/configuration` | `BotnetDetectionConfig` / `botnet_detection_config` | Repeated communication observations with source, destination/service, and actual timestamps | At least the configured count of distinct timed observations/events; one flow is insufficient |
| 6 DNS/DGA | `/api/v1/unidirectional/dns/configuration` | `DnsDetectionConfig` / `dns_detection_config` | Parsed DNS question/response metadata and timestamps | Scapy DNS/question parser availability; encrypted DNS is not decrypted |
| 7 Encrypted session | `/api/v1/unidirectional/encrypted/configuration` | `EncryptedTrafficConfig` / `encrypted_traffic_config` | Visible TLS/QUIC record and session metadata, packet sizes/timestamps, optional fingerprints | Parser/metadata visibility; no payload decryption or direct malware verdict from encrypted content |
| 8 Exfiltration | `/api/v1/unidirectional/exfiltration/configuration` | `ExfiltrationDetectionConfig` / `exfiltration_detection_config` | Feature 2 flow/packet byte totals, timestamps, direction and destination | Explicit valid protected CIDRs; baseline rules need retained completed observations |

`GET /api/v1/unidirectional/live/operations/status` returns configuration-saved/valid/enabled state, version, UTC update time, eligibility, actual worker status/count, matching capture-session ID, received/processed counts, queue/drop/error values, last processed observation timestamp and alert count where the service exposes those values. Missing counters remain unavailable. Its `ACTIVE` state is not inferred from a worker alone.

## Exact configuration schemas

The field names and constraints below are from the existing Pydantic schemas. A `required` field has no Pydantic default. Optional detector blocks omitted from a payload are inactive; enabled blocks must include their explicitly required thresholds and severity. These bounds are validation limits, not recommended operational thresholds.

### Feature 3 — DDoS

Global required fields: `observation_windows_seconds: list[int]` (non-empty, unique members of `{1, 5, 10, 60}`); `alert_cooldown_seconds: int` (0–86,400); `deduplication_scope: "destination_category" | "source_destination_category"`; `metrics_publish_interval_packets: int` (strict integer, 1–1,000,000). At least one configured detector must be enabled. No rate threshold or severity is defaulted.

All detector blocks have required `enabled: bool`; when enabled they also require `minimum_packets: int` (at least 1) and `severity: LOW | MEDIUM | HIGH | CRITICAL`.

| Optional top-level detector block | Additional explicit requirements when enabled | What its evidence represents |
|---|---|---|
| `volumetric` | At least one of `minimum_packets_per_second: float > 0`, `minimum_bytes_per_second: float > 0` | Measured destination packet/byte rate over a capture-time window |
| `syn_flood` | Both `minimum_syn_packets_per_second: float > 0` and `minimum_syn_ratio: float (0, 1]` | Observed SYN counts/rate and SYN share from TCP flags; does not prove failed handshakes |
| `udp_flood` | At least one of `minimum_udp_packets_per_second: float > 0`, `minimum_udp_bytes_per_second: float > 0` | Measured UDP packet/byte rate |
| `destination_fan_in` | `minimum_unique_sources: int >= 2`; optional packet/byte rate thresholds > 0 | Distinct observed source addresses targeting a destination and measured traffic volume |
| `destination_concentration` | `minimum_destination_share: float (0, 1]` | Share of observed packets concentrated on a destination |
| `flow_surge` | `minimum_flows_per_second: float > 0` | Rate of observed distinct flows; flow identity is from supplied metadata |
| `source_distribution` | `minimum_unique_sources: int >= 2`, plus at least one of `minimum_entropy_bits: float >= 0` or `maximum_top_source_share: float (0, 1]` | Observed source distribution/entropy and source concentration |
| `udp_reflection_indicator` | `service_source_ports: list[int]` with at least one port in 1–65,535; `minimum_unique_destinations: int >= 2`; `minimum_bytes_per_second: float > 0` | UDP response-port/size/destination-spread indicator; not proof of reflection or amplification |
| `baseline_burst` | `baseline_minimum_samples: int >= 2`; `minimum_rate_multiplier: float > 1` | Current measured rate compared with retained measured baseline samples |

Each threshold changes the rule crossing; severity is administrator-selected, not calibrated from confidence. Feature 3 needs valid protected CIDRs for direction classification. With missing CIDRs, the engine must not invent inbound/outbound direction.

### Feature 4 — Reconnaissance and port scanning

Required global fields: `observation_windows_seconds: list[int]` (unique values from 1, 5, 10, 60); `alert_cooldown_seconds: int` (strict, 0–86,400); `deduplication_scope: "source_category" | "source_destination_category"`; `metrics_publish_interval_packets: int` (strict, 1–1,000,000). At least one optional detector block must be enabled. Every rule has required `enabled: bool`; an enabled rule also requires `minimum_packets: int` (strict, 1–10,000,000) and severity `LOW | MEDIUM | HIGH | CRITICAL`.

| Optional top-level rule | Extra fields and validation | Measured behavior |
|---|---|---|
| `tcp_port_scan` | At least one of `minimum_unique_destination_ports: int` (strict, 2–65,535), `minimum_port_exploration_rate: float` (>0, <=65,535) | Distinct destination TCP ports or actual port exploration rate per source/window |
| `horizontal_scan` | At least one of `minimum_unique_destination_hosts: int` (strict, 2–10,000,000), `minimum_host_exploration_rate: float` (>0, <=10,000,000); optional `minimum_dominant_destination_port_share: float` (0,1] | Multiple destination hosts and optional concentration on one port |
| `vertical_scan` | Same unique destination port/rate bounds as TCP port scan | Multiple destination ports on a target from a source |
| `udp_scan` | At least one of unique ports (strict 2–65,535), unique hosts (strict 2–10,000,000), or `minimum_port_entropy_bits: float` (0–16) | Actual UDP destination-port/host diversity or port entropy |
| `host_discovery` | At least one unique-host threshold (strict 2–10,000,000) or host rate (>0, <=10,000,000), plus required `protocols: list[str]` (1–16 unique, normalized non-empty names <=16 characters) | Observed host exploration restricted to explicitly selected protocol names |

This schema uses five separate top-level detector fields. A top-level `detectors` object is forbidden. Time rates require valid ordered capture timestamps; malformed/incomplete input is not converted to synthetic scan evidence.

### Feature 5 — Botnet C2 beaconing

Every field below is required: `enabled: bool`; `observation_windows_seconds: list[int]` (1–16 unique whole-second values, each 1–86,400); `minimum_observation_count: int` (3–100,000); `minimum_communication_events: int` (3–100,000); `maximum_coefficient_of_variation: float` (0–2); `maximum_median_absolute_deviation_ratio: float` (0–2); `maximum_timing_jitter_seconds: float` (0–86,400); `minimum_periodicity_score: float` (0–1); `minimum_repeated_destination_count: int` (2–100,000); `minimum_destination_concentration: float` (0–1); `alert_cooldown_seconds: int` (0–86,400); `deduplication_scope: "source_destination" | "source_destination_service"`; `metrics_publish_interval_packets: int` (1–1,000,000); `maximum_tracked_sources: int` (1–100,000); `maximum_communication_keys: int` (1–1,000,000); `maximum_observations_per_key: int` (3–100,000); `maximum_retained_alerts: int` (1–100,000); `severity: LOW | MEDIUM | HIGH | CRITICAL`.

Retention per key must cover both minimum observation/event counts. The products `maximum_communication_keys × maximum_observations_per_key` and `maximum_tracked_sources × maximum_observations_per_key × window_count` each must remain <=250,000. Periodicity and jitter use actual distinct communication event timestamps; one flow or duplicated timestamp is insufficient evidence. Limits bound memory and are not detection thresholds.

### Feature 6 — DNS anomalies, DGA and tunnelling

Required fields: `enabled: bool`; `dga_enabled: bool`; `tunnelling_enabled: bool`; `observation_windows_seconds: list[int]` (1–16 unique whole seconds, 1–86,400); `minimum_dns_queries: int` (2–1,000,000); `dga_minimum_severity`; `ngram_sizes: list[int]` (one or two unique values from `{2,3}`); `tunnelling_minimum_severity`; `alert_cooldown_seconds: int` (0–86,400); `deduplication_scope: "source_domain_category"`; `metrics_publish_interval_packets: int` (1–1,000,000); `maximum_retained_observations: int` (100–250,000); `maximum_retained_alerts: int` (1–100,000). `query_anomaly_enabled` is the actual optional switch defaulting to `false` for legacy compatibility; this does not supply operational thresholds.

| Conditional fields | Validation and purpose |
|---|---|
| When `dga_enabled=true`: `dga_entropy_threshold: float` 0–8; `dga_digit_ratio_threshold: float` 0–1; `dga_maximum_vowel_ratio: float` 0–1; `dga_rare_ngram_ratio_threshold: float` 0–1; `dga_minimum_label_length: int` 1–63; `dga_minimum_indicators: int` 1–5 | All six are required by the schema in this enabled state. Evidence derives from parsed DNS names and configured entropy/character/ngram indicators. |
| When `tunnelling_enabled=true`: `tunnelling_maximum_label_length: int` 1–63; `tunnelling_maximum_query_length: int` 1–253; `tunnelling_minimum_unique_subdomains: int` 2–1,000,000; `tunnelling_minimum_queries_per_second: float` >0 and <=1,000,000; `tunnelling_label_entropy_threshold: float` 0–8; `tunnelling_txt_query_proportion_threshold: float` 0–1; `tunnelling_minimum_indicators: int` 1–6 | All seven are required when enabled. Rate requires query timestamps. Metadata does not expose or decrypt DoH/DoT payloads. |
| When `query_anomaly_enabled=true` | At least one of `query_anomaly_minimum_malformed_packets`, `query_anomaly_minimum_invalid_query_names`, `query_anomaly_minimum_empty_questions` is required (each int 1–1,000,000); `query_anomaly_minimum_severity` is required. |

`enabled` must be true if any child detector is enabled, and if true at least one DGA, tunnelling or query-anomaly child must be enabled. DNS response code, question names/types and malformed/truncated status are reported only where the parser observes them.

### Feature 7 — Encrypted-session metadata

Required fields: `enabled`, `tls_enabled`, `quic_enabled`, `fingerprint_analysis_enabled`, `ja3_enabled`, `ja3s_enabled`, `ja4_enabled`, `behavior_analysis_enabled`, `metadata_anomaly_analysis_enabled` (all strict booleans); `observation_windows_seconds` (1–16 unique whole seconds, 1–86,400); `minimum_observation_count` (strict int 2–1,000,000); `maximum_tracked_flows` and `maximum_retained_observations` (strict int 100–250,000); `maximum_retained_alerts` (strict int 1–100,000); `alert_cooldown_seconds` (strict int 0–86,400); `deduplication_scope: "directional_flow_category"`; `metrics_publish_interval_packets` (strict int 1–1,000,000).

Conditional optional fields: `rare_fingerprint_maximum_occurrences` (int 1–1,000,000) and `fingerprint_severity` when fingerprint analysis is enabled; `tls_metadata_anomaly_minimum_observations` (int 1–1,000,000) and `tls_metadata_anomaly_severity` when TLS metadata anomaly analysis is enabled; `minimum_packets_for_behavior` (int 2–1,000,000), `packet_size_cv_threshold` and `interarrival_cv_threshold` (finite floats 0–100,000), `destination_concentration_threshold` (finite float 0–1), and `behavior_severity` when behavior analysis is enabled; `quic_metadata_anomaly_minimum_observations` (int 1–1,000,000) and `quic_severity` when QUIC is enabled. Severities are `LOW | MEDIUM | HIGH | CRITICAL`.

`enabled` must equal whether TLS, QUIC or behavior analysis is enabled. Fingerprints require TLS; JA3/JA3S/JA4 require fingerprint analysis. These rules analyze visible handshake/fingerprint/session behavior only. JA3/JA4-compatible computation is conditional on visible fields and enabled flags. Encrypted application content is not decrypted and a suspicious session is not confirmed malware.

### Feature 8 — Data exfiltration indicators

All fields are required; the model forbids extras. `enabled: bool`; `observation_windows_seconds: list[int]` (1–16 unique whole seconds, 1–86,400); `minimum_observation_count: int` (2–1,000,000); `minimum_outbound_bytes: int` (1–2^63−1); `minimum_outbound_bytes_per_second: finite float` (>0, <=10^15); `outbound_to_inbound_ratio_threshold: finite float` (1–10^12); `destination_concentration_threshold: finite float` (>0, <=1); `minimum_repeated_large_transfers: int` (2–100,000); `burst_minimum_outbound_bytes: int` (1–2^63−1); `burst_maximum_duration_seconds: int` (1–86,400); `minimum_baseline_samples: int` (3–100,000); `baseline_deviation_multiplier: finite float` (>0, <=1,000,000); `alert_cooldown_seconds: int` (0–86,400); `deduplication_scope: "source_destination_category"`; `metrics_publish_interval_packets: int` (1–1,000,000); `maximum_tracked_flows` and `maximum_retained_observations` (100–250,000); `maximum_retained_alerts` and `maximum_retained_runs` (1–100,000). Each of `volume_severity`, `byte_rate_severity`, `asymmetry_severity`, `repeated_transfer_severity`, `destination_concentration_severity`, `baseline_deviation_severity`, `burst_severity` is `LOW | MEDIUM | HIGH | CRITICAL`.

Outbound evidence requires a configured protected CIDR match on the source and an external destination. Both-private endpoints are not automatically protected; without valid configured CIDRs direction remains unavailable. Byte rate requires an actual positive timestamp span. Baseline-deviation rules use completed retained runs and must have the configured minimum sample count; no default threshold or CIDR is applied.

## Source and evidence audit

| Feature | Existing processing/evidence behavior and supported limits |
|---|---|
| 3 | Incremental configured rules operate on TCP/UDP packet metadata and bounded sliding windows. Evidence includes measured rates/counts, source distribution/entropy, destination share, flags, feature references, flow IDs/references, capture/source-run provenance, configuration version and confidence interpretation. Confidence is normalized rule evidence strength, explicitly not a calibrated probability. DDoS SYN-only evidence is based on observed TCP flags; no SYN-ACK, handshake failure, spoofing or reflection attribution is inferred. |
| 4 | TCP port exploration, horizontal host exploration, vertical ports, UDP scan indicators and selected-protocol host discovery aggregate observed source/host/port/protocol values over timestamped windows. Evidence links contributing Feature 2 flow records. Missing endpoints/timestamps and simulated sources are not promoted to real scan alerts. |
| 5 | Inter-arrival/periodicity calculations use timestamped communication events, distinct event/minimum counts and bounded state. Evidence retains observed intervals, variability/jitter, repeated destination and concentration values. Too few/duplicate-time observations do not establish a periodic beacon. |
| 6 | DNS packet metadata is parsed incrementally into normalized question name, query type, response code, labels, length and anomaly facts. DGA/tunnel indicators are configured heuristic signals, not a malware verdict; no payload inspection or encrypted-DNS decryption is claimed. |
| 7 | Visible TLS ClientHello/ServerHello and QUIC invariant metadata are parsed safely. Fingerprint calculation requires supported visible data and explicit switches. Certificate fields are only usable if present in observed metadata. Payload is not retained for detector evidence; malformed/truncated records remain explicit. |
| 8 | Flow byte totals, direction, actual capture timestamps, destination concentration, transfer repetition, burst and completed-run baseline evidence are retained. Unknown direction, missing spans, incomplete byte totals and unavailable baselines do not become zero-valued measured alerts. |

All six engines keep source provenance distinct among `LIVE_SENSOR`, `PCAP_REPLAY`, and `HISTORICAL_CAPTURE`; simulated/demo input is excluded from SIH detection metrics. Replay dispatch and live dispatch invoke existing processing methods; replay processing throughput is distinct from packet capture-time rates. Alert confidence/severity meanings differ by engine and are not a shared calibrated probability.

## Feature 3 overlapping-window incident verification

The deterministic 100-SYN test builds a generated PCAP with 100 SYN-only TCP packets, 50 source addresses each used twice, one destination and destination port 80, 100 directional flows, one packet per flow, and timestamps spaced 0.02 seconds apart. The total capture-time span is 1.98 s, so the full-capture rate is `100 / 1.98 ≈ 50.505 packets/s`. A 1 s sliding window reports its actual 51 packets over 1.0 s (51 packets/s); the 5 s window contains all 100. This is capture-time traffic rate, not replay throughput.

With `destination_category`, the corrected expected result is one persisted SYN indicator for that capture/run/target/category, with `observation_windows_seconds: [1, 5, 10, 60]`, four per-window evidence entries, all 100 actual flow references, and `contributing_packet_count` 100 (largest observed overlapping-window count; windows are not summed). Source distribution is 2 packets for each of 50 addresses; entropy is `log2(50) ≈ 5.643856` bits; destination packet share is 1.0; all observed flags are `S`. The test does not infer a failed handshake, spoofing, reflection, or attack intent. A second replay has a different capture/run provenance and yields a separate incident.

## Readiness and activation rules

The admin readiness summary records saved/version/update time, validation, enabled detectors, dependencies, configuration eligibility, live-sensor eligibility, worker state/count, capture ID, input counters, queue/drop/error counters, last processed live observation timestamp and alert state. `ACTIVE` requires a matching active live run with processed observations. A worker without records stays waiting; an active capture lacking a matching detector run is degraded. Capture starts only through the existing explicit administrator action. This validation did not start live capture.

Feature 3 and Feature 8 require direction configuration; Feature 6 requires available DNS parsing; Feature 7 may require TLS/QUIC parser components for enabled paths. The interface allow-list and capture access must be ready for live eligibility. A detector can be replay-tested while live sensor prerequisites are unavailable; these states are kept separate.

## Test evidence categories and limitations

### Deterministic synthetic fixtures

The Feature 1/2/3/IOC/incident/Copilot end-to-end test generates a small PCAP and PCAPNG. These prove reproducible parser, replay, provenance, metric, evidence and linkage code paths, not real-world detector efficacy. The Feature 3–8 unit/integration suites also use generated packet/flow/DNS/TLS/QUIC fixtures. A passing test is synthetic software evidence.

### Genuine captures

Repository search found no authorized `.pcap`, `.pcapng`, `.cap` or `.pcap.gz` capture. Genuine-capture validation is **BLOCKED**. No generated fixture is relabelled genuine.

### Live sensor

No NIC capture, provider open, or live packet processing was run in this phase. Live sensor verification is **NOT TESTED**. The existing live dispatcher is covered by deterministic provenance/session matching tests; that is not a live capture result.

### Before operational claims

Use a lawful authorized capture and record its hash, capture ID, packet/flow characteristics and expected detector evidence. Then separately validate an approved passive interface and current provider permission on the target host, confirm a fresh `LIVE_SENSOR` session ID and actual received/processed records, stop capture, and verify workers terminate. Review false-positive behavior against a representative labeled corpus before describing any heuristic as effective in production.

## Verification run

All backend tests used a fresh process-only `DATABASE_URL` pointing to a temporary SQLite file. No `.env`, configured PostgreSQL database, or live interface was used.

| Check | Result |
|---|---|
| Focused Features 3–8, live dispatch, Phase 5 PCAP/PCAPNG E2E and authenticated alert WebSocket tests | 164 passed, 104 warnings in 129.61 s |
| Full backend suite (includes Features 1–2, Features 9–13, Copilot, authentication/lockdown authorization and all existing tests) | 470 passed, 210 warnings in 361.88 s |
| Frontend test suite | 88 passed, 0 failed |
| Frontend production build | Passed; 2,971 modules transformed. Vite emitted the existing stale `caniuse-lite` data notice. |
| `git diff --check` | Passed; Git only printed working-copy LF-to-CRLF notices for existing repository line-ending policy. |
| Genuine authorized PCAP/PCAPNG | Not available in the repository; not run. |
| Live sensor | Not run by design for this phase. |

The test suite emitted existing deprecation warnings (primarily SQLAlchemy `utcnow`, Pydantic class-style config, and FastAPI `on_event`) plus a Scapy DNS field warning. No new dependency was added.

