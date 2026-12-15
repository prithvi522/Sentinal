# SIH26145 Feature 6: DGA and DNS Tunnelling Detection

## Scope and safety

Feature 6 analyzes metadata visible in actual DNS packets. It is independent from the DDoS, reconnaissance, and Botnet C2 detector pages. It performs no DNS lookups, payload decryption, packet transmission, active scan, or mitigation. Live, PCAP replay, and historical-capture observations are kept under separate source provenance.

The detector is an indicator engine. A suspicious domain name is not proof of a DGA, malware infection, DNS tunnel, or command-and-control activity. `confidence_score` is an uncalibrated evidence-coverage ratio: matched configured indicators divided by evaluated indicators. It is not a statistical probability.

## DNS metadata source and parsing

Feature 1 uses the existing Scapy packet parser. A packet becomes a DNS candidate when Scapy exposes a DNS layer or the observed TCP/UDP source or destination port is 53. For parsed messages, the parser records question name, query type, query class, transaction ID, query/response bit, response code when a response is observed, and TCP or UDP transport. DNS response questions are tracked as responses and are not counted as queries. A port 53 packet with no valid Scapy DNS layer is recorded as a malformed candidate. A parsed message without a question is reported as insufficient data.

Feature 2 continues to receive the existing question-name and query-type measurements. The DNS detector receives the same packet's DNS header/question metadata, capture timestamp, IP endpoints, ports, packet size, Feature 2 flow ID where available, and capture/source ID. Feature 1 stores DNS packet metadata in its existing bounded packet metadata sidecar for subsequent explicit historical analysis. Older sidecar records without DNS fields remain insufficient; the detector does not reconstruct missing DNS names.

The engine supports DNS over UDP and TCP port 53 when the current parser exposes a valid DNS layer. TLS on port 853 and encrypted HTTPS/QUIC candidates are counted only as encrypted-transport candidates. Port 443 traffic is not asserted to be DoH. DNS-over-HTTPS and DNS-over-TLS contents are never decrypted and query names are shown as unavailable unless they were separately observable in plaintext metadata.

Malformed messages and invalid names are kept as status observations with a reason; invalid data is not silently converted into a valid domain. The parser caps DNS questions per packet at 50.

## Name normalization

The original observed name is retained as evidence. Normalization removes one trailing DNS root dot, applies IDNA ASCII/punycode encoding to each label, and lowercases the canonical representation. Empty labels, labels over 63 octets, non-printable labels, unsupported IDNA values, and names over 253 octets are marked `INVALID`. Missing names are marked `UNAVAILABLE`. The original and normalized values are kept separately, so normalization does not erase the capture evidence.

## DGA indicators

For each normalized queried name, the engine calculates the domain and label lengths, label count, maximum and average label lengths, numeric-label ratio, digit/alphabetic/vowel/consonant ratios, unique-character count, character frequencies, Shannon character entropy, and maximum consonant run. Configured character bigrams and trigrams are counted. N-gram rarity is measured against the observed in-window query-name corpus only; no external or trained language/domain model is present. Repeated query counts and packet-timestamp rates are included in the evidence.

The DGA indicator is emitted only after the administrator's configured minimum query count and configured minimum number of character/structure checks are satisfied. The checks are high character entropy, high digit ratio, low vowel ratio, rare configured n-gram distribution, and long label. Entropy alone cannot emit an alert. A DGA alert is named `DGA_SUSPICIOUS_DOMAIN_INDICATOR`.

## DNS tunnelling indicators

The tunnelling engine groups queries by source IP and the final two labels of the queried name, then analyzes actual query-length distribution, maximum label length, unique query names, unique subdomains, label entropy, query type distribution, TXT proportion, and query frequency. The last-two-label grouping is intentionally simple and is **not** public-suffix aware. The alert includes resolver distribution/concentration, actual flow references, and the configured observation window.

Tunnelling indicators include a long subdomain label, long full query name, configured unique-subdomain count, configured query rate, high subdomain-label entropy, and configured TXT-query proportion. A TXT request by itself is not considered malicious. The configured minimum number of satisfied checks must be met before `DNS_TUNNELLING_INDICATOR` is emitted.

The detector does not contain a hardcoded CDN, tracking, analytics, or update-service allowlist. Multiple administrator-configured indicators reduce single-feature false positives, but legitimate high-entropy service names can still resemble a tunnelling pattern and require analyst review.

## Timestamps, windows, and rates

Every rate uses observed packet timestamps parsed as UTC. Out-of-order events are accepted within the largest configured observation window, inserted by timestamp, and counted. Events older than that bounded window are excluded. Duplicate timestamps are reported. Query rate per configured window is the actual query count within the timestamp-anchored sliding window divided by that configured window's duration. The API also reports count divided by the actual observed timestamp span when that span is non-zero; a zero-duration span has no observed-span rate. Replay wall-clock speed is never used as traffic rate.

Replay processing throughput is reported separately by the existing replay status. Historical and live sources have their own source states and metrics.

## Configuration and authorization

The API persists one administrator-owned JSON configuration row in `dns_detection_config`. No operational threshold is filled in by application code. `PUT` validates the full payload with strict extra-field rejection and is accepted only for an administrator. Analysts can read authorized status/history/evidence but cannot read or change administrator configuration. Configuration cannot be changed while DNS analysis sources are active.

Required common fields are:

- `enabled`, `dga_enabled`, `tunnelling_enabled`
- `observation_windows_seconds`, `minimum_dns_queries`, `ngram_sizes`
- `dga_minimum_severity`, `tunnelling_minimum_severity`
- `alert_cooldown_seconds`, `deduplication_scope`
- `metrics_publish_interval_packets`
- `maximum_retained_observations`, `maximum_retained_alerts`

When DGA is enabled, the administrator must supply:

- `dga_entropy_threshold` (0–8 bits per character)
- `dga_digit_ratio_threshold` and `dga_maximum_vowel_ratio` (0–1)
- `dga_rare_ngram_ratio_threshold` (0–1)
- `dga_minimum_label_length` (1–63)
- `dga_minimum_indicators` (1–5)

When tunnelling is enabled, the administrator must supply:

- `tunnelling_maximum_label_length` (1–63)
- `tunnelling_maximum_query_length` (1–253)
- `tunnelling_minimum_unique_subdomains` (2 or more)
- `tunnelling_minimum_queries_per_second` (positive)
- `tunnelling_label_entropy_threshold` (0–8 bits per character)
- `tunnelling_txt_query_proportion_threshold` (0–1)
- `tunnelling_minimum_indicators` (1–6)

`ngram_sizes` is a unique list containing `2`, `3`, or both. Observation windows are unique positive seconds, capped at 24 hours and 16 entries. Packet metrics publishing must be a positive explicit integer. The state-retention maximum is bounded to 250,000 observations. Severity must be one of `LOW`, `MEDIUM`, `HIGH`, or `CRITICAL`.

`query_anomaly_enabled` can turn on a separate `DNS_QUERY_ANOMALY` indicator. If enabled, the administrator supplies one or more positive per-window thresholds for malformed DNS query packets, invalid query names, or parsed query messages with no question, plus a severity. Legacy saved configurations without this field load it as disabled; no alert threshold is inferred. Evidence is grouped by source and actual capture timestamp. Malformed responses and DNS packets without a confirmed query message do not count as query anomalies.

The frontend leaves a missing configuration blank, uses an explicit save action, and preserves dirty text after polling or failed validation. It does not inject thresholds.

## Streaming, persistence, and API

An explicit live-capture start, explicit PCAP replay, or explicit historical analysis action must call `start_source`; backend startup creates no DNS worker. The bounded queue owns a single worker and reports drops, processing errors, and current/peak depth. State is isolated by source type and capture/run. The data state is evicted when the largest configured timestamp window expires or when the observation capacity is reached.

Configuration and evidence-backed incidents are stored additively in `dns_detection_config` and `dns_detection_alerts`. Existing records and database files are not reset. The application's existing additive `Base.metadata.create_all` startup registers these tables. Alert rows use the configured retention count; history is paginated by the API.

Endpoints under `/api/v1/unidirectional/dns`:

- `GET /status` — parser, configuration, worker/source, queue, and observation health.
- `GET /configuration` — administrator-only saved state/configuration/validation errors.
- `PUT /configuration` — administrator-only validated persistence.
- `GET /history` — authenticated, paginated alert history with source/capture/category filters.
- `GET /alerts/{alert_id}/evidence` — authenticated alert evidence.
- `POST /captures/{capture_id}/analyze` — explicit historical analysis of a completed capture's retained Feature 1 metadata.

Live and PCAP replay submit packet metadata to the DNS engine. Genuine alerts use the existing ticket-authenticated `/api/v1/ws/alerts` WebSocket connection and the existing `unidirectional_alert` channel. There is no second notification service.

## Benchmark

The reproducible harness is `backend/scripts/benchmark_dns_detection.py`. Invoke it with a real local PCAP/PCAPNG and an explicit administrator configuration JSON:

```powershell
cd backend
python scripts/benchmark_dns_detection.py path\to\capture.pcap path\to\dns-config.json
```

The harness validates the supplied config, parses the capture incrementally, runs Feature 2 flow extraction and the DNS worker, and stores alerts in a temporary isolated SQLite database. It reports dataset SHA-256, operating system/hardware, duration, packet/query/flow throughput, capture-time windows, feature and alert latencies, CPU time, working-set change, queue depth, drops, and errors. No network traffic is generated; an in-process broadcaster measures local publication call duration. Benchmark values depend on the supplied capture, configuration, and host. No result is claimed until the script has been run on a named dataset.

Measured smoke benchmark (15 December 2026, local synthetic documentation-range PCAP, not representative of production capacity): 20 packets / 1,410 packet bytes (1,754-byte file), SHA-256 `5773009faea7fb2af363777efa161438babac12000dcba9bf1739d4179e112f5`, 20 DNS queries, 20 flows, one source and resolver, three unique query names (A=15, TXT=5), capture timestamps spanning 3.8 seconds. Windows 11 10.0.26300, AMD64, Intel Family 6 Model 151, 12 logical CPUs, Python 3.12.10; measured processing duration 0.7314 seconds. Results: 27.34 packets/s and flows/s, 0.01542 Mbps, 27.34 DNS queries/s processing throughput, 5.26 queries/s across the full capture timestamp span, 2 queries/s in the configured 10-second window, and 0.333 queries/s in the configured 60-second window. CPU time was 0.5938 seconds (81.18% of one core); working set was 206,221,312 bytes at start and 207,966,208 bytes at end (+1,744,896 bytes); queue peak was 20/10,000, with zero drops or processing errors. Average/max DGA feature time was 0.506/0.895 ms; tunnelling feature time 0.196/0.311 ms; alert generation 0.941/15.477 ms; in-process publication calls averaged 0.00079 ms (0.0017 ms max). The smoke configuration produced six persisted heuristic alerts and 56 updates; these are only detector outputs for this test input and do not indicate threats or production accuracy. The local Scapy setup reported libpcap unavailable; this PCAP replay result does not verify live capture.

## Known limitations

- No trained DGA/domain language model or external reputation feed is included. The detector is explainable, configuration-driven heuristics only.
- Last-two-label tunnelling groups are not public-suffix aware; some multi-label public suffixes can combine unrelated domains.
- No hardcoded allowlist exists for legitimate CDN/tracking/update domains. Analyst review is required for suspicious indicators.
- DNS payload contents encrypted by DoH/DoT are unavailable. Port-based encrypted transport candidates are not proof that the connection carries DNS.
- Historical analysis is limited by the capture's retained packet-metadata count and whether the metadata was written by a parser version that included DNS fields. Truncated capture metadata is surfaced in the result.
- Live capture depends on the host's explicitly approved passive sensor interface and packet capture provider. A page loading or PCAP test does not prove a live sensor or physical one-way isolation.
- Confidence is indicator coverage, not calibrated probability; severities are administrator-selected.
