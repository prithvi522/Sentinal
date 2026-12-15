# SIH26145 Feature 7: Encrypted Traffic Metadata Analysis

Feature 7 is a passive, metadata-only TLS and QUIC analyzer available at `/unidirectional-defense/encrypted-traffic`. It accepts packets from the existing live sensor, PCAP replay, or an explicit historical-analysis action. Source types and run IDs remain separate in status, flows, and alert history.

## Privacy and protocol coverage

The implementation does not access TLS keys, decrypt TLS application data, remove QUIC header protection, decrypt QUIC Initial or handshake packets, intercept TLS, probe hosts, transmit packets, or initiate connections. Packet payload bytes are transient input to the TLS record/handshake parser and are not written to Feature 7 storage. Stored data consists of parsed visible fields and flow/timing references.

TLS candidate parsing is limited to TCP ports 443, 853, and 8443. It reassembles bounded TCP sequence data for each directional flow, up to 65,535 buffered bytes per stream, and parses complete visible ClientHello or ServerHello handshake messages. Truncated or invalid records return a reason/status. Encrypted application-data records expose their record type, version and declared length only; the record body is discarded without inspection. TCP retransmissions, out-of-order segments, captures beginning midstream, and one-direction captures may leave a handshake unavailable. TLS 1.3 encrypted handshake messages after ServerHello are not parsed. SNI is retained only when observable; an ECH extension indicator may be recorded, but ECH contents are not interpreted.

JA3 is calculated from the observed ClientHello legacy version, ordered cipher suites, ordered extension identifiers, supported groups and EC point formats. GREASE values are excluded. Both the canonical input and MD5 fingerprint are retained when JA3 is enabled. JA3S uses the observed ServerHello legacy version, selected cipher suite and ordered extensions, excluding GREASE, and retains its canonical input and MD5 value. A missing ServerHello remains `NOT_OBSERVED`.

JA4 support is implemented as the JA4 TLS-over-TCP ClientHello format identified by `sih26145-encrypted-metadata-1.0.0`. It uses the highest non-GREASE `supported_versions` offer (or ClientHello legacy version when that extension is absent), SNI presence, non-GREASE cipher and extension counts, the first ALPN value, sorted cipher values, sorted non-SNI/non-ALPN extensions, and signature algorithms in their observed order. The implementation is checked against the JA4 reference vector `t13d1516h2_8daaf6152771_e5627efa2ab1`. QUIC JA4 is unavailable because this implementation does not decrypt QUIC handshake contents.

The QUIC parser handles the invariant fields in long headers: version, header form, observable long-header packet type for supported QUIC v1/v2, source/destination connection-ID lengths, header length, and packet size. Version Negotiation version lists are shown when present; unknown versions are reported as unsupported. Short headers have limited metadata because connection-ID length and spin-bit state cannot be recovered without header-protection removal. No QUIC payload or protected field is decrypted or unprotected.

## Streamed measurements and detection

Per directional flow, the engine keeps packet and byte totals, observed capture timestamps, packet-size samples (bounded to the latest 4,096 values), and TLS/QUIC metadata references. Mean, median, min/max, population standard deviation, coefficient of variation, flow duration, and inter-arrival values use packet timestamps from the capture in UTC. A flow with fewer than two timestamps has no established duration or inter-arrival rate. Replay processing speed is kept out of traffic rates.

Configured sliding windows retain timestamped encrypted-candidate observations up to the administrator's observation bound. Window summaries count observed TLS versions, JA3/JA3S/JA4 values, ALPN values, cipher suites and destinations. Flow and window state are bounded; evictions are counted separately from input queue drops. Metrics are published after the configured number of submitted source packets, including packets that are not TLS or QUIC candidates.

Alerts are explainable metadata indicators, not malware attribution:

- `UNUSUAL_TLS_FINGERPRINT`: a configured fingerprint appears no more than the administrator's per-window occurrence limit after the minimum number of handshake observations. Local intelligence matches are informational evidence; rarity alone is not malicious attribution.
- `TLS_METADATA_ANOMALY`: configured counts of malformed, truncated or unsupported visible TLS metadata are reached.
- `ENCRYPTED_TRAFFIC_BEHAVIOR_ANOMALY`: configured minimum packet count and one or more packet-size variation, inter-arrival variation or source-to-destination concentration thresholds are reached.
- `QUIC_METADATA_ANOMALY`: configured counts of truncated headers or unsupported versions are reached.

Configured severity is used. `confidence_score` is null: no statistical probability is claimed. Alert evidence includes capture-time timestamps, source type/run/capture, the contributing flow reference, parser version, matched indicator and relevant measured values. Cooldown updates the same flow/category/window incident; observations from replay, live sensor and historical analysis are not combined.

## Administrator configuration

The API prefix is `/api/v1/unidirectional/encrypted`:

- `GET /status`: authenticated service, parser, queue, source and intelligence state.
- `GET /configuration` and `PUT /configuration`: administrator-only configuration.
- `GET /flows`, `GET /history`, `GET /alerts/{alert_id}/evidence`, `GET /intelligence`: authenticated data access.
- `POST /intelligence`: administrator-only local fingerprint record import with source, dataset version, label, provenance and source reliability.
- `POST /captures/{capture_id}/analyze`: explicit authenticated analysis of a completed Feature 1 capture with retained packet metadata.

The `EncryptedTrafficConfiguration` Pydantic schema requires explicit enable switches, `observation_windows_seconds`, `minimum_observation_count`, flow and metadata retention bounds, `alert_cooldown_seconds`, `deduplication_scope` (`directional_flow_category`), and positive `metrics_publish_interval_packets`. Each enabled detector family also requires its own explicit threshold and severity. No operational threshold or packet interval is defaulted. A configuration is stored in the existing application database in the additive `encrypted_traffic_config` table; observations, alerts and local intelligence use separate Feature 7 tables. Existing records are not reset. The current application startup calls SQLAlchemy `Base.metadata.create_all`, which creates these new tables without changing existing table rows.

The UI edits a controlled draft and only sends `PUT` after an explicit administrator action. Background refreshes preserve dirty text; server configuration replaces it only when pristine or after a confirmed save/reset. Analysts can view permitted health, flow and alert data but cannot view or alter the admin-only configuration.

## Streaming, history and validation

The existing WebSocket manager publishes `encrypted_traffic_metrics` and `encrypted_traffic_alert` events on the existing `unidirectional_alert` channel. No Feature 7 worker starts during backend startup. Existing authorized explicit capture/replay actions may start an enabled Feature 7 source; historical analysis starts only through its explicit API action. Queue capacity, flow state, stream buffers, samples, observation windows, and paginated API results are bounded. Simulated origins are excluded.

Feature 1 can retain parsed TLS/QUIC metadata in its packet metadata sidecar. Historical analysis consumes those retained fields; it does not reconstruct missing handshakes from unavailable bytes. PCAP replay feeds actual packet bytes incrementally into the same bounded TLS/QUIC parser. There is no active capture test in this implementation report unless an approved interface and packets were actually observed.

The deterministic tests use synthetic TLS handshake bytes and invariant QUIC headers constructed only inside test fixtures. The JA4 check includes the published reference vector. The offline benchmark script accepts an actual PCAP/PCAPNG and an explicit configuration file, stores benchmark output in a temporary isolated SQLite database, and reports measurements for that host and capture; it does not claim production capacity. Alert callback latency in the script measures an in-process callback, not a remote browser/WebSocket round trip.

Known limits: TCP candidate ports are currently 443, 853 and 8443; UDP QUIC recognition is limited to port 443. TLS 1.2/1.3 visibility depends on capture position and direction. The engine does not validate a server certificate, infer missing reverse traffic, identify malware from encrypted bytes, use mandatory external fingerprint feeds, or provide a calibrated probability. QUIC short-header connection IDs, spin bit and protected packet contents remain unavailable.

## Reproducible benchmark

Provide a complete explicit JSON document conforming to the administrator schema; the benchmark does not invent thresholds:

```powershell
python backend/scripts/benchmark_encrypted_traffic.py `
  --pcap path\to\capture.pcapng `
  --configuration path\to\feature7-configuration.json `
  --output feature7-benchmark.json
```

The JSON report records PCAP SHA-256, packet count, OS, processor string, Python version, configuration, duration, packets/handshakes/QUIC headers/fingerprints per second, parser/detection/callback latency, process CPU time, sampled working set, queue depth, input drops, state evictions and generated alert count. Results are specific to that run.
