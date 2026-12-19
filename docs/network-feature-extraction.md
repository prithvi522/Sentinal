# Feature 2: Network Feature Extraction

Feature schema version `1.0` is produced by
`app.services.unidirectional.features.StreamingFeatureExtractor`. Call
`consume(packet_metadata)` once for each observed packet. It updates bounded
flow state and returns the latest feature record for that directional flow.
It does not label threats, score confidence, or create alerts.

## Record contract

Each record has `feature_schema_version`, `feature_id`, `timestamp`,
`source_capture`, `flow_id`, `first_observation`, `last_observation`,
`window_start`, `window_end`, `flow`, `feature_groups`, and `availability`.
Feature records preserve original capture timestamps and a directional flow
key. Packet and byte counters include every parsed packet for a tracked flow.
Late timestamps are counted and omitted from sliding-window measurements;
their counts are exposed in `timing.out_of_order_timestamp_count` and
`timing.out_of_order_window_packet_count`.

`feature_groups` has stable groups for future detectors:

| Group | Measurements available to future engines |
| --- | --- |
| `traffic_volume` | Cumulative and rolling packet/byte counts and rates |
| `timing` | Inter-arrival mean, deviation, range, and out-of-order counts |
| `tcp` | Observed flags, SYN counts, ratio, and rates |
| `dns` | Visible DNS question names, lengths, label entropy, n-gram score, and query types |
| `encrypted_transport` | TLS/QUIC port hints, supplied handshake metadata, and explicit decryption state |
| `source_behavior` | Rolling source IP entropy, destination host/port fan-out, and protocol counts |
| `directional_volume` | Inbound/outbound byte counts and ratios when every packet's direction is known |
| `packet_size` | Minimum, maximum, and mean observed packet size |

The groups supply network measurements for DDoS, C2 periodicity, DGA/DNS
tunnelling, encrypted-traffic metadata, reconnaissance, and exfiltration
detectors. Detection logic belongs in a later module.

## Evidence and limits

- DNS extraction reads question names and query types only. It does not retain
  arbitrary packet payloads. Names are sample-limited; the full query count and
  a truncation flag are retained.
- Port 443/853/8443 is a transport hint, not proof of TLS or QUIC. The current
  PCAP parser does not extract JA3/JA3S/JA4 or decrypt payloads. Optional
  handshake fields are accepted by the interface when a trusted parser exposes
  them; otherwise the record gives an unavailable reason.
- Directional byte totals are unavailable unless
  `UNIDIRECTIONAL_PROTECTED_CIDRS` identifies the monitored network and every
  packet can be classified. Unknown bytes are not assigned to either direction.
- Feature memory is bounded by `PCAP_FEATURE_FLOW_STATE_LIMIT` and
  `PCAP_FEATURE_WINDOW_PACKET_LIMIT`. Captures can have more flows than the
  flow-state limit; the API marks the retained records as truncated.
- The feature API retains the highest-byte tracked flows up to
  `PCAP_FEATURE_RECORD_LIMIT`. It publishes snapshots every
  `PCAP_FEATURE_PUBLISH_INTERVAL_PACKETS` packets while processing and publishes
  a final snapshot when processing ends.
- `PCAP_FEATURE_WINDOW_SECONDS` sets the capture-time window. A bounded event
  limit can shorten the effective window during unusually dense captures; the
  configured window length and retained packet limit are available from the
  ingestion health response.

The authenticated API is
`GET /api/v1/unidirectional/captures/{capture_id}/features`, with `page` and
`page_size` pagination. The Network Features page reads this API and displays
the actual extracted values and unavailable fields.
