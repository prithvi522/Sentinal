# Feature 4 Reconnaissance Replay Benchmark

Feature 4 uses the existing PCAP replay measurements. A run is tied to one dataset SHA-256, replay speed, Feature 2 limits, and reconnaissance configuration version. The response includes the host OS, architecture, processor, logical CPU count, Python version, capture size, measurement duration, and capture timestamp span so results can be reproduced and compared.

## Run a benchmark

1. As an administrator, save a valid configuration with `PUT /api/v1/unidirectional/recon/configuration`. Record the returned configuration version. The thresholds and observation windows must be chosen for the environment being measured; the service supplies no production threshold defaults.
2. Start a replay with a real, approved PCAP or PCAPNG using `POST /api/v1/unidirectional/replay/pcap/start`. Use the same explicit speed for each comparison. A speed of `0` processes the capture as fast as the host allows.
3. Poll `GET /api/v1/unidirectional/replay/pcap/status` until the run is complete. Save the complete response, including `file_sha256`, `benchmark_context`, `metrics`, and `metrics.reconnaissance`.
4. Repeat with the same dataset, Feature 2 limits, Feature 4 configuration version, and host conditions when comparing changes.

The replay reports packets/s and flows/s using backend wall-clock processing time. It reports Mbps processed, packet processing and alert publication latency, CPU time and one-core utilization, sampled working set, queue depth, and dropped records. Feature 4 source counts, queue drops, processing latency, alert publication latency, alert counts, and configuration version are under `metrics.reconnaissance`.

Replay throughput is not the capture-time packet rate. The capture timestamps and timestamp span are reported separately. Live sensor metrics are maintained separately from replay metrics. A PCAP replay is always labeled `OFFLINE_PCAP_REPLAY`, never `LIVE_SENSOR`.

The repository's deterministic PCAP integration test is a correctness smoke test, not a capacity benchmark. Do not use its small packet count as a representative throughput claim. Record actual replay output for the dataset and hardware under evaluation; unavailable values remain null or unavailable.
