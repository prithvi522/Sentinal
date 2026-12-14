# SIH26145 Live Traffic Readiness and PCAP Replay

## Current host result

The audited host is Windows 11. It has Scapy 2.6.1, but Scapy reports `conf.use_pcap == False`, `wpcap.dll` is not loadable, and the process is not elevated. No interface is configured in `UNIDIRECTIONAL_ALLOWED_INTERFACES`. Live sensor capture is therefore unavailable on this host. The backend does not start a capture worker during startup.

The offline parser is independent of the live capture provider. It can read PCAP and PCAPNG files through Scapy's `PcapReader` and can replay them through the incremental feature and detection pipeline.

## Configure a live passive sensor

1. On Windows, install Npcap manually using the [official Npcap installer](https://npcap.com/). Scapy recommends Npcap on modern Windows and documents its [Windows installation notes](https://scapy.readthedocs.io/en/latest/installation.html) and [capture-provider behavior](https://scapy.readthedocs.io/en/latest/usage.html). Do not install it through this application. Restart the backend after installation and verify `/api/v1/realtime/interfaces` reports the provider as available.
2. On Linux, install the distribution's libpcap package if using Scapy/libpcap. Scapy can also use Linux AF_PACKET sockets; the process needs the host's required raw-capture permission for the selected interface.
3. Configure only the dedicated passive ingress interface, for example `UNIDIRECTIONAL_ALLOWED_INTERFACES=<exact-interface-name>`. The API returns only configured interface names that exist on the host. An empty allow-list never falls back to capturing all interfaces.
4. Start the sensor explicitly from the authenticated SIH live-sensor control. A successful start reports permission as granted; the status changes from `WAITING_FOR_TRAFFIC` only after a packet is received and validated. The live start response alone does not prove traffic was received.
5. Confirm the returned provider, version, permission state, last packet timestamp, capture error, and packet counters. Do not configure a monitored production interface merely to test capture. No physical data diode or one-way isolation is verified by this software.

Scapy recommends Npcap rather than legacy WinPcap on modern Windows. Use the official project documentation for installer options and avoid conflicting WinPcap/Npcap installations. The backend does not install or change these components.

## Offline PCAP replay

The SIH page's PCAP replay panel uploads one selected capture, reads packets incrementally, preserves each capture timestamp, observes configured replay speed, and supports pause, resume, and cancel. Replay output is labeled `OFFLINE_PCAP_REPLAY` and is not included in live-sensor rate counters. Feature windows feed the existing SIH engine; replay flows and alerts retain the replay source tag.

The existing Feature 1 capture upload remains unchanged. It still reads packets incrementally and updates stored feature windows. PCAP replay is an explicit separate action and never transmits replay packets to the captured hosts.

## Reproducible benchmark

Use a real, authorized PCAP/PCAPNG file. From `backend/`, with the project's backend environment active:

```powershell
python scripts/benchmark_pcap_replay.py C:\captures\authorized-capture.pcapng --speed 0
```

The JSON result includes file SHA-256 and size, capture timestamp span, OS, architecture, processor, CPU count, Python version, replay speed, feature-window settings, queue capacity, packet/flow throughput, Mbps, packet-processing latency, detector alert-generation latency when alerts occur, CPU time/utilization, sampled process working-set baseline/peak, queue depth, and dropped/failed records. It measures this backend process and its configured database; replayed observed flows and actual detections are persisted through the existing engine. Use an appropriate development database if you do not want benchmark records in the current database. The script never resets or deletes database rows.

No source PCAP file was present in the repository at the time of this implementation, so no real-dataset throughput or resource result is claimed. The functional replay tests use a small deterministic packet capture fixture and are not a capacity benchmark.

## Software boundary

The live path uses Scapy `AsyncSniffer` with an explicit interface and `store=False`; its callback queues captured packets for local metadata parsing. The offline path reads a local file with `PcapReader`. Those paths contain no packet-send, connection-open, active-scan, injection, firewall, or mitigation call. Flow persistence and WebSocket updates are local application outputs. These software properties do not prove that hardware wiring, NIC configuration, or a data diode physically blocks reverse traffic.
