# SIH26145 known limitations and external verification

**Updated:** 2026-12-22. These limits are evidence boundaries, not claims of completion. Check the live deployment before a demonstration because database records and host availability can change.

## Live capture and passive hardware

- Source code and fixtures cover passive capture lifecycle and replay, but no live capture session was started for this work. Historical readiness documentation records a Windows host where Scapy/Npcap was unavailable to the application and no approved interface was configured; that finding was not rechecked on 2026-12-22.
- A successful provider status or capture session does not prove that a physical interface is receive-only. Actual approved interface, permission, packet delivery, counters and worker shutdown require authorized host verification.
- Software-level Feature 13 checks cannot prove a physical TAP/data diode, wiring direction, blocked return path, NIC capabilities or absence of host-level routes. Hardware is **NOT_VERIFIED** unless the actual hardware is independently inspected and accepted by an authorized reviewer.
- NetFlow/IPFIX/sFlow-style normalized record ingestion is not evidence of a native collector/exporter listener or protocol interoperability.

## Features 2–8

- Feature 2 DNS/TLS/QUIC/fingerprint values depend on what the capture contains and what the passive parser can observe. Missing fields remain unavailable. No TLS payload decryption occurs.
- Directional/exfiltration results require valid administrator-configured protected CIDRs. Private address space alone does not identify the protected network.
- Features 3–8 require valid saved administrator configuration. No configuration from the operational database was inspected in this work; thresholds, CIDRs, active engines and live results are therefore not asserted.
- Unit and replay tests establish deterministic code behavior for tested fixtures. They do not establish live detector accuracy, production false-positive rate, coverage of all threat variants, or continuous operating state.

## Feature 9 AI/ML

- No current operational dataset, model artifact, promoted model, independent test set, or live inference record was read from the configured database.
- Synthetic demo fixtures are not model-training evidence. A model remains not ready unless the real dataset, capture-level split, training, independent evaluation, artifact validation and administrator promotion succeed.
- Dataset representativeness, class balance, label correctness, drift, precision/recall and confidence calibration require real independently reviewed evidence. A reported heuristic or raw vote score is not a calibrated probability.

## Feature 10 threat intelligence

- The SIH IOC workflow provides local import and explicit historical correlation. Automatic live-feed refresh and continuous correlation of newly observed operational records are not established by this audit.
- VirusTotal, ThreatFox, AbuseIPDB and Shodan integrations are optional, credential-dependent external services. Credentials, quotas, account permissions, data-disclosure approval and live provider availability were not tested. No indicator/provider request was made for this work.
- A local IOC equality match is not proof of compromise or an independent reputation verdict. Provider and source confidence is only available when supplied by that source.
- Protected IP/domain indicators must not be transmitted externally without explicit authorization and a data-disclosure review.

## Feature 11 incidents and reporting

- Incident correlation is an explicit configured administrator action and uses stored evidence. It is not an automatic incident pipeline for every alert.
- Existing incident snapshots and digests are application integrity checks, not immutable cryptographic chain-of-custody. Actual database records and user assignments were not inspected.
- The new Copilot `security_report_generation` action returns a structured alert JSON object from a persisted record. It does not create a PDF or persistent report. PDF export is available only through existing module exporters where implemented and when the required library is present.

## Feature 12 performance

- No real PCAP benchmark or hardware measurement was performed in this implementation pass. 15,000 flows/s, 100 Mbps and bounded latency remain proposal targets, not measured results.
- Synthetic benchmark measurements are not live network capacity. A reproducible report needs dataset hash/source authorization, duration, software/hardware settings, CPU/memory, queue depth, latency distribution, dropped records and errors.
- Results must not be compared without matching capture, environment and benchmark configuration.

## Feature 13 and enforcement

- Feature 13 source scanning and tests are evidence about reviewed software paths only; dynamic imports, native dependencies, wrappers, host configuration and hardware can be outside that evidence.
- Enforcement Phase 4.2 is scaffolding and retains a **NO-GO** decision. H-5 named-pipe/service identity remains open until real disposable-Windows integration evidence is independently reviewed.
- No helper/service, named pipe, scheduled task, firewall operation or enforcement path was activated. Detections are not automatically connected to enforcement. Monitoring and enforcement are separate trust boundaries.

## Copilot

- The 19 registered capabilities added in this phase are deterministic, read-only local-record actions tested with temporary SQLite fixtures. They return evidence and provenance and use `NO_DATA` when records are absent.
- IOC capabilities search the local Feature 10 store only. They do not call VirusTotal/ThreatFox/AbuseIPDB/Shodan or calculate an external reputation score.
- MITRE mapping is a small explicit mapping table; unmatched categories return `NO_MAPPING`. It is not a complete ATT&CK technique catalogue.
- Passive recommendations are advisory text from local rules. They cannot execute containment, scan, shell commands, or firewall changes.
- General free-form chat is separate from the 19 actions. Optional AI providers may be unavailable and can transmit user-supplied prompt/context when configured. AI prose is not measured traffic evidence.

## Database and deployment

- The backend supports SQLAlchemy/PostgreSQL code paths, and migrations/tests exist, but this work did not connect to the configured non-local database or run any migration there.
- No disposable PostgreSQL instance or Docker container health check was run during this work. SQLite tests are not proof of PostgreSQL concurrency, migration, durability or deployment behavior.
- Startup currently includes existing schema creation/migration behavior described in `sentinelai-operational-readiness-audit.md`; deployment owners should use the documented controlled migration procedure and backup/rollback plan.
- User accounts, saved configurations, model registry, IOC feeds, incidents, captures and operational metrics in a real database remain unverified.

## Immediate verification needed before claiming judge readiness

1. Re-run current backend/frontend tests and production build in the exact deployment environment.
2. Run a PCAP/PCAPNG end-to-end replay with retained capture ID, flow/alert evidence, source mode and actual result snapshots.
3. Inspect valid configuration and run states using authorized database-backed endpoints; never infer settings from UI defaults.
4. If live capture is in scope, verify provider/interface access and a new authorized session with actual packet counters and clean worker shutdown.
5. Complete an independent, capture-group-separated ML evaluation before promoting/reporting a model.
6. Configure and authorize external intelligence only if needed; record provider, request type, timeout/rate behavior, returned provenance and what indicator data leaves the environment.
7. Run and save a real benchmark on the target host; do not use proposal targets as results.
8. Inspect deployment exposure, database migration state and Docker/Compose health on isolated infrastructure.
9. Obtain independent physical one-way hardware evidence. Leave it `NOT_VERIFIED` until completed.
10. Keep optional enforcement NO-GO pending separate Windows integration and activation review.

