# SIH26145 Feature 13 — One-Way Safety Verification

## Purpose and limits

Feature 13 records application-level evidence about the SentinelAI monitoring boundary. It runs only after an authenticated administrator explicitly requests a verification. It does not start capture, replay, detection workers, packet probes, external integrations, or network scans. The static scanner parses backend Python source with the standard-library AST module and does not import or execute scanned code.

The module makes no certification claim. In particular:

> Software-level verification is not independent proof of physical data-diode isolation or hardware certification.

The application does not inspect or change firewall rules, routes, NIC modes, capture-driver settings, or physical wiring. Physical one-way isolation remains unverified unless an authorized hardware review has actually occurred.

## Architecture and trust boundaries

| Boundary | Components | Evidence and limits |
| --- | --- | --- |
| Monitoring data plane | Features 1–12: passive capture, PCAP/PCAPNG parsing, offline replay, flow/feature extraction, DDoS/reconnaissance/botnet/DNS/TLS/exfiltration analysis, inference, local IOC correlation, incident evidence, performance evaluation | These code paths consume packet metadata, persisted evidence, or in-memory records. The reviewed feature paths contain no direct packet-send/injection call sites. Source inspection is not proof about native dependencies, runtime extensions, the host, or hardware. |
| Application management plane | FastAPI HTTP and WebSocket endpoints, authentication/RBAC, dashboard, administrator actions, health endpoints | WebSocket publication is a response on a client-established browser connection. The backend is an inbound application listener, not an endpoint in the monitored data plane. Deployment and firewall exposure still need operator review. |
| Database storage | SQLAlchemy and the configured database | The report records database backend type and a `SELECT 1` result, without exposing database URLs, usernames, or passwords. A remote database is management-plane storage and must be protected separately. |
| External reputation integration | `ThreatIntelligence.enrich_ip` and `ThreatIntelligence.analyze_indicator` in `backend/app/services/threat_intelligence.py` | Optional VirusTotal, AbuseIPDB, Shodan, and ThreatFox requests can send observed public IP/domain indicators to configured providers. These calls are reachable from the legacy intelligence endpoint and security dashboard/threat-hunter workflows; they are not part of Feature 10's local IOC correlation service. The ThreatFox endpoint can be configured as a URL and is not constrained to a provider domain. Configured external calls therefore need a separate data-disclosure and routing review. |
| Optional local AI integration | `summarize_with_ollama` in `backend/app/services/local_ai.py` | The helper can POST to `OLLAMA_BASE_URL` when invoked. No in-repository caller was found in the source search. The URL and payload trust boundary remain unclassified if that helper is enabled or invoked dynamically. |

Feature 1's `LiveCaptureManager.start` opens Scapy `AsyncSniffer` only for an interface allowed by `UNIDIRECTIONAL_ALLOWED_INTERFACES`; it sends aggregate/packet metadata to existing sinks. Feature 1 PCAP ingestion and `PcapReplayManager._run` use `PcapReader` to read files. Those facts distinguish passive capture and offline replay from transmission, but do not establish a receive-only adapter. Feature 2 and Features 3–9 consume in-memory metadata/feature records. Feature 10 `SihThreatIntelligence` correlates locally imported IOC data. Feature 11 stores/correlates evidence in the application database. Feature 12 reads retained capture metadata or samples an existing sensor; its local `git rev-parse` subprocess reads revision metadata with a fixed command and shell disabled.

### Management listeners

The checked-in `docker-compose.yml` publishes the database, backend, and frontend ports (`5432`, `8000`, and `5173` respectively). `backend/Dockerfile` and `backend/scripts/run_dev.ps1` bind the backend to `0.0.0.0`. Feature 13 reports these declarations and marks actual reachability `NOT_TESTED`; it does not connect to or scan those ports. Host firewall, routing, cloud security groups, and actual running process bindings require separate local/administrator verification. The report never includes values from `backend/.env` or database credentials.

## Network transmission audit methodology

The deterministic scanner reads only `backend/app/**/*.py`, sorted by path. It excludes `.git`, `.vexp`, caches, generated build directories, and dependency folders. It reports source path, line, containing function, API expression, reviewed classification, and limitations for recognized calls including:

- Scapy packet-send/injection and request-response APIs.
- Socket construction, connection, and output methods.
- HTTP client construction and requests.
- DNS resolver calls.
- Subprocess creation.
- Passive capture/read APIs and server responses on established WebSocket sessions.

The scan found no direct packet-send or socket-output call sites in the scanned backend application source. It found HTTP client use in `ThreatIntelligence.enrich_ip`, `ThreatIntelligence.analyze_indicator`, and `summarize_with_ollama`; WebSocket response calls in the realtime/unidirectional server endpoints; `AsyncSniffer` in `LiveCaptureManager.start`; and a local git metadata subprocess in `PerformanceCoordinator._environment`.

A reference to a network API does not by itself prove that it sends traffic. The report separates reachable application calls from optional/unreferenced helpers and labels unreviewed targets `INCONCLUSIVE` or `UNCLASSIFIED`. A source scan with no match does not prove that transmission is impossible: dynamic imports, native extensions, dependencies, deployment wrappers, and system configuration may be outside the scan.

## Controlled execution tests

The Feature 13 tests intercept Python socket `connect`, `send`, `sendall`, and `sendto` methods and replace `httpx.AsyncClient` with a function that fails if called. Under that guard, they run the source scanner and report construction against a disposable SQLite test database. No packet, DNS request, HTTP request, or external connection is sent.

The production verification endpoint does not run Feature 1–12 processing under an interception harness. It records those component-level checks as `NOT_TESTED`; the focused tests also do not claim to have dynamically exercised every Feature 1–12 code path. Component-specific intercepted integration tests remain required before any runtime non-transmission claim can be made. This is deliberately visible in the overall result.

## Capture, replay, and configuration checks

The report reads existing capture-provider and approved-interface status, protected-network configuration validity/family counts, capture/ingestion/replay state, detection worker counts, and database backend/connectivity. It stores no CIDR values or secrets. No interface is opened and no replay is started. A capture provider unavailable on the host is reported as unavailable; lack of an allow-listed interface is not converted to a PASS.

Offline replay uses a file reader and feeds the internal processing pipeline; it is not live sensor capture. Feature 13 records that code path separately and leaves intercepted full PCAP/PCAPNG execution as `NOT_TESTED`. Software capture status does not claim the physical interface is one-way.

## Evidence and result classifications

Every run retains its timestamp, revision when available, reason, component inventory, trust boundaries, checks, evidence references, configuration snapshot, hardware status, and limitations. The report digest is SHA-256 over canonical JSON and helps detect an accidental stored-report change; this is not a cryptographic chain of custody.

Check states are `PASS`, `FAIL`, `NOT_TESTED`, `INCONCLUSIVE`, or `NOT_APPLICABLE`. Missing measurements are not treated as zero or PASS. A failed required check yields `SOFTWARE_SAFETY_FAILURE`; any required inconclusive check yields `INSUFFICIENT_EVIDENCE`; required untested checks yield `PARTIALLY_VERIFIED`. Hardware evidence is assessed separately. `SOFTWARE_CHECKS_PASSED` is unavailable while required software checks are missing or inconclusive, and it does not mean hardware was verified.

Administrators can submit hardware review fields and evidence references. Each submission and review is stored as a separate record. Recording a submission yields `EVIDENCE_SUBMITTED`, not PASS. `VERIFIED_BY_AUTHORIZED_REVIEW` requires populated device/topology/documentation references, a physical inspection marked PASS, an independent validation marked PASS, an operator attestation, evidence references, and a different administrator from the submitter. The application records the authorized review action but cannot authenticate the supplied evidence; the reviewer remains responsible for inspecting it. A later review cannot rewrite an already verified evidence record; a new record is required.

Finalized software reports cannot be finalized again or edited through the API. Their digest is checked before finalization/export and on report retrieval. Administrator operations, hardware reviews, finalization, and exports are written to the dedicated safety audit table as well as the existing API request audit log.

## API and access control

Namespace: `/api/v1/unidirectional/safety`

- `GET /overview`, `GET /inventory`, `GET /checks`
- `POST /verify` — administrator only; synchronous, explicit, read-only check execution
- `GET /runs`, `GET /runs/{run_id}`, `GET /runs/{run_id}/checks/{check_id}`
- `POST /runs/{run_id}/finalize` — administrator only
- `GET /runs/{run_id}/export/{json|csv|pdf}` — completed snapshots; PDF is available only when the existing ReportLab package is installed
- `GET /hardware` (analysts receive summary fields; administrators receive submitted evidence details)
- `POST /hardware/evidence` and `POST /hardware/evidence/{evidence_id}/review` — administrator only

Authorization uses the existing database-backed `require_role` dependency. Analysts have read-only access; all execution, submission, review, and finalization operations require the `admin` database role. No JWT role claim is used as the sole authorization source.

The models are additive and are registered before the existing `Base.metadata.create_all` startup call. No existing tables are rebuilt and no database records are reset.

## Manual review checklist

1. Review the exact deployment files, listener bindings, firewall/security groups, routes, and database exposure on the target host.
2. Verify provider allow-list and capture permissions through approved local configuration; do not infer receive-only hardware from Scapy capture mode.
3. Review whether reputation providers are enabled, what indicators leave the system, and whether custom provider URLs are constrained by deployment policy.
4. Run component-specific tests with connection and packet APIs intercepted before execution. Use harmless file-backed PCAP/PCAPNG fixtures; never send test packets to a real interface or endpoint.
5. Inspect data-diode device identity, sender/receiver topology, vendor documents, physical installation, and independent validation evidence. Record the authorized review and its limitations.

## Known limitations and false positives

- AST detection may report a capability without proving runtime reachability or transmission; any unclassified API needs human review.
- API wrappers, aliases beyond the scanner's simple import/assignment tracking, dynamic dispatch, C extensions, transitive dependencies, and generated code may be missed.
- A missing source call-site is not proof of non-transmission.
- Runtime worker and configuration values are an in-memory/database snapshot, not historical proof.
- Deployment bind declarations do not establish actual reachability; firewall/routing tests were intentionally not performed.
- Report references and operator attestations are review evidence, not authenticated file attachments or chain-of-custody.
- No physical hardware inspection, independent diode validation, live packet capture, or active network test is performed by Feature 13.
