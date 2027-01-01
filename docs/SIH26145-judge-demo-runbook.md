# SIH26145 judge demonstration runbook

This runbook separates verified software demonstrations from hardware/provider checks. It does not assert that capture, detector configuration, database records, or external providers are ready on a particular installation. Use an isolated development database and a harmless, authorized capture file for a replay demonstration.

## 1. Start the local stack

Follow the existing [quick start](../README_RUN.md). From the repository root, activate the project's backend virtual environment if present, then:

```powershell
Set-Location E:\sentinel\frontend
npm run dev
```

The checked-in dev launcher starts the backend and Vite frontend. Stop the stack with `Ctrl+C`. Do not point a demonstration instance at an unreviewed production database.

## 2. Check backend and frontend health

1. Open `http://localhost:8000/health`. This is an HTTP liveness/readiness response; a 200 response does not prove live capture, detector configuration, or physical isolation.
2. Open `http://localhost:5173/` and sign in through the portal matching the account's database role.
3. Check `/integrity-monitor` and the authenticated live-readiness panels. Record the actual provider, approved interfaces, capture state, workers, and error reasons. Do not interpret missing fields as zero or healthy.
4. Confirm the browser console and API responses contain no 401/403/404/422 or connection errors before starting a demonstration.

## 3. Choose a source mode

Use the source mode shown in each result:

- **PCAP_REPLAY:** preferred for a repeatable, offline demo. Select a lawfully obtained harmless `.pcap` or `.pcapng`; confirm the displayed capture ID, file hash/provenance where available, packet count, byte count, and completion state.
- **LIVE_SENSOR:** only if the target machine reports a real available provider, an explicitly approved passive interface, and successful capture permission. The live UI must show an actual session ID and increasing packet/byte counters from received records. Do not call a replay live.
- **HISTORICAL_ANALYSIS:** select an already completed capture and show its historical observation time and capture ID.
- **SYNTHETIC_DEMO:** use Feature Demo Center only as an isolated demonstration. Keep the `DEMONSTRATION MODE` / `SYNTHETIC_FIXTURE` label visible and do not use its outputs as operational security evidence, model training evidence, or live metrics.

The PCAP replay controls offer capture-time playback at 1x, 5x, and 10x (plus the existing as-fast-as-possible and extended-rate options). The selected multiplier changes replay pacing only; it does not change provenance or make replay results live. Packet/flow updates and detector alerts retain their source mode and capture ID.

## 4. Demonstrate Feature 1 and Feature 2

For PCAP replay, upload the capture through Traffic Ingestion and wait for the actual capture job to finish. Show:

- the returned capture ID, source mode and completion status;
- packets/bytes and packet/flow counters from the capture result;
- replay progress and any queue drops or parsing errors;
- at least one Feature 2 flow with original timestamp, source provenance, packet/byte counts and explicit metric availability;
- protected-network direction only if an administrator has configured valid CIDRs.

For live capture, perform the same evidence check plus provider/interface/permission status and a fresh live session ID. Do not initiate a capture solely for this runbook without local authorization. Never send packets to verify capture.

### Phase 5 deterministic replay verification (test-only)

No genuine PCAP/PCAPNG file is present in the repository, so the current reproducible end-to-end check is generated fixtures and must remain labelled `SYNTHETIC_FIXTURE`. From `E:\sentinel\backend`, run:

```powershell
$env:PYTHONPATH='.'
$env:XDG_CONFIG_HOME=Join-Path $env:TEMP 'sentinel-phase5-scapy'
python -m pytest -p no:cacheprovider -q tests/test_pcap_e2e_pipeline.py
```

The test writes `synthetic-phase5-syn.pcap` (374 bytes) and `synthetic-phase5-syn.pcapng` (488 bytes) under pytest's temporary directory, then removes them. Each contains five 54-byte Ethernet/IP/TCP packets plus its capture-format headers. Packets are TCP SYN observations from `198.51.100.20:41000` to `192.0.2.10:80`, with capture timestamps from `1700000000.000` through `1700000000.200` UTC (50 ms spacing). Test-only protected configuration is `192.0.2.0/24`; it is not an operational project setting.

Expected verified test behavior for each format: Feature 1 completes five packets / 270 packet bytes; Feature 2 yields one inbound TCP flow with capture-time duration 0.2 seconds and original timestamps; Feature 3 uses a temporary test configuration and emits one evidence-backed destination/category DDoS incident tied to the same capture ID. The incident retains evidence for each configured observation window and all contributing flow references. Features 4–8 remain unconfigured and do not claim alerts. A locally supplied IOC is marked synthetic and correlated against that capture; Feature 11 creates an evidence-linked incident; four Copilot read-only queries retrieve the persisted flow, alert, IOC-correlation and incident evidence. The test asserts no replay queue drops and that replay workers stop. These are generated-fixture test results, not genuine PCAP or live-sensor results. The full focused/backend/frontend test results are recorded in the Phase 5.1 completion report.

## 5. Demonstrate Features 3–8

Use the selected capture/replay history and a valid administrator-saved configuration for each detector. Do not assume a default threshold. For every resulting alert, open its evidence and show timestamp, source mode, capture/run ID, flow references, threat category, measured inputs, configured window and severity. If the capture does not satisfy the configured detector conditions, show the empty result honestly; do not substitute Feature Demo Center results for a real capture.

The existing isolated Feature Demo Center can demonstrate detector code paths without importing synthetic results into operational records. It is explicitly a synthetic mode.

## 6. Demonstrate Feature 9 AI/ML

1. As an administrator, import independently adjudicated labels only for actual completed, non-truncated Feature 1 captures whose Feature 2 records are retained.
2. Register the imported dataset manifest. Show source, license/provenance, class distribution, record count, capture IDs, validation report, and the computed canonical Feature 2 record-set SHA-256. Original PCAP hashes are marked administrator-attested/unverified or unavailable because ingestion does not retain original uploads.
3. Start training explicitly as an administrator. Show the job, configuration, random seed, capture IDs and per-split record/class counts. Verify that capture groups are disjoint and preprocessing was fitted on training rows only.
4. Review the actual independent test metrics and their baseline comparison. Null metrics stay unavailable; uncalibrated anomaly/vote scores are not probabilities.
5. Promote only after dataset, independent test, artifact integrity and schema checks pass. Show model ID/version, artifact hash, administrator identity and lifecycle history. Rejection and rollback are explicit audited actions.
6. Run inference on an eligible explicit capture and show actual Feature 2 flow references, source/run provenance, model version and measured inference latency. AI/ML assessment lookup is also available as a read-only Copilot capability.

If no genuine dataset or promoted model is present, show `MODEL_NOT_READY` / the current actual status. Do not report accuracy, model readiness, or alerting without measured evidence. Test fixtures and generated PCAP/PCAPNG captures demonstrate software paths only.

## 7. Demonstrate Feature 10 IOC correlation

1. As an administrator, import a lawful local IOC file, review parsing errors, approve the feed, and explicitly enable it.
2. Run correlation only against an eligible completed capture.
3. Show indicator type/value, feed/import provenance, observed flow/capture, match status, expiry and truncation flag.
4. State that local equality matching is not an independent reputation verdict.

External VirusTotal, ThreatFox, AbuseIPDB or Shodan calls are optional and require server credentials, saved administrator provider and exact IOC-ID allowlists, an eligible public indicator, and an explicit lookup click. Review the indicator sharing and provider terms first. Do not perform this step during a local-only demonstration unless external disclosure was authorized. Copilot, dashboard and hunter views do not trigger provider calls.

## 8. Demonstrate Feature 11 incident investigation

Save an administrator-approved correlation policy and explicitly run correlation against persisted eligible evidence. Show the incident ID, source records, rules applied, missing evidence, timeline/audit entries, analyst assignment or notes, and status change. A capture ID or matching severity alone is not a correlation proof. Use the existing authorization policy for analyst actions.

## 9. Demonstrate Copilot capabilities

Open `/copilot` and show the registry returned by `GET /api/v1/copilot/capabilities`. Run a capability using an existing record identifier (flow, alert, AI/ML assessment, capture, IOC, or incident) and inspect the result's status, evidence, and provenance. The capability registry currently exposes 20 tested read-only local actions. They do not call external providers or execute enforcement. If an identifier has no record, the correct result is `NO_DATA`.

The free-form chat endpoint is a separate optional AI-provider/fallback path. Do not present generated prose as measured detection evidence.

## 10. Demonstrate Threat Map and attack graph

Show only persisted operational events and provider-verified public-IP coordinates. Private, loopback, multicast, invalid or unresolved IPs must have no fabricated location. If no configured GeoIP database/provider or verified event coordinates exist, show unresolved/empty map status. For graph edges, open the source alert/IOC/incident references and show their evidence and provenance.

## 11. Demonstrate Feature 12 performance

Run a benchmark only in a disposable development database with an authorized PCAP or the clearly labelled `SYNTHETIC_BENCHMARK` workload. The UI requires a workload ID, seed, flow count, packets/flow, protocol weights, packet-size range, and warm-up. The worker is sequential and capped at 20,000 generated packet records. Save the returned workload hash, stage list, hardware/software environment, duration, actual flow/packet rate, Mbps, latency percentiles, resource use, queue/drop availability and errors. No generated records enter Features 1–11 operational tables.

A bounded three-run Feature 2 measurement is recorded in [Feature 12 performance validation](SIH26145-feature12-performance-validation.md): 4,000 flows × 5 packets per run, 2,413.70 mean flows/s, 12,068.49 mean packets/s, and 70.6349 mean processing Mbps. It did not reach the proposal targets of 15,000 flows/s and 100 Mbps. These historical values remain synthetic, isolated Feature 2 processing; they are not results from the new parser-to-detection benchmark path.

Feature 12 also supports explicitly started `SYNTHETIC_PIPELINE_BENCHMARK` and `REAL_PCAP_PIPELINE` runs. For a real offline capture, an administrator selects `REAL_PCAP_PIPELINE`, uploads a `.pcap`/`.pcapng`, sets an allowed packet record limit and duration, and selects stages. The upload is processed offline through the existing parser, Feature 1 ingestion, Feature 2 replay and selected configured detector/incident stages. The backend rejects files above the upload byte limit or record limit. Detector and incident outputs go to temporary per-run SQLite and are removed when the run ends; no operational alert or capture rows are created. The result shows per-stage input/output, latency, errors, dropped records, queue/resource availability, source hash and full-pipeline blockers. Keep Feature 9 as `MODEL_NOT_READY` unless an actual approved model is available. A completed fixture-based software test is not a genuine-capture capacity result or detector-accuracy claim.

The CLI reproduction command is in the Feature 12 validation report. PCAP metadata benchmarks measure retained sidecar reads because Feature 1 does not retain original capture bytes. Do not run a benchmark against the configured operational database without separate approval.

## 12. Export evidence

Use each module's existing report/export route where available. Verify the export's record ID, timestamps, provenance, source mode, evidence references and missing-data fields against the UI/API. Feature 13 supports JSON/CSV and PDF when the optional existing PDF library is installed. Copilot's security report action currently returns a structured alert JSON result; it is not a PDF exporter.

## 13. Safety and physical isolation

Feature 13 can produce software-source and test evidence only. Show the report's `NOT_TESTED` / `INCONCLUSIVE` checks and hardware status. Physical one-way isolation requires inspection of the actual diode/TAP, cabling, ports, receive-only interface, management network and independent evidence by an authorized reviewer. A software test, NIC capture, dashboard label, SPAN port, or this runbook cannot prove a physical diode.

Optional lockdown/enforcement remains **NO-GO**. Do not install a helper, create a pipe/service/task, inspect or change firewall state, or connect detections to enforcement during the judge demonstration.

## Phase 9 deployment verification

The deployment stack and exact environment requirements are documented in [Phase 9 deployment readiness](SIH26145-phase9-deployment-readiness.md). Phase 9.1 exercised a unique local Compose project against disposable PostgreSQL. Phase 9.2 used installed Edge against an isolated Nginx/API stack for direct feature routes, role portals, API proxying, WebSocket status delivery, and browser history. A follow-up fixed the Admin initial-auth loading race, and an isolated browser check with a mocked Admin profile passed direct entry and hard reload of `/admin/users`; other Admin routes were not rechecked in the browser. This is local integration evidence, not a production-host deployment or host TLS verification. See [the Phase 9.2 report](SIH26145-phase9.2-browser-validation.md) and [the eight-workflow integration review](SIH26145-eight-workflow-integration.md).

Before a deployment demonstration, an authorized operator must provision secret files, choose a non-overlapping container subnet and HTTPS origin, build the images, apply the explicit migration service to a disposable/approved database, and verify `/livez`, `/readyz`, browser login and authorization. Keep PostgreSQL unexposed, retain persistent volumes, and use the same-origin Nginx API/WebSocket proxy. The Phase 9.2 browser pass verified direct Feature 1–13 and product routes plus main Back/Forward restoration. The later isolated Admin check passed direct entry and hard reload for `/admin/users` only; verify the remaining Admin pages in the target deployment, review sidebar scroll reset, and verify the actual host-facing HTTPS/HSTS boundary before calling navigation/deployment accepted. No live capture, database migration, public deployment, or enforcement should be started as part of the judge demonstration without separate authorization.

**Phase 9.1 result:** The isolated containers and PostgreSQL migrations passed; `/livez`, `/readyz`, `/health`, administrator/analyst authorization, Nginx WebSocket upgrade, and synthetic replay were exercised. Five replay packets produced one Feature 2 flow and one Feature 3 alert with zero processing errors; a one-packet replay correctly reported unavailable duration/rate. Full backend tests passed 520/520, frontend tests 91/91, and the production build passed. See [the Phase 9.1 runtime report](SIH26145-phase9.1-runtime-integration-validation.md).

**Phase 9.2 result and follow-up:** Edge browser routes, Admin/Analyst portal behavior, authenticated API/WebSocket proxy, and main Back/Forward scroll were tested in the isolated deployment. The later `ProtectedRoute` fix keeps role verification loading until initial authentication hydration completes. A mocked Admin browser check passed direct entry and hard reload on `/admin/users`; all other Admin pages still need target-deployment browser verification. Current frontend checks pass 98/98 and the production build passes. Nested sidebar offset restoration, production TLS/HSTS and actual sensor input remain unverified. The backend suite could not complete collection because two test modules import missing `scripts` modules. See [the Phase 9.2 browser report](SIH26145-phase9.2-browser-validation.md) and [the eight-workflow integration review](SIH26145-eight-workflow-integration.md). Do not call the deployment production verified.

