# SentinelAI Source Data Audit

**Audit date:** 2026-12-14  
**Scope:** all application source under `backend/app` and `frontend/src`, related automated tests, configuration definitions, and local runtime connectivity checks. This audit was completed before implementation changes for the current task.

## Runtime snapshot

- The local SQLite database answered `SELECT 1`; the PCAP parser imported successfully.
- The passive live-capture manager was `STOPPED`; no approved-interface allow-list or protected CIDRs were configured.
- Threat-intelligence and AI provider settings were non-empty in the local environment. Credentials and provider connectivity were not verified, and no successful feed-update timestamp is tracked.
- `http://127.0.0.1:8000/health` and `/openapi.json` were unreachable during the audit. No live API or monitored-network capture was available to validate.
- Scapy reported that no libpcap provider was available. Offline PCAP parsing worked in the existing tests; live packet capture capability was not established.

## A. Hardcoded operational values or derived values presented without adequate availability context

| Source | Finding | Operational impact |
|---|---|---|
| `backend/app/main.py` — `health()` | Reports `backend: healthy` and `websocket: healthy` as constants. It also treats a stopped capture as healthy. Only the database result is checked. | Health can imply dependencies are working when they are not or when no source is connected. |
| `backend/app/main.py` — `security_center_loop()` | Every six seconds derives CPU, memory, scan count, AI load, and integrity values from a loop counter and security mode. Status text is generated from fixed strings. | These are not host/process measurements or detector results, even though the values resemble live telemetry. |
| `backend/app/services/unidirectional/engine.py` — `overview()` | Air-gap/ingestion capabilities are constants; worker count falls back to configured workers when no worker task is running. `flows_per_second` divides the current retained flow count by 60 rather than measuring a timed interval. | Some returned values describe configuration or assumptions, not observed operating state or measured rates. |
| `backend/app/services/security_dashboard.py` — `build_overview()` | Security score is computed from vulnerability scan risk, threat rows and optional reputation enrichment. With empty tables it evaluates to 100. Integrity and threat level are derived from that score. It does not return a measurement window or score-calculation timestamp. Module status is inferred from recent HTTP audit status codes, not module dependency checks. | A high score and healthy-looking status can be displayed without sufficient observation evidence. |
| `backend/app/services/threat_predictor.py` — `predict_threat()` | Starts from a fixed probability of 22, then adjusts from event counts and lockdown state. With no records it still returns a LOW probability and “Normal activity.” | This is a rule-based forecast with an artificial baseline, not a measured security score or evidence that the network is safe. |
| `backend/app/services/threat_intelligence.py` — `_basic_ip_profile()` and `analyze_indicator()` | Local fallback scores begin at fixed values and rise for private/reserved addresses, text keywords, or user-agent strings. The indicator path uses a keyword heuristic. It returns placeholders such as `AS-UNKNOWN` and `Unknown` when there is no provider data. | These values are local heuristic output, not verified reputation, location, ASN, or threat-feed observations. |
| `frontend/src/pages/CommandCenter.jsx` | Defaults CPU, memory, AI load, and integrity to fixed values; synthesizes map counts when no map event exists. | The page fills missing telemetry with values that look measured. |
| `frontend/src/pages/IntegrityMonitor.jsx` | Uses fixed CPU, memory, active-scan, AI-load, and integrity defaults when fields are absent. | Missing service telemetry is shown as an operational measurement. |
| `frontend/src/pages/Dashboard.jsx` and `frontend/src/components/SecurityScoreMeter.jsx` | Most counts fall back to zero, and the score meter assumes a numeric score. The backend may return a calculated score even with no underlying observations. | A missing or insufficient result can appear as a valid zero or score instead of unavailable. |
| `frontend/src/pages/AIRecommendations.jsx`, `ThreatPrediction.jsx` | Forms start with fixed risk, threat, login, malware, and IP counts and submit them as telemetry when the operator requests a result. | Results are based on prefilled example inputs unless the operator replaces them. |

## B. Simulated or sample data

| Source | Data and trigger | Classification / containment |
|---|---|---|
| `backend/app/services/demo_feed.py`, `backend/app/main.py` — `demo_feed_loop()` | Every 12 seconds picks from five fixed country/headline pairs, including a ransomware headline, and generates an alert count from 3 to 42. The loop starts at application startup. | Demo feed, not threat intelligence or observed network traffic. It is tagged `DEMO / SIMULATED` and sent on demo channels, but it still runs automatically. |
| `backend/app/services/simulation.py`, `backend/app/main.py` — `simulation_loop()` | Generates a random example attack at the configured interval (8 seconds by default) and broadcasts it. The loop starts at application startup. | Explicitly tagged simulation data; timer-driven generation conflicts with the requirement not to generate notifications merely because a timer runs. |
| `backend/app/services/attack_simulator.py`, `/simulate-attack` | Randomly selects one of six pre-scripted attacks and synthetic source/score fields after an explicit user request. | Legitimate user-triggered Attack Simulator demo; keep isolated and never count as observed detection data. |
| `backend/app/services/unidirectional/engine.py` | `synthetic_flow()`, `/demo/start`, `/replay/start`, `/dataset/generate`, and benchmark paths generate scenario flows. Demo analysis now uses separate demo lists/channels; synthetic benchmark output is separate from observed results. | Test/demo source. It must stay out of capture metrics and all production detection metrics. |
| `frontend/src/pages/ThreatMap.jsx` | Seeds fixed countries, severities, timestamps, headlines, and attack counts before WebSocket data arrives. | Sample map content, not geographic detection evidence. |
| `frontend/src/pages/NewUI.jsx` | Sets a fixed score, threat count, scan count, recommendations, and two sample events locally. | Explicit local demo page; no backend source is used. |
| `frontend/src/pages/ThreatHunter.jsx` | Prefills sample login and API log records. The page describes the hunt as simulated. | Operator-facing sample input; it becomes analysis input if submitted. Not an automated-test-only fixture. |
| `frontend/src/pages/PromptFirewall.jsx` | Prefills a list of sample prompts. | Explicit demo/sample inputs; only relevant when selected and submitted. |
| `frontend/src/pages/MalwareAnalyzer.jsx` | Prefills sample code for analysis. | Sample input available in the product UI, not captured malware telemetry. |
| `frontend/src/pages/Analyst.jsx` | Uses local timers to animate scan progress/stages while a request is running. | Presentation progress, not backend-measured progress. |
| `frontend/src/pages/AttackSimulator.jsx` | Runs an automatic seven-second repeat mode when the operator enables Auto-Refresh. | User-triggered demo automation, not a passive detection source. |
| `backend/app/services/unidirectional/engine.py` — `fuse()` | Confidence and severity are generated from fixed rule-score formulas/thresholds; the TLS heuristic includes a fixed score. | Deterministic rule outputs, not a trained-model confidence. Must be described as rule confidence and tied to evidence. |

Automated fixtures are under `backend/tests`, including generated PCAP/PCAPNG captures. They are not loaded by application startup. Static lookup tables, scenario names, severity colors, and detector thresholds are configuration/reference logic rather than live observations; the fixed thresholds are not currently administrator-configurable.

## C. Legitimate configuration (not observed telemetry)

- `backend/app/core/config.py` defines the development SQLite default, upload and retention limits, bounded queue sizes, workers, feature windows, publication cadence, interface allow-list, and optional AI/threat-intelligence settings.
- `PROTECTED_NETWORK_CIDRS` and the deprecated alias configure direction classification. No protected CIDRs were configured in the audited environment; direction therefore remains unknown where appropriate.
- The API-key settings are optional configuration. A non-empty setting does not prove credentials are valid, a provider is reachable, or a feed has updated.
- CORS origins, protocol/severity labels, feature schemas, and detector thresholds are static configuration/reference values, not sensor measurements.

## D. Static reference information

- `SCENARIOS`, detector class names, protocol labels, severity colors, form labels, and UI copy are static reference data.
- The Attack Simulator’s attack templates and the demo feed’s scenario/headline list are static templates; generated event details are simulated.
- `unidirectional/engine.py` thresholds are algorithm configuration. A score derived from a threshold is still heuristic output and should not be presented as model confidence.

## E. Test-only fixtures

- PCAP/PCAPNG test packets and database rows in `backend/tests/*` are automated fixtures.
- The provenance tests verify separation of simulated and observed detection paths and dashboard exclusion. Fixtures must remain test-scoped.

## Data-source and architecture status

- **PCAP/PCAPNG:** the upload/history pipeline streams packet parsing into bounded feature state and persistent capture metadata. Its incremental capture worker does not currently submit capture-derived records to the detection engine. The older `/unidirectional/analyze-pcap` endpoint does call the engine after extracting the capture flows.
- **Passive interface:** a Scapy `AsyncSniffer` manager exists and forwards normalized metadata to the bounded detection worker queue. Runtime status was STOPPED; no interface was allow-listed. It sets `LIVE` after sniffer startup, before validating that any packet has arrived. The code cannot prove a physical data-diode boundary.
- **Normalized flow API:** `/unidirectional/ingest/flows` accepts caller-supplied normalized records. It is an adapter entry point, not a NetFlow/IPFIX/sFlow exporter listener. No template-aware IPFIX or sample-aware sFlow parser was found.
- **WebSockets:** live manager and detection WebSocket routes exist. The application was not listening on localhost during this audit, so no runtime connection was verified.
- **Threat intelligence:** configured providers are called on demand for indicators/IPs; there is no verified feed polling, provenance/expiry record, or last-successful-update status in the audited implementation.
- **AI:** provider selection and local fallbacks exist. Provider configuration is not an availability check, and AI fallback text is not security evidence.
- **Metrics:** passive capture has actual packet/byte/queue/drop counters while running. Retained flow metrics are computed from engine state, but the reported flow rate is not a timed rate. Host CPU/memory and detector latency are not measured by the detection pipeline.

## Audit conclusion

The UI currently combines genuine PCAP-derived features and optional passive capture with startup-generated demo telemetry, fixed fallbacks, and heuristic reputation/score values. No live sensor or backend API was available in the audited runtime. The first implementation target is the dashboard/data path: remove invented operational values, stop automatic demo producers from feeding runtime channels, expose actual source/measurement availability, and preserve explicit user-triggered demos. This audit does not establish that all listed data adapters or all six detection categories are production-ready.

## Post-audit implementation status

- Removed startup scheduling for the demo attack feed, simulated attack event loop, and synthetic SOC activity loop. The user-triggered Attack Simulator and feature demo controls remain available and continue using their explicit simulated channels.
- Replaced generated Command Center country/count rows and Threat Map seed events with observed source status and verified-location-only events. Host CPU, memory, firewall, AI load, active-scan, and integrity values now remain unavailable until a real provider exists.
- The traffic overview now reports rolling rates only after a measurable observation window, actual running worker count, retained flow count, protected-CIDR status, and an explicit statement that software cannot verify physical isolation. Passive capture requires an allow-listed interface and reports waiting for traffic until packet metadata validates.
- Empty threat-prediction and recommendation inputs no longer produce a default score or positive “normal” claim. Threat reputation no longer assigns a score, country, ASN, VPN/proxy/Tor result, or safe/malicious verdict without a provider response.
- Backend health and the read-only terminal status command query the database, parser, and metadata storage instead of returning fixed healthy text. Audit-log module cards describe the last audited API request, not dependency health.
- Removed prefilled operator logs, code, and telemetry from the pages changed in this pass and removed the timer-based Analyst progress display. User-triggered input is labeled as submitted analysis, not a live network detection.

### Remaining source limitations after the changes

- No NetFlow, IPFIX, or sFlow receiver was added. The normalized-flow endpoint remains a metadata adapter endpoint; PCAP uploads remain offline files.
- PCAP capture processing still does not automatically enter the detection engine. The existing `/unidirectional/analyze-pcap` path can run the engine after parsing.
- No passive interface was allow-listed in the audit environment. The Scapy environment also reported no libpcap provider; no live capture was started or verified during this implementation.
- Provider API keys and external provider connectivity were not verified. Threat-intelligence values without an actual provider response are now reported as unavailable.
- The dashboard security score is a derived snapshot with the formula returned by the API; it is not a measured host-integrity or detection-accuracy result. Host metrics, physical data-diode guarantees, and real firewall enforcement remain unconnected.
