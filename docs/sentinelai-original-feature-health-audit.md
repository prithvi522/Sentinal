# SentinelAI original feature health audit

Audit target: the repository snapshot immediately after Feature 9 (`e181d00`, `added old ui`) compared with the current `main` tree. The audit was read-only until the Threat Map integration repair described below. No reset, database reset, `.env` edit, or commit was performed. The pre-existing untracked `backend/.test-cache/` was preserved.

## Scope and status meaning

The post-Feature-9 frontend contains 61 route entries, including the fallback route. The current frontend retains those entries and adds the Feature Demo Center route. The original page files are present, their routes remain registered, the original navigation destinations resolve, and the separate administrator and analyst route guards remain in place. The route inventory regression tests enforce those checks.

`AdminDashboard.jsx` and `AnalystDashboard.jsx` remain in the original page tree, but the post-Feature-9 `App.jsx` already routed both role dashboards through `Dashboard.jsx`. The current app follows that same reference behavior; the two unreferenced files are not a route regression.

`WORKING` below means the page/component, route, existing API integration, and registration are present. It does not mean an optional provider is configured or that the live database currently has records. Such configuration and data availability are listed separately. A route with no current data is not classified as broken for that reason alone.

## Threat Map diagnosis and repair

### Root cause found

The `/threat-map` route and sidebar link were present both in the post-Feature-9 baseline and in the current source. `ThreatMap.jsx` also matched the post-Feature-9 implementation. The component only subscribed to `threat_map_update`; a source search found no backend publisher for that channel. There was no historical Threat Map API or initial history request, so persisted events could never populate the map. The component also had no explicit failure state for its external world-outline request.

The earlier map implementation in history used a hard-coded `seedItems` list with coordinates for countries and synthetic attack counts. That content was correctly removed and was not restored.

### Actual persisted-data check

A read-only check of the actual configured database sampled the latest 5,000 `threat_events` rows. It found 100 observed detection events, one simulator row, and no event with coordinate fields or geolocation-provider provenance. No source address in the sample was globally routable. The live API check now returns HTTP 200 with `GEOLOCATION_UNAVAILABLE`, 100 detection events without verified locations, one excluded simulator record, and zero map points. This is an accurate empty map, not a rendering failure.

No GeoIP provider, local GeoIP database, or enrichment configuration exists in the checked-in application. The map does not geolocate IPs or call an external geolocation service. It only maps coordinates that an event already carries with an explicit provider and endpoint association. Private, loopback, link-local, documentation, multicast, and other non-global IPs cannot be mapped.

### Restoration

- Added authenticated `GET /api/v1/threats/map` under the already registered `/api/v1/threats` router. Administrator and analyst roles can read it; other roles are denied.
- The API reads persisted `ThreatEvent` history and supports severity, threat class, provenance, time, and result-count filters.
- Coordinates are returned only when the enrichment record explicitly carries `geolocation_verified: true`, latitude/longitude are finite and in range, provider provenance is present, and the named geolocation IP exactly matches the event source or destination IP and is globally routable.
- Synthetic, simulator, benchmark, demo, and replay-fixture records are excluded. A persisted PCAP replay with verified provider coordinates remains labeled `OFFLINE_REPLAY`; a verified live source remains `LIVE_CAPTURE`; otherwise persisted events are `HISTORICAL` with capture provenance left unavailable where absent.
- The page now loads historical events, refreshes on existing authenticated threat-alert events, deduplicates event markers, and shows severity/category/time/provenance filters, source/destination details, evidence, WebSocket state, and loading/API/map-provider errors. Existing replay values such as `PCAP_REPLAY` and `OFFLINE_PCAP_REPLAY` are displayed as `OFFLINE_REPLAY`.
- The original world geometry source remains the existing `world-atlas` CDN URL. Its load failure now has a visible retry/error state; map events remain visible in the history list if the geometry CDN is unavailable.

The historical endpoint and authenticated event subscription are restored. A live marker still requires the detector’s event metadata to contain verified geolocation enrichment. The current project has no such provider, so live geographic markers are not currently available.

## Original route and page inventory

| Original route(s) | Original/current page | API or data integration | Status and findings |
|---|---|---|---|
| `/` | `PortalLanding` | Existing auth state | `WORKING`; landing remains available. |
| `/admin/login`, `/analyst/login`, `/login`, `/register` | `Login`, `Register` | Existing `/auth` APIs | `WORKING`; separate portals and existing authentication are retained. |
| `/admin/dashboard`, `/dashboard`, `/legacy-dashboard` | `Dashboard` | Dashboard service and authenticated alert socket | `WORKING`; role-specific route guards remain. |
| `/admin/users` | `AdminUsers` | `/admin/users`, `/admin/users/analysts` | `WORKING`; administrator route. |
| `/admin/network-management` | `AdminNetworkManagement` | `/unidirectional/live/*`, capture health/status | `WORKING`; administrator route. |
| `/admin/detection-management` | `DetectionManagementHub` | `/unidirectional/live/operations/status` | `WORKING`; administrator route. |
| `/admin/ai-ml-management`, `/unidirectional-defense/ai-ml-engine` | `AiMlEngine` | `/unidirectional/ai-ml/*` | `WORKING`; Feature 9 route and API registration retained. |
| `/admin/threat-intelligence`, `/unidirectional-defense/threat-intelligence` | `SihThreatIntelligence` | `/unidirectional/threat-intelligence/*` and capture history | `WORKING`; Feature 10 route and API registration retained. |
| `/admin/incident-management`, `/analyst/incidents`, `/analyst/investigation`, `/unidirectional-defense/incident-management` | `IncidentManagement` | `/unidirectional/incidents/*` | `WORKING`; administrator/analyst access remains route guarded. |
| `/admin/performance`, `/analyst/reports`, `/unidirectional-defense/performance-evaluation` | `PerformanceEvaluation` | `/unidirectional/performance/*` | `WORKING`; Feature 12 route and API registration retained. |
| `/admin/safety-verification`, `/unidirectional-defense/one-way-safety` | `OneWaySafety` | `/unidirectional/safety/*` | `WORKING`; Feature 13 route and API registration retained. |
| `/admin/audit-logs` | `AdminAuditLogs` | `/admin/audit-logs` | `WORKING`; administrator route. |
| `/analyst/live-monitoring` | `AnalystLiveMonitoring` | `/unidirectional/live/status`, capture, flow, and overview APIs | `WORKING`; analyst route. |
| `/analyst/security-alerts` | `AnalystSecurityAlerts` | Authenticated alert WebSocket | `WORKING`; analyst route. |
| `/analyst/network-analysis` | `NetworkFeatures` | `/unidirectional/captures/*`, configuration, live sessions | `WORKING`; Feature 2 route remains registered. |
| `/analyst` | `Analyst` | `/security/scan-code` | `WORKING`; original route remains. |
| `/prompt-firewall` | `PromptFirewall` | `/prompt-firewall/analyze` | `WORKING`; route and router remain. |
| `/vulnerability-intelligence` | `VulnerabilityIntelligence` | `/intelligence/analyze` | `WORKING`; route and router remain. |
| `/live-attack-feed` | `LiveAttackFeed` | Existing alert feed | `WORKING`; no missing route found. |
| `/attack-simulator` | `AttackSimulator` | `/simulate-attack` | `WORKING`; remains a separately labeled explicit simulator. |
| `/phishing-detector` | `PhishingDetector` | `/phishing-detector/analyze` | `WORKING`; route and router remain. |
| `/log-analyzer` | `LogAnalyzer` | `/log-analyzer/analyze` | `WORKING`; route and router remain. |
| `/malware-analyzer` | `MalwareAnalyzer` | `/malware-analyzer/analyze` | `WORKING`; route and router remain. |
| `/threat-map` | `ThreatMap` | New authenticated `/api/v1/threats/map`; alert WebSocket | `DATA_MISSING`; historical/live integration restored, but no geolocation provider or verified coordinates exist in current data. |
| `/command-center` | `CommandCenter` | Dashboard metrics, health, live status, overview | `WORKING`; original route and APIs remain. |
| `/new-ui` | `NewUI` | Existing page integration | `WORKING`; original route and component remain. |
| `/unidirectional`, `/unidirectional-defense` | `UnidirectionalTraffic` | `/unidirectional/live/*`, replay, PCAP APIs | `WORKING`; Feature 1 routes retained. |
| `/unidirectional-defense/traffic-ingestion` | `TrafficIngestion` | `/unidirectional/captures*` | `WORKING`; Feature 1 route retained. |
| `/unidirectional-defense/network-features` | `NetworkFeatures` | Capture/feature APIs | `WORKING`; Feature 2 route retained. |
| `/unidirectional-defense/ddos-detection` | `DdosDetection` | `/unidirectional/ddos/*` | `WORKING`; Feature 3 route/API registration retained. |
| `/unidirectional-defense/recon-detection` | `ReconDetection` | `/unidirectional/recon/*` | `WORKING`; Feature 4 route/API registration retained. |
| `/unidirectional-defense/botnet-detection` | `BotnetDetection` | `/unidirectional/botnet/*` | `WORKING`; Feature 5 route/API registration retained. |
| `/unidirectional-defense/dns-detection` | `DnsDetection` | `/unidirectional/dns/*` | `WORKING`; Feature 6 route/API registration retained. |
| `/unidirectional-defense/encrypted-traffic` | `EncryptedTraffic` | `/unidirectional/encrypted/*` | `WORKING`; Feature 7 route/API registration retained. |
| `/unidirectional-defense/exfiltration-detection` | `ExfiltrationDetection` | `/unidirectional/exfiltration/*` | `WORKING`; Feature 8 route/API registration retained. |
| `/voice-assistant` | `VoiceAssistant` | Existing speech/browser features | `WORKING`; no missing route found. |
| `/soc-activity-feed` | `SocActivityFeed` | Existing SOC alert feed | `WORKING`; no missing route found. |
| `/integrity-monitor` | `IntegrityMonitor` | `/health` | `WORKING`; route and health API remain. |
| `/lockdown-mode` | `LockdownMode` | Existing security-center state/actions | `WORKING`; administrator route guard remains. |
| `/threat-prediction` | `ThreatPrediction` | Existing dashboard/prediction services | `WORKING`; no missing route found. |
| `/ai-recommendations` | `AIRecommendations` | Existing recommendations/security mode APIs | `WORKING`; administrator action restrictions remain. |
| `/threat-intel` | `ThreatIntel` | `/intelligence/lookup` | `WORKING`; original route and router remain. |
| `/terminal-console` | `TerminalConsole` | `/terminal/*` | `WORKING`; administrator route guard remains. |
| `/threat-hunter` | `ThreatHunter` | `/threats/hunt` | `WORKING`; the new map GET is additive and does not change hunting behavior. |
| `/incident-response` | `IncidentResponse` | `/incidents/plan`, incident report generation | `WORKING`; original route and APIs remain. |
| `/copilot` | `Copilot` | `/copilot/chat` | `WORKING`; original route and router remain. |

The Feature Demo Center at `/unidirectional-defense/feature-demos` remains registered and its synthetic data remains isolated from operational Threat Map/SOC data. It was added after the post-Feature-9 baseline and is not included among the original routes above.

## Verification and remaining limits

- Route and navigation inventory tests cover every original route and all 13 feature module paths.
- Backend route registration includes the Threat Map GET and the existing authenticated WebSocket routes.
- The actual database API check returns HTTP 200 and an explicit empty-geolocation status; it does not manufacture points from source IPs.
- Other original pages retain their existing route/component/API wiring. This restoration did not change their services or detection behavior.
- The world outline remains dependent on `cdn.jsdelivr.net`; a failure is surfaced and can be retried. No local world-geometry asset or GeoIP provider is installed/configured.
- Browser automation is not available in this environment; the component is checked with frontend tests and the production build instead.
