# SentinelAI OS feature and route inventory

Audit basis: original frontend routes and sidebar in `HEAD` before the portal redesign, the current `frontend/src/App.jsx`, page-level API calls, and `backend/app/api/v1/router.py`. The original router had 41 route definitions: 38 authenticated feature routes, two public auth routes, and a catch-all. Its sidebar had 31 destinations. It contained 24 other page components and the 13 security feature pages below; `/unidirectional` and `/unidirectional-defense` are aliases to one original console page.

## Restoration status

- All original route paths remain registered. The original `/` dashboard element was replaced by the two-portal landing page; its original `Dashboard.jsx` page is again available to authenticated users at `/legacy-dashboard`.
- All original pages and their existing API integrations remain in the source tree. The role redesign had reduced the sidebars to 11 administrator links and 7 analyst links, hiding many available pages. Role sidebars now group and search existing routes, with a mobile menu, active links, and breadcrumbs.
- All 13 feature pages, route paths, backend router registrations, and services remain present. Both portals have navigation to the Feature 1–13 pages. Configuration and operational actions continue to rely on their existing API role checks.
- No backend routes, services, models, data or detection behavior were changed for this restoration.

## Original SentinelAI pages

| Original feature | Original route | Page component | Existing API integration | Current access/status |
|---|---|---|---|---|
| Original security dashboard | `/` (now portal landing); restored at `/legacy-dashboard` | `Dashboard.jsx` | `/dashboard/enterprise` with `/dashboard/metrics` fallback; alert WebSocket | Authenticated admin or analyst; restored in both sidebars |
| AI Analyst and code security | `/analyst` | `Analyst.jsx` | `/security/scan-code` | Authenticated admin or analyst; route access restored for both |
| Prompt Firewall | `/prompt-firewall` | `PromptFirewall.jsx` | `/prompt-firewall` | Authenticated admin or analyst |
| Vulnerability Intelligence | `/vulnerability-intelligence` | `VulnerabilityIntelligence.jsx` | `/intelligence/analyze` | Authenticated admin or analyst |
| Live Attack Feed | `/live-attack-feed` | `LiveAttackFeed.jsx` | Existing alert WebSocket | Authenticated admin or analyst |
| Attack Simulator (demo only) | `/attack-simulator` | `AttackSimulator.jsx` | `GET /simulate-attack`; simulation events use existing WebSocket | Administrator only; backend `require_role({"admin"})` enforces this. Navigation labels it `DEMO / SIMULATED`. |
| Phishing Detector | `/phishing-detector` | `PhishingDetector.jsx` | `/phishing-detector/analyze` | Authenticated admin or analyst |
| Log Analyzer | `/log-analyzer` | `LogAnalyzer.jsx` | `/log-analyzer/analyze` | Authenticated admin or analyst |
| Malware Analyzer | `/malware-analyzer` | `MalwareAnalyzer.jsx` | `/malware-analyzer/analyze` | Authenticated admin or analyst |
| Threat Map | `/threat-map` | `ThreatMap.jsx` | Existing `threat_map_update` alert WebSocket; page accepts only verified non-simulated location evidence | Authenticated admin or analyst |
| Command Center | `/command-center` | `CommandCenter.jsx` | `/dashboard/metrics`, `/unidirectional/overview`, `/unidirectional/live/status`, `/health` | Authenticated admin or analyst; page uses read-only GETs. Existing backend endpoints authenticate the user. |
| Alternate SentinelAI interface | `/new-ui` | `NewUI.jsx` | Frontend view; no page API call | Authenticated admin or analyst |
| Unidirectional traffic console (alias 1) | `/unidirectional` | `UnidirectionalTraffic.jsx` | `/unidirectional/*` | Administrator only; capture and interface operations also remain API-authorized |
| Unidirectional traffic console (alias 2) | `/unidirectional-defense` | `UnidirectionalTraffic.jsx` | `/unidirectional/*` | Administrator only; same original page as the alias above |
| Voice Assistant | `/voice-assistant` | `VoiceAssistant.jsx` | Browser speech APIs and `/security-center/lockdown/initiate`; shared AppShell voice input uses `/copilot/chat` | Authenticated admin or analyst; lockdown action remains admin-authorized by the backend |
| SOC Activity Feed | `/soc-activity-feed` | `SocActivityFeed.jsx` | Existing alert WebSocket | Authenticated admin or analyst |
| Integrity Monitor / system health | `/integrity-monitor` | `IntegrityMonitor.jsx` | `/health` | Authenticated admin or analyst; linked as System Health |
| Lockdown and response controls | `/lockdown-mode` | `LockdownMode.jsx` | `/security-center` | Administrator only; backend security-center endpoints require admin |
| Threat Prediction | `/threat-prediction` | `ThreatPrediction.jsx` | `/security-center/predict` | Authenticated admin or analyst |
| AI Recommendations | `/ai-recommendations` | `AIRecommendations.jsx` | `/security-center/recommendations`; mode changes use `/security-center/mode` | Authenticated admin or analyst; mode mutation remains admin-authorized by the backend |
| Threat Intelligence lookup | `/threat-intel` | `ThreatIntel.jsx` | `/intelligence/lookup` | Authenticated admin or analyst |
| Terminal Console | `/terminal-console` | `TerminalConsole.jsx` | `/terminal/exec` | Administrator only; backend requires admin |
| Threat Hunter | `/threat-hunter` | `ThreatHunter.jsx` | `/threats/hunt` | Authenticated admin or analyst |
| Incident Response | `/incident-response` | `IncidentResponse.jsx` | `/incidents/plan`, `/reports/generate/incident` | Authenticated admin or analyst; action-specific API permissions still apply |
| Security Copilot | `/copilot` | `Copilot.jsx` | `/copilot/chat`, `/copilot/capabilities`, `/copilot/capabilities/run` | Authenticated admin or analyst; 20 read-only local evidence actions have individual backend tests, including persisted Feature 9 assessments. |

The original public auth paths `/login` and `/register` remain registered (`/login` now routes to the analyst portal). The role-specific portal sign-in routes are `/admin/login` and `/analyst/login`.

## Security feature modules

| Feature | Frontend route | Page | Existing backend API namespace | Intended access |
|---|---|---|---|---|
| 1. Passive Traffic Ingestion | `/unidirectional-defense/traffic-ingestion` | `TrafficIngestion.jsx` | `/unidirectional/captures` | Admin and analyst page access; ingest/cancel operations remain subject to API authorization |
| 2. Network Feature Extraction | `/unidirectional-defense/network-features` | `NetworkFeatures.jsx` | `/unidirectional/*` capture, flow, feature and protected-network endpoints | Admin configuration; analyst result review |
| 3. DDoS Detection | `/unidirectional-defense/ddos-detection` | `DdosDetection.jsx` | `/unidirectional/ddos` | Admin configuration; analyst detection/result review |
| 4. Reconnaissance Detection | `/unidirectional-defense/recon-detection` | `ReconDetection.jsx` | `/unidirectional/recon` | Admin configuration; analyst detection/result review |
| 5. Botnet C2 Detection | `/unidirectional-defense/botnet-detection` | `BotnetDetection.jsx` | `/unidirectional/botnet` | Admin configuration; analyst detection/result review |
| 6. DGA / DNS Detection | `/unidirectional-defense/dns-detection` | `DnsDetection.jsx` | `/unidirectional/dns` | Admin configuration; analyst detection/result review |
| 7. Encrypted Traffic Analysis | `/unidirectional-defense/encrypted-traffic` | `EncryptedTraffic.jsx` | `/unidirectional/encrypted` | Admin configuration; analyst detection/result review |
| 8. Data Exfiltration Detection | `/unidirectional-defense/exfiltration-detection` | `ExfiltrationDetection.jsx` | `/unidirectional/exfiltration` | Admin configuration; analyst detection/result review |
| 9. Hybrid AI/ML Engine | `/unidirectional-defense/ai-ml-engine` | `AiMlEngine.jsx` | `/unidirectional/ai-ml` | Admin model/configuration actions; analyst result review |
| 10. Threat Intelligence & IOC Correlation | `/unidirectional-defense/threat-intelligence` | `SihThreatIntelligence.jsx` | `/unidirectional/threat-intelligence` | Admin feed/import/approval actions; analyst correlation results |
| 11. Incident Management | `/unidirectional-defense/incident-management` | `IncidentManagement.jsx` | `/unidirectional/incidents` | Admin incident administration; existing analyst investigation permissions |
| 12. Performance Evaluation | `/unidirectional-defense/performance-evaluation` | `PerformanceEvaluation.jsx` | `/unidirectional/performance` | Admin benchmark/configuration actions; authorized report access |
| 13. One-Way Safety Verification | `/unidirectional-defense/one-way-safety` | `OneWaySafety.jsx` | `/unidirectional/safety` | Admin verification actions; authorized result access |

The original module pages are also reachable from the administrator's matching Feature 1–13 navigation groups and from the analyst's Overview, Network Security, Threat Investigation, and Reports & Verification groups. The newer `/admin/*` portal aliases remain separately routed and linked where they exist.

## Current portal routes and permissions

| Area | Routes | Frontend role gate |
|---|---|---|
| Administrator portal | `/admin/dashboard`, `/admin/users`, `/admin/network-management`, `/admin/detection-management`, `/admin/ai-ml-management`, `/admin/threat-intelligence`, `/admin/incident-management`, `/admin/performance`, `/admin/safety-verification`, `/admin/audit-logs` | `ProtectedRoute requiredRole="admin"` |
| Analyst portal | `/dashboard`, `/analyst/live-monitoring`, `/analyst/security-alerts`, `/analyst/network-analysis`, `/analyst/incidents`, `/analyst/investigation`, `/analyst/reports` | `ProtectedRoute requiredRole="analyst"` |
| Existing shared pages | Original security tools and the 13 module result pages | Authenticated route; sensitive actions/configuration remain checked by their backend dependencies |
| Administrator-only legacy operations | `/attack-simulator`, `/unidirectional`, `/unidirectional-defense`, `/lockdown-mode`, `/terminal-console` | Admin role at the frontend and/or existing backend endpoint; simulator, lockdown, terminal, and live interface controls are explicitly backend-authorized |

`ProtectedRoute` refreshes the current profile before role-specific dashboard access. API authorization remains the enforcement boundary for protected data and operations; sidebar visibility is not used as authorization.

## Backend router registration inventory

`backend/app/api/v1/router.py` registers the existing core namespaces: `/admin`, `/auth`, `/security`, `/intelligence`, `/prompt-firewall`, `/threats`, `/incidents`, `/copilot`, `/dashboard`, `/demo`, `/reports`, `/ws`, `/terminal`, `/simulate-attack`, `/phishing-detector`, `/log-analyzer`, `/malware-analyzer`, `/security-center`, and `/unidirectional`. It also registers the Feature 3–13 subrouters for DDoS, reconnaissance, botnet, DNS, encrypted traffic, exfiltration, AI/ML, threat intelligence, incidents, performance, safety, and `/realtime`.

## Pages requiring separate verification

Source and route comparison confirmed the original pages and router registrations exist. This UI restoration did not run each page against a live sensor or external threat feed, so operational availability still depends on the configured backend services and authorized data sources. No missing backend route or deleted page was found in this audit. Root `/` remains the requested two-portal landing page; use `/legacy-dashboard` for the former dashboard view.
