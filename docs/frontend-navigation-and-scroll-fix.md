# Frontend Routing, Feature Navigation and Scroll Restoration

**Implementation date:** 2026-12-23

## Audit results

Feature routes were registered directly in `App.jsx`, while the flat sidebar and portal navigation repeated their path literals. Canonical Feature 1–13 URLs matched their page components; there was no evidence of a route that intentionally redirected a feature to the dashboard. The route table also contains existing aliases: `/unidirectional` and `/unidirectional-defense` open the administrator capture console; `/analyst/network-analysis` opens Network Features; and administrator aliases such as `/admin/threat-intelligence` and `/admin/performance` open the same page components as their canonical Feature 10/12 routes.

The relevant scroll owner is the nested `<main>` in `AppShell`, not `window`. The shell is `h-screen overflow-hidden`, while `<main>` owns `overflow-y-auto`. On route transitions the page and shell can remount, so the browser's document-level scroll restoration did not preserve that nested element. No global `window.scrollTo(0, 0)` was the cause. A separate module-status card handler used `moduleRoutes[module.module] || dashboardPath`; an unknown module key therefore sent the operator to a dashboard. The compact mobile bar also displayed only the first five entries.

## Canonical feature inventory

| Feature | Canonical URL | Page component | Route access |
|---|---|---|---|
| 1 Traffic Ingestion | `/unidirectional-defense/traffic-ingestion` | `TrafficIngestion` | Authenticated route; administrator actions remain backend-authorized |
| 2 Network Feature Extraction | `/unidirectional-defense/network-features` | `NetworkFeatures` | Authenticated route |
| 3 DDoS Detection | `/unidirectional-defense/ddos-detection` | `DdosDetection` | Authenticated route; administrator configuration remains backend-authorized |
| 4 Reconnaissance | `/unidirectional-defense/recon-detection` | `ReconDetection` | Authenticated route; administrator configuration remains backend-authorized |
| 5 Botnet C2 | `/unidirectional-defense/botnet-detection` | `BotnetDetection` | Authenticated route; administrator configuration remains backend-authorized |
| 6 DGA / DNS | `/unidirectional-defense/dns-detection` | `DnsDetection` | Authenticated route; administrator configuration remains backend-authorized |
| 7 Encrypted Traffic | `/unidirectional-defense/encrypted-traffic` | `EncryptedTraffic` | Authenticated route; administrator configuration remains backend-authorized |
| 8 Data Exfiltration | `/unidirectional-defense/exfiltration-detection` | `ExfiltrationDetection` | Authenticated route; administrator configuration remains backend-authorized |
| 9 Hybrid AI/ML | `/unidirectional-defense/ai-ml-engine` | `AiMlEngine` | Authenticated route; management endpoints remain administrator-authorized |
| 10 Threat Intelligence | `/unidirectional-defense/threat-intelligence` | `SihThreatIntelligence` | Authenticated route; privileged actions remain administrator-authorized |
| 11 Incident Management | `/unidirectional-defense/incident-management` | `IncidentManagement` | Authenticated route; existing incident permissions remain in force |
| 12 Performance Evaluation | `/unidirectional-defense/performance-evaluation` | `PerformanceEvaluation` | Authenticated route; benchmark execution remains administrator-authorized |
| 13 One-Way Safety | `/unidirectional-defense/one-way-safety` | `OneWaySafety` | Authenticated route; evidence mutation remains administrator-authorized |

`frontend/src/lib/routes.js` is now the path source used by the browser route table, primary sidebar, portal navigation, incident evidence links, detection management, and dashboard shortcuts for these destinations. The existing root, login, role dashboard and legacy routes remain. Unrecognized URLs keep the existing redirect to `/`; that fallback is separate from module-status navigation.

Other active module paths remain: `/vulnerability-intelligence`, `/analyst`, `/prompt-firewall`, `/threat-hunter`, `/attack-simulator` (admin), `/phishing-detector`, `/log-analyzer`, `/malware-analyzer`, `/threat-map`, `/command-center`, `/lockdown-mode` (admin), `/voice-assistant`, `/incident-response`, and `/copilot`. Admin-specific aliases continue to use current administrator guards. Analyst monitoring and alert routes remain analyst-guarded. Direct Feature URLs are entries in the existing `createBrowserRouter`, not dashboard shortcuts.

## Changes

- `routes.js` centralizes feature paths and the module-status destination mapping.
- `AppShell` keeps the system header sticky and uses `location.key` to save and restore the nested main scroll position per browser history entry. A new feature route starts at its page-content anchor below the sticky header and shared module-status panel; a dashboard route keeps its existing top position. Back/Forward restores the prior entry. Local tabs, filters and dialogs do not change the location key and do not reset the page.
- Unknown module status identifiers now render disabled cards with an explanatory title rather than navigating to a dashboard. `reporting` retains its explicit role-specific dashboard destination.
- Compact mobile navigation now exposes the same role-filtered links in a horizontally scrollable row instead of truncating the route list.
- Existing auth and backend authorization are unchanged. Active state remains driven by React Router's current pathname.

## Verification evidence and limits

The node test suite checks that Feature 1–13 route keys are each registered once with the expected component and match primary/portal navigation; all sidebar targets have a route; admin/analyst guards remain; unknown module identifiers have no fallback; new feature entries start at their content anchor; and nested scroll positions restore by history key. The existing Vite build is also run after the changes.

Tests are source-level/node tests and do not render a real browser or exercise an actual back/forward session. No browser automation dependency was added. Browser refresh depends on the existing frontend host serving the SPA entry point for deep links. No backend/API or database change was made for this routing work.
