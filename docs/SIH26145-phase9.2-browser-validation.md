# SentinelAI Phase 9.2 — Deployed Browser and Navigation Validation

**Review date:** 2026-12-24

**Repository:** `E:\sentinel`

**Scope:** Deployed frontend routing, role portals, scroll/history behavior, Nginx API/WebSocket proxy, and browser-facing TLS boundary. The disposable Phase 9.2 Compose stack was isolated from the existing `sentinelai-os-*` containers and volumes. It was removed after browser checks. No `.env`, configured remote database, existing volume, production credential, or production account was accessed.

## Executive assessment

The browser check ran in installed headless Microsoft Edge **159.0.4402.78** through its local Chrome DevTools Protocol endpoint; no Playwright or new browser dependency was installed. Disposable Admin and Analyst accounts were created only in the isolated PostgreSQL volume and disappeared when that project was removed.

All 13 feature routes, Feature Demo Center, Threat Map, Command Center, and Copilot loaded with the expected page headings at their direct URLs. Admin/Analyst sign-in, role denial, restricted API access, logout, Nginx API proxying, and authenticated WebSocket delivery were exercised in the browser. Back/Forward restored the Feature 3 and Feature 10 main-content scroll offsets.

**Overall result: PARTIAL, not deployment acceptance.** A hard reload/direct entry into admin-only pages redirects a valid Admin to `/admin/dashboard`, although the same pages work through in-app links. The behavior is consistent with an initial-load state race in `ProtectedRoute`: it clears the role-check loading state while the auth provider is still loading, then briefly has no verified user and redirects. At a 640 px viewport the sidebar is independently scrollable, but its prior offset was not restored when navigating and going Back. The deployed Nginx is HTTP-only; the HTTPS endpoint used here was a temporary loopback TLS test edge, so production HTTPS/HSTS remains unverified.

## Isolated deployment and browser

- Temporary Compose project: `sentinelai-phase92-browser-validation`.
- Frontend Nginx was published only on `127.0.0.1:8080`; disposable PostgreSQL had no host-published port and remained on the internal Compose network.
- A temporary Nginx TLS edge at `127.0.0.1:8443` forwarded browser traffic to the frontend. Its local self-signed certificate was ignored by the test Edge process. This enabled production-mode same-origin API and WebSocket checks; it is not a production proxy or certificate validation.
- Disposable browser accounts: one Admin and one Analyst. They were not added to any existing database.
- Existing `sentinelai-os-*` containers and volumes remained untouched.

## Direct routes and page identity

Each route below loaded the named heading without falling back to the dashboard. The URL in the `Opened URL` column was the final browser URL.

| Page | Opened URL | Rendered heading | Result |
|---|---|---|---|
| Feature 1 | `/unidirectional-defense/traffic-ingestion` | Passive Traffic Ingestion | PASS |
| Feature 2 | `/unidirectional-defense/network-features` | Network Feature Extraction | PASS |
| Feature 3 | `/unidirectional-defense/ddos-detection` | DDoS Detection Engine | PASS |
| Feature 4 | `/unidirectional-defense/recon-detection` | Reconnaissance Detection Engine | PASS |
| Feature 5 | `/unidirectional-defense/botnet-detection` | Botnet Command and Control Detection Engine | PASS |
| Feature 6 | `/unidirectional-defense/dns-detection` | DGA & DNS Tunnelling Detection | PASS |
| Feature 7 | `/unidirectional-defense/encrypted-traffic` | Encrypted Traffic Analysis Engine | PASS |
| Feature 8 | `/unidirectional-defense/exfiltration-detection` | Data Exfiltration Detection Engine | PASS |
| Feature 9 | `/unidirectional-defense/ai-ml-engine` | Hybrid AI/ML Threat Detection Engine | PASS |
| Feature 10 | `/unidirectional-defense/threat-intelligence` | Threat Intelligence & IOC Correlation | PASS |
| Feature 11 | `/unidirectional-defense/incident-management` | Incident Management & Investigation | PASS |
| Feature 12 | `/unidirectional-defense/performance-evaluation` | Performance Evaluation | PASS |
| Feature 13 | `/unidirectional-defense/one-way-safety` | One-Way Safety Verification | PASS |
| Feature Demo Center | `/unidirectional-defense/feature-demos` | Feature Demonstration Center | PASS |
| Threat Map | `/threat-map` | Operational threat observations | PASS |
| Security Center / Command Center | `/command-center` | Security Operations Overview | PASS |
| AI Security Copilot | `/copilot` | AI Security Copilot Chat | PASS |

Feature routes showed the matching active navigation item. Feature Demo Center highlighted its parent Unidirectional Defense item but did not expose a separate active leaf link in the observed `aria-current` links. The app has no `/security-center` route; `/command-center` is the Security Operations Overview. An unknown path is handled by the wildcard redirect to `/`, and an authenticated portal then redirects to its role dashboard; the app did not show a dedicated 404 page.

Nginx served the SPA fallback for direct feature paths. The production JavaScript asset loaded with HTTP 200. Feature 10 remained on its feature URL and rendered the correct heading after browser refresh.

## Authentication and authorization

| Check | Observed result |
|---|---|
| Admin login through `/admin/login` | Redirected to `/admin/dashboard`; `/api/v1/auth/me` returned role `admin`. |
| Admin credential submitted to Analyst portal | Stayed on `/analyst/login`, showed the generic “Sign-in failed” message, and did not store a token. The proxied login request returned 401 with generic portal denial. |
| Analyst login through `/analyst/login` | Redirected to `/dashboard`; `/api/v1/auth/me` returned role `analyst`. |
| Admin-only DDoS configuration GET as Admin | HTTP 200; backend state was `UNCONFIGURED`. No configuration was written. |
| Same configuration GET as Analyst | HTTP 403, `Insufficient role permissions`. |
| Analyst direct open of `/admin/users` | Redirected to `/dashboard`; User Management content was not rendered. |
| In-app Admin navigation | User Management, Capture & Network Management, and Detection Management opened at their expected paths and headings. |
| Logout | Admin returned to `/admin/login`; Analyst returned to `/analyst/login`; both tokens were removed. |

**Admin direct-entry failure:** Direct browser loads of `/admin/users`, `/admin/network-management`, `/admin/detection-management`, `/admin/ai-ml-management`, `/admin/threat-intelligence`, `/admin/incident-management`, `/admin/performance`, and `/admin/safety-verification` ended at `/admin/dashboard`, despite the disposable Admin having role `admin`. In-app navigation successfully opened the first three routes noted above. These route entries are registered in `frontend/src/App.jsx`, so this is not an intentional missing route. The observed redirect is consistent with `ProtectedRoute` setting `roleCheckLoading` to false in the `loading || !user` branch (`frontend/src/components/ProtectedRoute.jsx:13-14`) before the `AuthProvider` initial `/auth/me` load has finished (`frontend/src/context/AuthContext.jsx:30` onward). When the later role-verification state is still empty, the guard redirects to the Admin login; the already authenticated Login page then redirects to the Admin dashboard (`frontend/src/pages/Login.jsx:25,94`). The exact browser-visible sequence is reproducible; this phase records it without changing authentication code.

## Browser history and scrolling

The main content is a nested `overflow:auto` element. The browser navigated by the rendered app links through Feature 3 → Feature 10 → Feature 11. Feature 10 was set to `scrollTop=190`; Feature 3 was set to `scrollTop=260`.

- Browser Back from Feature 11 restored Feature 10 at 190 px, then Feature 3 at 260 px.
- Browser Forward restored Feature 10 at 190 px.
- Feature 10 refresh stayed on the same route. The route’s initial content anchor placed `main.scrollTop` at 422 px; the H1 began at viewport y=168 px, below the 144 px sticky header bottom at y=160 px. The previous 190 px manual position was not retained across full refresh, but content remained visible and the app did not jump to the dashboard.
- At 1440×640, the sidebar had `scrollHeight=2380`, `clientHeight=640`, and `overflow-y:auto`. After setting its scroll offset to 180 px and navigating to Feature 3, it was at 0 px; after Back it remained at 0 px. Sidebar offset was not restored along with browser history. At 1440×950 the sidebar had no scroll range.

## Nginx, API, WebSocket, SSE, and TLS

- `GET /healthz` through the local edge/Nginx path returned HTTP 200.
- API requests passed through the same-origin Nginx `/api/v1/` proxy; role-specific `/auth/me`, DDoS configuration, and portal login requests returned the statuses recorded above.
- An authenticated Admin requested a short-lived WebSocket ticket (HTTP 200), connected through `wss://localhost:8443/api/v1/ws/unidirectional`, and received an `unidirectional_update` status payload. The payload was service status; no packet or detection traffic was generated.
- The first WebSocket was deliberately closed; a fresh ticket was requested and a second authenticated connection opened. This verifies a fresh connection after close, not the frontend manager’s automatic retry after network loss. Existing frontend socket tests cover its bounded retry behavior.
- No SSE / `text/event-stream` endpoint or frontend `EventSource` use was found.
- The repository Nginx config listens on HTTP port 8080 and has no TLS/HSTS directives. The temporary browser edge used a self-signed certificate at loopback port 8443. Browser `strict-transport-security` response header was absent. HTTPS/HSTS at any real host-facing reverse proxy or external hosting proxy is **NOT_VERIFIED**.
- The full console was not captured across every route. One Admin direct-entry diagnostic logged two generic `ERR_NETWORK_ACCESS_DENIED` messages without request URLs; their origin was not established, so no clean-console claim is made.

## Test results and limitations

| Check | Result |
|---|---|
| Deployed browser route checks | 17 feature/product routes rendered correct headings. |
| Admin/Analyst browser checks | Role-specific login, API permissions, direct Admin denial for Analyst, and logout passed; Admin hard-refresh/direct-entry of admin-only pages failed as described above. |
| Back/Forward main scroll | Passed for Feature 3 and Feature 10. |
| Full-refresh route/scroll | Route remained correct and content was below sticky header; the prior manual scroll offset was not retained. |
| Nested sidebar scroll | Scrollable at short viewport; previous sidebar offset was not restored after route navigation/history. |
| Nginx static/API/WebSocket | Health/static/API path and authenticated WebSocket status message passed; second authenticated connection passed after deliberate close. |
| SSE | Not supported / no endpoint found. |
| Frontend tests | **91 passed, 0 failed.** |
| Frontend production build | Passed; **2,973 modules transformed**. Existing Browserslist database age warning remains. |
| Backend regression suite | Not rerun in Phase 9.2; no backend files changed. Phase 9.1 results remain in the prior report. |
| `git diff --check` | Passed in the 2026-12-31 follow-up after the code and documentation changes. |

This is isolated local integration evidence only. It does not verify a production proxy, public deployment, live sensor input, physical one-way isolation, or deployment acceptance. Admin route coverage remains partial after the narrow `/admin/users` follow-up; sidebar refresh semantics still need review.

## Follow-up after Phase 9.2 — 2026-12-31

The initial-auth loading race described above was fixed in `frontend/src/components/ProtectedRoute.jsx`: role-protected routes now keep the verification loading state active until AuthContext finishes its initial user lookup. The focused auth portal tests passed **7/7** and the full frontend suite passed **98/98**. A separate isolated Vite browser check using a mocked Admin profile passed direct navigation to `/admin/users` and hard reload at that same route. This check did not repeat the deployed Compose authentication flow and did not verify every Admin-only path.

The production frontend build passed with **2,934 modules transformed**. A full backend test attempt stopped at collection with two missing-import errors: `test_admin_configuration_access.py` could not import `promote_user_to_admin` from `scripts`, and `test_botnet_replay_integration.py` could not import `scripts.benchmark_botnet_detection`. No backend files changed. The sidebar scroll offset issue, host-facing TLS/HSTS, live capture, production database, physical isolation, and enforcement status remain as described above; this follow-up does not change the overall **PARTIAL** deployment assessment.
