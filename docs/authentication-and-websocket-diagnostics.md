# Authentication and WebSocket diagnostics

**Review date:** 2026-12-28  
**Scope:** Read-only investigation of the reported local Vite 401s and ticketed WebSocket close, plus safe status diagnostics. No `.env` was read or changed, no credentials/tokens were accessed, no account or database was changed, and no live capture was started.

## Findings

The checked-in frontend/backend request contracts match:

1. The portal form submits `email`, `password`, and the selected `portal` (`admin` or `analyst`). The backend `LoginRequest` accepts those exact fields.
2. Backend login queries the existing user by email and active state, verifies the stored scrypt password hash, and compares the requested portal to the current database role. Invalid password, unknown/inactive account, and wrong portal all intentionally return the same safe HTTP 401 response, `Invalid credentials or portal access denied`. This prevents account/role enumeration.
3. A successful login returns the existing bearer access token. The frontend sends it to `/auth/me`, stores it under `sentinel_token`, and attaches it on later API calls. `/auth/me` returning 401 for an expired/invalid token is expected. A request with no bearer credential is rejected by the configured `HTTPBearer` dependency as HTTP 403 in the current FastAPI version; that is not evidence of CORS failure.
4. Vite has one `/api/v1` proxy with `ws: true`; its target is the configured development backend port. There is no separate WebSocket rewrite in the checked-in Vite config. The browser WebSocket path is same-origin.
5. WebSocket auth is ticket-based. An authenticated API request obtains a random, single-use ticket with a 30-second lifetime. The upgrade consumes it and rechecks that the database user remains active and has an allowed current role. `/ws/unidirectional` is Admin-only. The app’s shared alert socket uses `/ws/alerts`, which accepts Admin and Analyst roles. Ticket validation was not disabled.

**Exact cause of the user’s valid-login 401: not established.** The real credential request/response and current account state were not available to this review. Because the backend deliberately gives one response for a bad password, inactive/unknown account, or portal mismatch, source inspection cannot safely identify which occurred. No credential reset, role change, or auth bypass was attempted.

**Exact cause of the browser WebSocket close: not established.** Source and tests show the close can result from a disallowed Origin, missing/expired/reused ticket, inactive account, or a role that is not allowed on that socket. No authenticated browser session was available to test the user’s actual handshake. A Vite WebSocket proxy setting exists and passed its regression test.

## Runtime checks performed

Requests were made through the local Vite origin `http://localhost:5173` using an intentionally invalid diagnostic bearer token. No actual user token or credentials were sent.

| Request | Result | Interpretation |
|---|---:|---|
| `/api/v1/auth/me` without Authorization | 403 | Expected missing-credential rejection by `HTTPBearer`. |
| `/api/v1/auth/me` with invalid diagnostic token | 401 | Expected JWT rejection. |
| Feature 3 `/ddos/status` with invalid diagnostic token | 401 | Route reachable; invalid token rejected. |
| Feature 4 `/recon/status` with invalid diagnostic token | 401 | Route reachable; invalid token rejected. |
| Feature 5 `/botnet/status` with invalid diagnostic token | 401 | Route reachable; invalid token rejected. |
| Feature 6 `/dns/status` with invalid diagnostic token | 401 | Route reachable; invalid token rejected. |
| Feature 7 `/encrypted/status` with invalid diagnostic token | 401 | Route reachable; invalid token rejected. |
| Feature 8 `/exfiltration/status` with invalid diagnostic token | 401 | Route reachable; invalid token rejected. |
| `/unidirectional/live/operations/status` with invalid diagnostic token | 401 | Route reachable; invalid token rejected before Admin role evaluation. |

These checks establish that Vite reached an API performing authentication checks for all seven paths. They do **not** establish a successful user login or a valid authenticated WebSocket handshake.

## Changes made

No authentication, JWT, password-verification, role, Origin, or ticket policy was weakened or changed. The Detection Management Hub previously converted every failed request into a generic `UNAVAILABLE` label and discarded the shared readiness request’s failure. It now shows safe state categories and next checks for HTTP 401, 403, 404, server errors, and transport failures without rendering raw response bodies. This helps distinguish authentication, authorization, routing, and reachability problems while leaving successful `UNCONFIGURED`, `DISABLED`, and worker/readiness responses intact.

## Test results

- Focused backend auth and WebSocket tests: **15 passed**. Includes valid Admin/Analyst sign-in plus `/auth/me`, wrong-portal/invalid credentials, inactive account, missing/invalid/expired token behavior, ticket expiry/reuse, role checks, Origin checks, and authenticated handshakes.
- Frontend tests: **93 passed, 0 failed**, including safe API failure classification and Vite WebSocket proxy configuration.
- Full backend regression suite: **519 passed, 3 failed**. All three failures were in `tests/test_performance_evaluation.py`; pipeline jobs reached `CANCELLED` with empty error lists in synthetic/PCAP Feature 12 tests. They are outside this auth/WebSocket change and were not altered.
- The first full-run attempt stopped during Scapy collection because it tried to access the protected `C:\Users\prith\.config` path. The completed rerun used a unique temporary `XDG_CONFIG_HOME`, removed afterward; it did not use the configured application database.
- Production build and `git diff --check` are reported in the final task response.

## Remaining verification

To isolate the real login 401 without exposing secrets, inspect the browser Network entry for `/api/v1/auth/login` and note only the safe response status and `detail` text. If it is the generic 401, backend logs intentionally cannot distinguish the credential/portal/account-state cases from that response alone. Confirm the account’s portal selection and active state through the authorized administrator workflow; do not change the password or role just to make the test pass.

For the WebSocket, inspect whether `/api/v1/ws/ticket` succeeds first. A ticket request 401 indicates missing/expired session; 403 indicates its Origin or role policy. If ticket creation is 200 but the upgrade closes, verify the browser’s exact `Origin`, that it connects to the same backend instance that issued the process-local ticket, that the ticket is used once within 30 seconds, and that the account’s database role is allowed by the selected socket route. Never paste a ticket or Authorization header.
