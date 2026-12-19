# Administrator access for detection configuration

## Diagnosis

`GET` and `PUT /api/v1/unidirectional/ddos/configuration` and `GET` and `PUT /api/v1/unidirectional/configuration` require the database role `admin`. The backend returns HTTP 403 with `Insufficient role permissions` when the signed-in account's current database role is not exactly `admin`. `get_current_user` verifies the JWT subject and reloads the active user from the database; it does not authorize from a client-supplied role claim. `/api/v1/auth/me` returns that same database role. The frontend sends its stored bearer token on API calls.

Registration intentionally assigns `analyst`. At diagnosis time, the configured database had six analyst accounts and no administrator; this explains the permission message without changing CORS, JWT verification, registration defaults, or authorization rules. The operator later selected one existing account for promotion. The account role is read from the database, so old role claims do not grant or revoke API permissions; the audit middleware now records the current database role as well.

The inspected protected-network setting was empty, and no DDoS threshold row existed. Those are separate configuration states, not consequences of the 403.

## Granting one administrator

An operator with backend/database access can promote one existing active account. From `backend/`, run:

```powershell
python scripts/promote_user_to_admin.py existing-account@example.invalid
```

The command asks for the exact email a second time, updates only that existing account, and does not create an account or issue a token. It rejects inactive or unknown accounts. Registration remains analyst-only; there is no HTTP role-grant endpoint. Refresh the browser session after promotion so the profile reflects the current database role.

For operator-requested account removal, the cleanup retains audit and vulnerability-scan records and clears their user references. The SQLite migration that makes vulnerability-scan ownership nullable preserves scan contents and indexes.

## Protected network configuration

An administrator can view and save the protected CIDR list from Network Features. The JSON request body is `{ "cidrs": [ ... ] }`; each entry must be a strict IPv4 or IPv6 CIDR. The validated list is stored in the existing application database in an additive table and becomes the active protected-network setting for the running process. No network range is supplied by the UI or source code. An empty array explicitly leaves direction unconfigured and packets remain `UNKNOWN` for direction purposes.

Before the first administrator save, `PROTECTED_NETWORK_CIDRS` remains the environment fallback (with the deprecated `UNIDIRECTIONAL_PROTECTED_CIDRS` fallback retained by the existing settings service). A persisted administrator setting takes precedence. Administrator writes are rejected while live capture, PCAP replay, Feature 1 ingestion, or DDoS sources are active.

Thresholds remain in the admin-only DDoS configuration API. Analysts can read authenticated detection status and alert history but cannot read or write protected CIDRs or DDoS thresholds.
