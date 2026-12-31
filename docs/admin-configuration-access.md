# Administrator access for detection configuration

## Access and status

Configuration reads require an authenticated active account. The backend reloads the active account and its role from the database; it does not authorize from a client-supplied role claim. Administrators can read and write settings. Analysts can read settings and readiness but cannot write privileged configuration. Protected CIDR values remain redacted from Analyst responses.

Registration intentionally assigns `analyst`. Missing configuration and insufficient write permissions are distinct states: an empty configuration is reported as `NOT_CONFIGURED`, while Admin-only writes attempted by Analysts remain HTTP 403. No current administrator inventory is asserted because this guide does not inspect a live database.

## Provisioning a new administrator

An operator with backend/database access may explicitly create a new Admin account using the interactive CLI. From `backend/`, run:

```powershell
python -m scripts.provision_admin administrator@example.invalid
```

The CLI asks for a full name, exact email confirmation, and a password entered without echo. It hashes the password with the application's scrypt helper, creates only a new account, and refuses to modify any existing account. It does not issue a token. Registration remains Analyst-only; there is no public Admin registration or HTTP role-grant endpoint. Provisioning has not been run as part of this code change.

For operator-requested account removal, the cleanup retains audit and vulnerability-scan records and clears their user references. The SQLite migration that makes vulnerability-scan ownership nullable preserves scan contents and indexes.

## Protected network configuration

An administrator can view and save the protected CIDR list from Network Features. The JSON request body is `{ "cidrs": [ ... ] }`; each entry must be a strict IPv4 or IPv6 CIDR. The validated list is stored in the existing application database in an additive table and becomes the active protected-network setting for the running process. No network range is supplied by the UI or source code. An empty array explicitly leaves direction unconfigured and packets remain `UNKNOWN` for direction purposes.

Before the first administrator save, `PROTECTED_NETWORK_CIDRS` remains the environment fallback (with the deprecated `UNIDIRECTIONAL_PROTECTED_CIDRS` fallback retained by the existing settings service). A persisted administrator setting takes precedence. Administrator writes are rejected while live capture, PCAP replay, Feature 1 ingestion, or DDoS sources are active.

Thresholds remain protected from Analyst writes. Analysts can read validated detector settings and status; protected-network responses omit CIDR values and sanitize validation messages that could disclose them. No network range is supplied by the UI or source code.
