# Security Policy & Design Notes

## Threats Specifically Addressed
1. **Stored XSS via Malicious Log Payloads:** Attackers routinely inject `<script>` tags into User-Agent strings, usernames, or HTTP paths hoping to compromise a SOC analyst's browser. SentinelLite's UI uses `textContent` exclusively and ships a strict `Content-Security-Policy`.
2. **Timing Attacks on Ingest Auth:** API keys are SHA-256 hashed and verified using `crypto.timingSafeEqual`.
3. **Alert Fatigue / Flooding:** Threshold rules include configurable `cooldownSeconds` deduplication keys (`ruleId + groupKey`).
4. **SQL Injection:** All database reads and writes use parameterized prepared statements.

## Known Non-Goals (MVP)
* Dashboard read/triage routes are unauthenticated by default for easy local demos. Add session/OIDC auth and RBAC before deploying publicly.
* Retention cleanup is manual/SQL-based in the starter build; schedule a daily prune job for high-volume environments.
