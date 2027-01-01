# Connecting AdGuard Home

## Existing engine

HDNS does not install a DNS resolver or change host/router DNS settings. Start HDNS, finish first-admin setup and open **Integrations**. Add an AdGuard Home integration with a name, its administrative base URL and its username/password. The engine must be reachable from the **backend container**, and its query log must be enabled.

Examples: `http://192.168.1.2:3000` for an accessible private address or `http://host.docker.internal:3000` for the Docker host. Use the actual configured web port. Do not append `/control` to the base URL, use the DNS listener port as the web port, or use `localhost` to mean the Docker host. Prefer HTTPS with a valid trusted certificate across untrusted networks; do not disable TLS verification to bypass certificate errors.

Click **Test connection**, then **Sync data**. The test uses the engine's authenticated administrative API through the HDNS backend. Successful import populates Query Log, Dashboard and Analytics from actual records. An empty upstream log correctly produces zero activity. Periodic imports follow the configured synchronization interval and deduplicate previously imported queries. HDNS cannot recover queries already deleted by the engine's retention policy.

## Credentials and rule changes

All engine requests are server-side. Saved credentials are encrypted in PostgreSQL, never returned to the frontend, and decrypted only with the key persisted in `hdns-data`. Back up the database and key together. Administrative errors must not disclose saved passwords.

Importing data does **not** publish filtering changes. Publishing HDNS filtering/policies requires a separate explicit confirmation. Review the target engine and rules before applying. Device policies are scoped by client IP; devices behind one NAT cannot be distinguished by HDNS. Existing unmanaged engine rules are preserved by the adapter. Deleting an integration removes its local history but does not automatically remove previously published remote rules; remove the HDNS-managed rules explicitly before disconnecting if that is desired.

## Connection failures

- Unreachable/timeout: verify the configured private address and backend network route. The engine's loopback-only web listener cannot be reached through a host gateway address unless deliberately configured for that trusted route.
- Authentication failure: edit the integration credentials, save and test again. No credentials need to be put in the frontend or committed to Git.
- TLS error: configure a certificate trusted by the backend and the correct hostname; do not send credentials through a third-party debugging service.
- No imported activity: check query logging and the requested time window. Import is bounded per pass, and historical backfill continues in later passes.

## What was actually tested

An official checksum-verified AdGuard Home v1.0.3 ran on loopback with temporary synthetic credentials and a synthetic loopback DNS upstream. The separate live test passed against real authenticated status/query-log endpoints and generated DNS traffic, including import, deduplication and analytics. No production DNS traffic, real credentials or user engine configuration were used. Remote rule writes were tested against disposable mocks, not a user's engine. The automated `scripts/adguard-live.mjs` runner passed on Windows; Linux execution remains a hosted-CI gate. See [validation](validation.md) for exact results and limitations.
