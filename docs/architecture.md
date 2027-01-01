# Architecture

HDNS is a control plane, not a DNS resolver and not an AdGuard Home theme.

```text
Browser → React / nginx (localhost:8080)
              ↓ same-origin /api/v1
          Axum API → PostgreSQL
              ↓ provider adapter
          Existing AdGuard Home
```

## Responsibilities

- `backend/src/auth.rs`: first-admin bootstrap, Argon2id passwords, hashed session tokens, cookie sessions, authentication throttling and password rotation.
- `backend/src/management.rs`: HDNS-owned devices, policies, hostname filtering rules, settings and audit access. Mutations are validated and audited.
- `backend/src/analytics.rs`: transactionally consistent query-log filtering, pagination and statistics derived from actual ingested queries.
- `backend/src/providers.rs`: DNS-provider abstraction and AdGuard Home protocol translation.
- `backend/src/integrations.rs`: encrypted credentials, connectivity checks, synchronization, retention and explicit rule publishing.
- `backend/src/security.rs`: credential encryption through the established ChaCha20-Poly1305 library; key generated from OS randomness and persisted outside PostgreSQL.
- `backend/migrations`: versioned SQLx migrations executed automatically before the API starts serving requests.
- `frontend/src`: typed API client, authenticated application shell and functional administration pages.

## Data ownership

HDNS owns its accounts, sessions, integration configuration, device names, policy assignments, filtering configuration, imported query history and settings. AdGuard Home remains the source of DNS observations and the enforcement engine. Imported query identities are unique per integration, so repeated polling does not inflate analytics. Query timestamps are stored as `timestamptz`; buckets are UTC and the UI formats dates for the browser locale.

`analytics_hourly` is a database view over retained observations, not a second source of truth or an independent collector. Analytics totals, top lists and query results do not contain seeded demonstration data. Historical data unavailable in the upstream query log cannot be reconstructed.

## Synchronization and publication

Background polling reads upstream query logs. It does not change DNS listeners, upstream resolvers, network settings, device configuration or filtering automatically. Publishing HDNS configuration is a separate, authenticated, explicitly confirmed operation. The adapter preserves unmanaged AdGuard user rules and replaces its own marked section. A failed upstream operation must surface an error rather than a simulated success.

Policies support explicit hostname rules, including allow exceptions, scoped to assigned device IPs. Category-based filtering requires a curated category feed and is deliberately not advertised as enforced; nonempty category selections are rejected. Devices sharing one NAT/proxy address cannot be distinguished by IP-based policies.

## Database

Foreign keys connect users/sessions, engines/integrations, integrations/queries and policies/devices. Check and unique constraints protect invariants. Time, client and domain indexes support retained-history queries. A partial index supports blocked traffic. Retention limits observation storage; query ingestion is deduplicated, and no public resolver port is exposed.

The current deployment targets a single HDNS instance. It does not provide distributed scheduling, enterprise multi-tenancy, an HA database, an immutable audit archive or unbounded ingestion throughput. Back up the database, database password volume and encryption-key volume together.
