# API contract

Base path: `/api/v1`. JSON requests use `Content-Type: application/json`. All mutations require `X-HDNS-Request: 1`. Browser origins must match `HDNS_PUBLIC_ORIGIN`. Send the session cookie returned by setup/login; JavaScript cannot read the HttpOnly cookie. API responses are not wrapped in a `data` envelope. Validation errors normally return `{ "error": "message" }`; malformed HTTP/JSON extraction may return a framework rejection. Clients must tolerate either form.

All management and analytics endpoints require administrator authentication. Public endpoints are health, version, setup status, initial setup and login. Session endpoints validate the current cookie themselves.

## Authentication

| Method | Path | Body / result |
|---|---|---|
| GET | `/health` | Database-backed readiness: `{status, service}`; 503 if unavailable |
| GET | `/version` | `{version}` |
| GET | `/setup` | `{required: boolean}` |
| POST | `/setup` | `{username,password}`; creates sole initial administrator and cookie |
| POST | `/auth/login` | `{username,password}`; returns `{id,username}` and cookie |
| POST | `/auth/logout` | Revokes current session and clears cookie |
| GET | `/auth/me` | `{id,username}` or 401 |
| POST | `/auth/password` | `{current_password,new_password}`; revokes all old sessions and creates a new current cookie |

Passwords must contain 12–256 bytes. First-run administrator creation is atomic. Sessions expire after 12 hours. Authentication throttling can return 429.

## Analytics and observations

`GET /dashboard` and `GET /analytics` accept `period=24h|7d|30d` and `interval=hour|day|week`. Response:

```json
{
  "total_queries": 0,
  "blocked_queries": 0,
  "allowed_queries": 0,
  "block_percentage": 0,
  "queries_over_time": [],
  "top_domains": [],
  "top_clients": [],
  "top_blocked_domains": [],
  "recent_activity": [],
  "integration_count": 0,
  "last_sync": null
}
```

Timeline items: `{time,queries,blocked}`. Domain ranking items: `{domain,queries}`. Client ranking items: `{client,queries}`. Empty data means no stored observations for the period, not a broken integration or a synthetic example.

`GET /queries` accepts `period`, `search`, `status=all|allowed|blocked`, `type`, `client`, `page` (1-based) and `page_size` (1–100). Returns `{items,total,page,page_size}`. Items contain `{id,integration_id,occurred_at,domain,client,record_type,blocked,elapsed_ms}`. `GET /queries/{id}` adds normalized provider response detail. Counts and results use the same database snapshot.

## Configuration

| Resource | Operations | Input |
|---|---|---|
| `/devices` | GET array, POST | `{name,ip,policy_id?}` |
| `/devices/{id}` | PUT, DELETE | Same device input; `policy_id:null` removes assignment |
| `/policies` | GET array, POST | `{name,description,categories:[],rules:[]}` |
| `/policies/{id}` | PUT, DELETE | Same policy input; delete rejected while assigned |
| `/filtering` | GET array, POST | `{domain,kind:"allow"|"block"}`; GET accepts `search`, `kind` (`all`, `allow`, `block`; omitted means `all`) |
| `/filtering/{id}` | PUT, DELETE | PUT replaces `{domain,kind:"allow"|"block"}`; DELETE removes HDNS-owned desired rule |
| `/settings` | GET, PUT | `{retention_days,sync_interval_seconds}`; GET also returns version |
| `/audit` | GET array | Optional bounded `limit` |

Device IPs must be valid, unique IPv4/IPv6 addresses. Filtering domains are normalized ASCII hostnames; supply punycode for international names. URLs, IPs and wildcard expressions are not accepted as domains. Policies accept plain domains and supported `||domain^` / `@@||domain^` rules. Categories are reserved but not implemented; nonempty categories return validation errors. Retention supports 1–3650 days and polling supports 30–86400 seconds.

Configuration is stored locally until explicitly applied through an integration. Deleting a device/policy/rule does not silently alter the live DNS engine. Publish the new configuration explicitly to remove previously applied HDNS rules.

## Integrations

| Method | Path | Behavior |
|---|---|---|
| GET | `/integrations` | Redacted list, never credentials |
| POST | `/integrations` | `{name,engine:"adguard_home",url,username,password}` |
| PUT | `/integrations/{id}` | Optional name, URL, enabled, username, password; omitted/blank password preserves existing secret |
| DELETE | `/integrations/{id}` | Deletes local integration and its imported query history; does not edit remote configuration |
| POST | `/integrations/{id}/test` | Read-only status check |
| POST | `/integrations/{id}/sync` | Read-only bounded query-log import; deduplicated |
| POST | `/integrations/{id}/apply` | Requires `{confirm:true}`; writes HDNS-managed filtering section to this engine |

The integration list contains `{id,name,engine,url,enabled,status,last_error,last_sync}`. A sync report contains `{integration_id,inserted,pages,next_cursor,backfill_pending}`. A bounded pass can leave backfill pending; subsequent polling continues it. Upstream failures are sanitized and recorded in integration status. The adapter has finite timeouts, response-size limits and no redirect following. Query log must be enabled upstream.

Applying configuration preserves non-HDNS user rules, translates assigned policy rules into client-IP-scoped AdGuard rules and replaces only the marked HDNS section. It does not enable disabled protection, change DNS forwarding, or enable per-client filtering disabled upstream. External rule-list changes can affect precedence. There is no distributed transaction with an external DNS engine; a network timeout after publication may require checking the engine and retrying idempotently.
