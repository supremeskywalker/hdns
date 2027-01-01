# HDNS 0.2.0 — Release Candidate validation

Validation date: **January 1, 2027**. This is execution evidence, not a claim that every deployment environment has been certified. No existing DNS infrastructure, host DNS settings or real integration credentials were used.

## Release check

| Component | Status | Evidence |
|---|---|---|
| Rust backend | PASS | Rust 1.101.0: `cargo fmt --check`, `cargo check --locked`, Clippy all targets/features with warnings denied |
| Backend tests | PASS | 51 tests: 32 unit, 4 AdGuard mock integration, 10 security hardening, 5 PostgreSQL platform tests |
| PostgreSQL | PASS | Actual PostgreSQL 17.12; SQLx isolated databases, constraints, relations, transaction rollback and deduplication |
| SQL migrations | PASS | All three migrations apply to clean databases; applying them twice again preserves accounts, sessions and device data |
| AdGuard adapter | PASS | Official portable AdGuard Home v1.0.3: authenticated status, synthetic DNS traffic, actual query-log import, deduplication, analytics and unchanged remote rules |
| Frontend | PASS | TypeScript, ESLint, 38 Vitest tests, Vite production build; full npm audit reports zero vulnerabilities |
| Authentication | PASS | Browser login without reload, logout and reload restoration; automated expiry, cache isolation, stale-response cancellation, CSRF, origin, cookie, rate-limit and session-rotation tests |
| Filtering | PASS | `kind=all/allow/block`, invalid-kind rejection, normalized create/update/delete, PostgreSQL persistence, duplicate conflict, audit rollback; browser create/edit/reload verified |
| Docker Compose | NOT TESTED | Configuration validates; isolated Linux Docker build/runtime verification is in progress, not yet a release pass |
| CI pipeline | NOT TESTED | Workflow is implemented for backend, frontend, PostgreSQL and authenticated Compose restart smoke; hosted execution not yet observed |
| Security audit | FAIL | Full lockfile RustSec scan reports two advisories; active-feature applicability is under review. This is not a clean dependency-audit claim |

## Commands actually executed

From the repository root, with the provisioned development toolchain and an isolated PostgreSQL `DATABASE_URL`:

```sh
cargo fmt --manifest-path backend/Cargo.toml --check
cargo check --locked --manifest-path backend/Cargo.toml
cargo test --locked --manifest-path backend/Cargo.toml
cargo clippy --locked --manifest-path backend/Cargo.toml --all-targets --all-features -- -D warnings
```

One first full run exposed contention between five simultaneous setup fixtures and the intentional four-operation Argon2 concurrency limit. The test fixture now serializes its setup calls; production security limits were not relaxed. The subsequent full suite passes. The real-AdGuard test is intentionally ignored in the default suite and was run separately with its explicit opt-in.

```sh
cd frontend
npm run typecheck
npm run lint
npm test
npm run build
npm audit --audit-level=low
```

Frontend validation used Node 26.15.1 / npm 11.21.3 on Windows. CI and the frontend image use Node 24. The production bundle separates vendor and chart chunks. Node 26 emits an experimental localStorage warning in Vitest; all 38 assertions pass.

## Real AdGuard environment

The official release asset digest was verified. A fresh AdGuard instance listened only on loopback web port 18083 and DNS port 15353. Its synthetic upstream listened on loopback port 15354 and returned documentation addresses, never forwarding to the user's resolver. Test-only credentials stayed outside the repository. The instance and upstream were stopped after validation.

`backend/tests/adguard_live.rs` is ignored by default and requires `HDNS_LIVE_ADGUARD=1` plus `HDNS_LIVE_ADGUARD_CREDENTIALS` pointing to an external JSON object with `username`, `password`, `url` and `dns_address`. It rejects non-loopback endpoints and privileged ports. It does not publish filtering rules. The test passed separately: **1 passed, 0 failed**. Mock tests cover writes only against disposable mock servers, including preservation of unmanaged rules and client-IP scoping.

## Browser and native runtime

The production frontend preview and real backend/PostgreSQL were exercised together. Overview, Analytics, Query Log, Devices, Filtering, Policies, Integrations and Settings routes render. Empty datasets show zeros and explanatory states, not fabricated activity. Login transitions without page reload, logout clears private content, and reloading restores the server session. A filtering rule was created, changed from block to allow, and persisted after reload. Light/dark themes and a 390×844 mobile Settings viewport were inspected; no browser console errors were recorded during the final pass.

`scripts/compose-smoke.mjs` was also run against a new native backend database: first-admin setup, cookies, CSRF rejection, policy/device/filtering CRUD, analytics, unreachable-engine errors, login/logout and data persistence across an actual process restart all pass. This native smoke does **not** count as Docker validation.

## Scope and unresolved gates

- Actual upstream rule publication was validated against mocks, not against the user's DNS infrastructure. No live user infrastructure changes were made.
- Large-history production load, prolonged soak, HA, restore drills and an independent penetration test have not been performed.
- Categories, MFA, SSO and multi-user RBAC remain explicitly unsupported; see README. They are not represented by simulated functionality.
- The local Windows host has no native Docker daemon. An isolated portable Linux VM is being used as the alternative; its container results must be recorded before claiming Compose PASS.
- This report will be updated with final dependency, container and hosted-CI evidence before release handoff.
