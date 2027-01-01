# HDNS 0.2.0 — Release Candidate validation

Validation date: **January 1, 2027**. This is execution evidence, not a claim that every deployment environment has been certified. No existing DNS infrastructure, host DNS settings or real integration credentials were used.

## Release check

| Component | Status | Evidence |
|---|---|---|
| Rust backend | PASS | Rust 1.101.0: `cargo fmt --check`, `cargo check --locked`, Clippy all targets/features with warnings denied |
| Backend tests | PASS | After upgrading SQLx and replacing chrono: 54 tests, comprising 35 library tests, 4 AdGuard mock integration, 10 security hardening and 5 PostgreSQL platform tests |
| PostgreSQL | PASS | Actual PostgreSQL 17.12; SQLx isolated databases, constraints, relations, transaction rollback and deduplication |
| SQL migrations | PASS | All three migrations apply to clean databases; applying them twice again preserves accounts, sessions and device data |
| AdGuard adapter | PASS | Official portable AdGuard Home v1.0.3: authenticated status, synthetic DNS traffic, actual query-log import, deduplication, analytics and unchanged remote rules |
| Frontend | PASS | TypeScript, ESLint, 38 Vitest tests, Vite production build; full npm audit reports zero vulnerabilities |
| Authentication | PASS | Browser login without reload, logout and reload restoration; automated expiry, cache isolation, stale-response cancellation, CSRF, origin, cookie, rate-limit and session-rotation tests |
| Filtering | PASS | `kind=all/allow/block`, invalid-kind rejection, normalized create/update/delete, PostgreSQL persistence, duplicate conflict, audit rollback; browser create/edit/reload verified |
| Docker Compose | PASS | Final SQLx 0.9.1 images build and run in an isolated Linux VM; fresh project `hdns-rc`, all three services healthy, initializer exits 0; authenticated smoke and full-stack restart persistence pass |
| CI pipeline | NOT TESTED | Workflow is implemented for backend, frontend, PostgreSQL and authenticated Compose restart smoke; hosted execution not yet observed |
| Security audit | PASS | SQLx 0.9.1 and time 0.3.55; full cargo-audit 0.23.0 with `--deny warnings`: 251 packages, zero vulnerabilities, zero warnings, no exceptions. See dependency-audit.md |

## Commands actually executed

From the repository root, with the provisioned development toolchain and an isolated PostgreSQL `DATABASE_URL`:

```sh
cargo fmt --manifest-path backend/Cargo.toml --check
cargo check --locked --manifest-path backend/Cargo.toml
cargo test --locked --manifest-path backend/Cargo.toml
cargo clippy --locked --manifest-path backend/Cargo.toml --all-targets --all-features -- -D warnings
cargo audit --file backend/Cargo.lock --deny warnings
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

Frontend validation used Node 26.15.1 / npm 11.21.3 on Windows. A clean `npm ci` and all listed checks were repeated after the backend dependency upgrade: all 38 tests pass, and npm audit reports zero vulnerabilities. Typecheck, ESLint, all 38 tests and production build were additionally repeated successfully on Node 24.24.0, matching the major version used by CI and the frontend image. The production bundle separates vendor and chart chunks. Node 26 emits an experimental localStorage warning in Vitest; the Node 24 run does not. npm also reports upstream ESLint 9 end-of-support; that is not a passing claim about future maintenance, nor an npm vulnerability finding.

## Real AdGuard environment

The official release asset digest was verified. A fresh AdGuard instance listened only on loopback web port 18083 and DNS port 15353. Its synthetic upstream listened on loopback port 15354 and returned documentation addresses, never forwarding to the user's resolver. Test-only credentials stayed outside the repository. The instance and upstream were stopped after validation.

`backend/tests/adguard_live.rs` is ignored by default and requires `HDNS_LIVE_ADGUARD=1` plus `HDNS_LIVE_ADGUARD_CREDENTIALS` pointing to an external JSON object with `username`, `password`, `url` and `dns_address`. It rejects non-loopback endpoints and privileged ports. It does not publish filtering rules. The test passed separately: **1 passed, 0 failed**. Mock tests cover writes only against disposable mock servers, including preservation of unmanaged rules and client-IP scoping.

The new `node scripts/adguard-live.mjs` provisions this fixture automatically, verifies the official pinned release SHA256, uses a synthetic loopback DNS upstream, creates private temporary credentials, runs the ignored test and cleans up only owned processes. It was actually run again on Windows after the SQLx/time upgrade: **1 passed, 0 failed (2.62 s test time)**. Occupied-port rejection and forced-timeout cleanup were exercised; no fixture listeners or temporary directories remained. The Linux asset digest was verified, but executing this runner on Linux/hosted CI remains unverified.

## Browser and native runtime

The production frontend preview and real backend/PostgreSQL were exercised together. Overview, Analytics, Query Log, Devices, Filtering, Policies, Integrations and Settings routes render. Empty datasets show zeros and explanatory states, not fabricated activity. Login transitions without page reload, logout clears private content, and reloading restores the server session. A filtering rule was created, changed from block to allow, and persisted after reload. Light/dark themes and a 390×844 mobile Settings viewport were inspected; no browser console errors were recorded during the final pass.

`scripts/compose-smoke.mjs` was also run against a new native backend database: first-admin setup, cookies, CSRF rejection, policy/device/filtering CRUD, analytics, unreachable-engine errors, login/logout and data persistence across an actual process restart all pass. This native smoke does **not** count as Docker validation.

## Scope and unresolved gates

- Actual upstream rule publication was validated against mocks, not against the user's DNS infrastructure. No live user infrastructure changes were made.
- Large-history production load, prolonged soak, HA, restore drills and an independent penetration test have not been performed.
- Categories, MFA, SSO and multi-user RBAC remain explicitly unsupported; see README. They are not represented by simulated functionality.
- Hosted GitHub Actions has not run. Therefore this delivery is **not declared a Release Candidate**, despite the local test and container passes.
- The local Windows host has no native Docker daemon. Docker was actually exercised inside an isolated Alpine Linux VM, not simulated with native processes. Native Docker Desktop behavior remains unverified.

## Final SQLx 0.9.1 Docker evidence

The complete final backend image was built from `da23e99` source, including SQLx 0.9.1 and time 0.3.55. Both application images were built with Docker Compose in the Linux VM. Source archive SHA-256: `a7dd35db58b5245270a19f3740191f09a9ff00a10dd06f15333fe70a04b8e203`. Subsequent changes affect validation tooling, workflow and documentation, not image inputs.

A new Compose project `hdns-rc` created separate `hdns-rc_postgres-data`, `hdns-rc_database-secret` and `hdns-rc_hdns-data` volumes. The previous isolated project was stopped to release port 8080; its volumes were retained. No user volumes or real data were deleted. The fresh deployment reused already-built image layers; this was a clean database/volume deployment, not a claim of a second cache-free compilation.

Actually executed inside the VM:

```sh
docker compose -p hdns-rc up -d --build --wait --wait-timeout 180
docker compose -p hdns-rc ps -a
docker compose -p hdns-rc exec -T postgres psql -U hdns -d hdns \
  -c 'SELECT version, success FROM _sqlx_migrations ORDER BY version;'
docker compose -p hdns-rc restart
docker compose -p hdns-rc up -d --wait --wait-timeout 180
```

Both startup and restart return success. PostgreSQL, backend and frontend report healthy, and the one-shot initializer exits 0. Only the frontend is published, on guest loopback port 8080. A loopback-only test relay lets the host reach it at `http://127.0.0.1:18080`; it is not part of the product Compose configuration.

The host ran `scripts/compose-smoke.mjs` against this fresh container stack, then `scripts/compose-smoke.mjs --after-restart` with the same external private state file. Both pass. Verified: first-admin setup, real PostgreSQL-backed policy/device/filtering CRUD, CSRF rejection, cookie login/logout, frontend-to-backend reverse proxy, empty analytics, expected unreachable-engine errors and audit entries. After restarting **all** services, the administrator, authenticated session, filtering record and encrypted integration credentials remain usable. A connection test returns the expected upstream error rather than a decryption failure, confirming encryption-key continuity. The test removes its rule/integration and private session file after these assertions; the test administrator remains in the isolated database.

Before and after restart, `_sqlx_migrations` contains exactly versions `20270101000001`, `20270101000002`, `20270101000003`, all successful. After restart the database still contains one administrator. Re-running the initializer and backend migration startup does not recreate the installation or erase tested data. This is restart persistence evidence, not a backup/restore or power-loss certification.

Local evidence is kept outside Git at `C:\Users\danie\.cache\hdns-tools\linux-vm\`: `compose-sqlx09-onecommand.log` / `.exit` (final image build, exit 0), `rc-clean-restart.log` and `rc-final-status.log`. No credentials are included in these logs.

## Workflow and publication status

Final repetition on January 1, 2027 (approximately 22:00 Europe/Moscow): all 54 backend tests pass again, Clippy/check/fmt pass, all 38 frontend tests and typecheck/lint/build/npm audit pass on Node 24.24.0, and the real AdGuard runner passes again (1 test, 3.12 seconds). Full RustSec audit with `--deny warnings` passes again with 251 dependencies. No application source changed after these checks.

The workflow includes Rust formatting, locked Cargo check, Clippy with warnings denied, backend tests with PostgreSQL, a real isolated AdGuard fixture, release build and full RustSec audit; frontend typecheck, ESLint, tests, production build and npm audit; and Docker builds/startup plus authenticated restart persistence. `actionlint` 1.7.12 validates the workflow successfully. This is local static validation, **not** a hosted Actions pass. The AdGuard fixture runner has passed on Windows; its Linux path will first be exercised by hosted CI.

GitHub's connected account is available and the repository is readable, but the local Git HTTPS transport has no usable stored credential: noninteractive push dry-run fails with `Cannot prompt because user interactivity has been disabled` / `unable to get password from user`. SSH has no configured agent identity. The connector exposes individual literal-content Git object operations, not an authenticated local Git push or local-file upload; publication of the complete local commit graph through it has not been completed. Do not describe this as all GitHub authorization being absent. The remote branch listing still contains only `main` at `b99a238ed3931622dccb61085ae2d4b7e361fe30`; no release branch, PR or hosted run is claimed. No merge was performed and no credentials were exported.
