# Dependency audit — January 1, 2027

## Remediation

HDNS upgrades SQLx from **0.8.6 to 0.9.1**, keeping default features disabled and enabling only PostgreSQL, Tokio, Rustls, migrations, macros, UUID, JSON and `time`. The explicit TLS features are `runtime-tokio` and `tls-rustls-ring-webpki`; the old combined runtime feature was replaced upstream. Rust 1.101 satisfies SQLx 0.9.1's Rust 1.94 minimum.

| Advisory | Previous dependency path in lockfile | Resolution |
|---|---|---|
| RUSTSEC-2026-0459 | SQLx 0.8.6 → optional sqlx-sqlite 0.8.6 → libsqlite3-sys 0.30.1 | SQLx 0.9.1 resolves libsqlite3-sys **0.39.0**, a patched version. SQLite is still not an enabled HDNS engine or runtime database. |
| RUSTSEC-2023-0071 | SQLx 0.8.6 → optional sqlx-mysql 0.8.6 → rsa 0.9.10 | SQLx 0.9.1's MySQL dependency no longer pulls this RSA crate into the lockfile. HDNS does not enable MySQL. |
| RUSTSEC-2026-0543 | HDNS and SQLx's chrono feature → chrono 0.4.46 | Removed chrono and switched to **time 0.3.55**, including the PostgreSQL codec. No chrono package remains in the lockfile. |

Before the upgrade, `cargo tree --locked --target <target> --edges normal,build -i rsa` and the equivalent SQLite query showed neither affected crate in the active Linux or Windows dependency graph. This limited applicability was not used to hide the findings: both lockfile advisories were resolved anyway. The chrono notice concerned maintenance status, not a separately demonstrated HDNS exploit; it was resolved instead of exempted.

Unused Tower HTTP CORS support was removed. Tokio's `full` feature was narrowed to the capabilities actually used by the application and its tests. SQLx 0.9 requires dynamic SQL to be explicitly marked safe: `AssertSqlSafe` wraps only statements assembled from compile-time SQL constants; all user values still use bound parameters.

## Compatibility safeguards

- Timestamps remain UTC RFC 3339 strings (or null), with compatible fractional-second formatting.
- Query-log cursor formatting remains compatible with AdGuard Home.
- The stable query identity retains its exact nine-digit UTC timestamp format, avoiding historical deduplication changes after upgrading.
- Regression tests cover timestamp wire formats, offsets, optional values, PostgreSQL microseconds and the existing query identity hash.
- No existing database migration or stored schema was rewritten for the dependency upgrade.

## Repeatable security gate

```sh
cargo install cargo-audit --version 0.23.0 --locked
cd backend
cargo audit --deny warnings
```

The final full-lockfile audit was actually executed with cargo-audit 0.23.0 against 1,728 RustSec advisories, database commit `34fdd88ab2b0b18f5b04ff9b38e8c6100351d9ee`. Result: **251 resolved packages, zero vulnerabilities, zero warnings, exit 0**. No advisory ignore list, target filter or exception was configured. This is a point-in-time result, not a promise about future disclosures. CI repeats the complete audit with warnings denied.

Primary upstream references: SQLx release and crate metadata, https://github.com/launchbadge/sqlx/releases/tag/v0.9.1 and https://crates.io/crates/sqlx/0.9.1; advisory records at https://rustsec.org/advisories/RUSTSEC-2026-0459.html, https://rustsec.org/advisories/RUSTSEC-2023-0071.html and https://rustsec.org/advisories/RUSTSEC-2026-0543.html.
