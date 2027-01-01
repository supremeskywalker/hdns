# Security model and operations

## Default deployment boundary

Compose publishes only `127.0.0.1:8080`. PostgreSQL and the backend have no host port. AdGuard Home is external and never provisioned or exposed by HDNS. No DNS port is opened. Create the initial administrator at `http://localhost:8080` before changing any exposure. First-run setup is serialized by a database lock and disabled after the first account exists.

For remote use, put an authenticated TLS reverse proxy in front of HDNS and set `HDNS_PUBLIC_ORIGIN` to its exact HTTPS origin. A different port also requires updating the public origin. Never publish an uninitialized instance to an untrusted network. HTTP deployments intentionally do not mark cookies `Secure`; HTTPS origins do. The application does not configure your network or TLS automatically.

## Credentials and browser requests

- Passwords use Argon2id through a maintained library. Login and password-change attempts are throttled. Sessions expire after 12 hours, are stored only as SHA-256 hashes in PostgreSQL and travel in HttpOnly, SameSite=Strict cookies.
- All accounts are administrators in this release. First-run setup creates the sole account; multi-user invitation and granular RBAC are not implemented.
- State-changing API requests require `X-HDNS-Request: 1`. Browser origins must exactly match `HDNS_PUBLIC_ORIGIN`. No permissive CORS policy is enabled. The frontend talks only to the HDNS API.
- Change the password in Settings to revoke all previous sessions. Logout revokes the current session.
- Integration passwords are encrypted with ChaCha20-Poly1305 using an independent persistent, OS-random 32-byte key. API responses never return the credentials. Credentials are not included in tracing fields or audit records.
- Database failures return generic errors; query values are bound parameters, not SQL interpolation. Request bodies are bounded.

## Network access by adapters

An administrator deliberately supplies the DNS engine URL. LAN/private addresses are required for self-hosting and are supported; integration creation is therefore an administrative network-access privilege. Do not grant this privilege to untrusted users. HTTP Basic credentials over HTTP are unencrypted on the network: use HTTPS to reach engines across untrusted links. TLS verification stays enabled and redirects are disabled. No external service receives your credentials.

## Persistent data and recovery

Compose generates a database password on first startup, without a committed default or a required `.env` file. PostgreSQL uses SCRAM host authentication. The backend generates the credential-encryption key in its private volume. Runtime application containers are unprivileged and drop Linux capabilities; the short-lived, offline initializer only initializes volume ownership and the database password.

The database password and the encryption key are separate volumes. Do not delete either one while retaining the database. A missing encryption key cannot decrypt existing credentials: restore it from backup or recreate each integration's credentials. There is no automatic key-recovery backdoor or online key-rotation service.

Back up with a consistent PostgreSQL dump and encrypted copies of both secret volumes. Store backups outside the deployment host with restricted access. Query logs contain sensitive browsing metadata; configure retention accordingly. Audit logs are administrative records and currently require operator-managed archival/rotation for long-lived deployments. Do not run `docker compose down --volumes` on a deployment you intend to keep.

## Explicit limitations

No MFA, SSO, per-device agent, curated category service, password-recovery email or enterprise RBAC is included. The nginx proxy shares one backend peer identity; authentication throttling is intentionally conservative and may be shared among users behind that proxy. No default DNS-engine instance or real credentials are bundled. HDNS has no authority to change your DNS routing or publish filtering until you explicitly request publication.
