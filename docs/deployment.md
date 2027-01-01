# Docker deployment

## Default installation

With Docker Engine and Compose available, run from the repository root:

```sh
docker compose up -d --build
```

Open `http://localhost:8080` and create the first administrator. No `.env`, host Rust/Node/PostgreSQL installation or manual migrations are required. AdGuard Home is an external integration, not a required Compose container. The first build requires access to image registries and package repositories.

The initializer creates the database password only if absent and prepares volume ownership. PostgreSQL starts before the backend; the backend applies embedded SQLx migrations before serving requests. The frontend reverse proxies `/api` to the backend. Health checks cover PostgreSQL, the backend and the frontend-to-backend path. The initializer is expected to be `Exited (0)`, not continuously running.

```sh
docker compose ps -a
docker compose logs --tail=100 backend
```

No database or backend host ports are published. The frontend binds `127.0.0.1:8080`; the application is not a public DNS resolver. Containers use non-root application users, dropped capabilities and restricted filesystems. The offline initializer has only the capabilities needed to prepare volume ownership.

## Origin and remote access

`HDNS_PORT` changes the loopback UI port. Set `HDNS_PUBLIC_ORIGIN` to the exact browser origin when changing the port or using a trusted HTTPS reverse proxy. Compose defaults are `8080` and `http://localhost:8080`. Origin changes are deployment configuration, not a reason to disable CSRF checks. Complete initial setup locally before exposing a trusted proxy. Do not expose PostgreSQL or AdGuard administrative ports publicly.

The backend's `host.docker.internal` alias reaches the Docker host when connecting an existing AdGuard installation. `localhost` in the backend container is the backend container itself. See [AdGuard connection](adguard-home.md).

## Persistence and upgrades

The project has three named volumes: `postgres-data` (database), `database-secret` (generated database password), and `hdns-data` (integration encryption key). Preserve all three together and keep the same Compose project name and directory identity. Changing the project name creates a different installation, not a migration of existing data.

`docker compose restart` and ordinary `docker compose down` preserve these volumes. **Do not use `down --volumes` for an installation you want to keep.** Deleting the encryption key makes stored integration credentials unreadable. Before upgrading, take a consistent PostgreSQL backup and protected copies of both secret volumes. A backup/restore drill and production upgrades from arbitrary older schemas have not been certified.

## Isolated validation

The final SQLx 0.9.1 build was tested in a portable Linux VM with project `hdns-rc` and new volumes, without deleting the previous project's data. Full startup, all health checks, three automatic migrations, authenticated API CRUD and full-stack restart persistence pass. The initial image compilation completed before the fresh-volume deployment; that deployment reused build cache. Native Docker Desktop and long-duration production operation remain unverified. See [execution evidence](validation.md), including the outstanding hosted-CI gate.
