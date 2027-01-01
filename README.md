# Hdns

**Hdns** is a self-hosted DNS management and analytics platform.

The project is being built as an independent control plane for DNS engines. The first integration target is AdGuard Home, accessed through its API; Hdns does not embed or fork the DNS engine.

## Project status

Early development. The current milestone establishes the Rust API service and local Docker workflow.

## Architecture

- **Backend:** Rust, Axum, Tokio
- **Frontend:** React + TypeScript (planned)
- **DNS engine:** AdGuard Home API adapter (planned)
- **Deployment:** Docker Compose
- **Database:** PostgreSQL (planned; not required for the initial API bootstrap)

## Repository layout

```text
backend/       Rust API service
docs/          Architecture and development notes
docker-compose.yml
```

## Quick start

Requirements: Rust stable toolchain.

```bash
cd backend
cargo run
```

The API listens on `0.0.0.0:8080` by default.

- `GET /api/v1/health` — service health
- `GET /api/v1/version` — service version

Configuration is provided through environment variables:

| Variable | Default | Description |
|---|---|---|
| `HDNS_HOST` | `0.0.0.0` | Bind address |
| `HDNS_PORT` | `8080` | HTTP port |
| `RUST_LOG` | `hdns=info,tower_http=info` | Log filter |

## Docker

```bash
docker compose up --build
```

Then open `http://localhost:8080/api/v1/health`.

## Development

```bash
cd backend
cargo fmt --check
cargo test
cargo clippy --all-targets --all-features -- -D warnings
```

See [docs/architecture.md](docs/architecture.md) for the initial architecture decisions.

## License

Hdns source code is licensed under the MIT License. Third-party components retain their respective licenses. AdGuard Home is a separate project and is not included in this repository.
