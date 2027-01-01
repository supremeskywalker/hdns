# Hdns architecture

## Goal

Hdns is an independent management and analytics layer for self-hosted DNS infrastructure. A DNS engine performs DNS resolution and filtering; Hdns provides the user-facing control plane, normalized API, analytics, and policy workflows.

## Initial system boundaries

```text
Browser
   |
   v
Hdns frontend (planned)
   |
   v
Hdns API (Rust / Axum)
   |
   v
DNS engine adapter (planned)
   |
   v
AdGuard Home API
```

The browser must never call the AdGuard Home administrative API directly. Credentials and engine-specific API details stay on the server side.

## Planned modules

- `api`: versioned HTTP routes and DTOs.
- `core`: application configuration and shared types.
- `services`: application use cases.
- `integrations/adguard`: AdGuard Home API client and response mapping.
- `storage`: persistence for Hdns-owned configuration and analytics data.

## Initial implementation

The first milestone only provides:
- Axum HTTP server.
- Environment-based bind configuration.
- Structured request logging.
- Health and version endpoints.
- Docker image and Compose workflow.

No AdGuard credentials, DNS traffic, or database are needed to run this bootstrap.

## Security principles

- Never expose an unauthenticated administrative API to the public internet.
- Keep DNS engine credentials server-side and out of logs.
- Bind and publish only the ports required by the deployment.
- Add authentication and authorization before exposing management operations.
- Treat query logs as sensitive operational data.
