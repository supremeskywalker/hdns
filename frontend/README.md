# HDNS frontend

React + TypeScript + Vite, Tailwind CSS, Recharts, TanStack Query and React Router. No demo data or direct engine connections. All application requests use the same-origin `/api/v1` API with cookies and `X-HDNS-Request: 1`.

## Development

Requires Node.js 24+ and npm. Install the exact dependency graph with `npm ci`.

```sh
npm run dev -- --port 8080
```

The development and preview servers proxy `/api` to `http://127.0.0.1:8081`. Override with the process environment variable `HDNS_API_TARGET` before launching Vite. Configure the backend public origin as `http://localhost:8080` for local development. Cookies remain same-origin from the browser's perspective.

```sh
npm run typecheck
npm run lint
npm test
npm run build
npm audit --omit=dev
```

On this Windows workstation, activate the portable runtime first:

```powershell
. 'C:\Users\danie\.cache\hdns-tools\env.ps1'
npm.cmd ci
npm.cmd run dev -- --port 8080
```

## Behavior

- First run creates the administrator account, then opens Integrations with connection/test/sync guidance.
- Login, setup, logout, and session expiration update the mounted authentication queries without clearing their observers. Each authenticated session uses a separate workspace QueryClient; leaving the session cancels and clears its query and mutation caches and remounts protected routes on the next login. Responses from earlier sessions are discarded, including late 401s, so they cannot overwrite data or sign out the next user. No auth tokens or engine credentials are stored in localStorage; only `hdns-theme` is persisted.
- Filtering rules support creation, editing through `PUT /filtering/{id}`, and confirmed deletion. Editing prefills the hostname and allow/block action; mutations invalidate the current list and remain stored configuration until explicitly applied in Integrations.
- Filtering, policies and device assignments are stored configuration. Only the explicitly confirmed Apply rules action calls `POST /integrations/{id}/apply` with `{ "confirm": true }`.
- Category controls are intentionally absent: the current engine does not support them. Custom hostname and Adblock-style policy rules are editable.
- Integration passwords are never read back. Blank credentials during editing are omitted to preserve server-side values.
- All timestamps display in the browser's local timezone, identified in the header and footer.
- Settings includes password rotation via `POST /auth/password`.

Mounted React regression tests use Testing Library and jsdom under StrictMode. They cover cookie bootstrap, every protected route, immediate login/setup/logout/expiry transitions without reloading, failed auth operations, isolation between different users, late requests and mutations, and the filtering rule create/edit/delete lifecycle without automatic engine application. API and formatting utilities also have unit coverage.

## Container

Build using `frontend/` as the Docker build context. The multistage image runs nginx as UID 101 on port 8080 and resolves the `backend:8080` upstream through Docker's DNS resolver at runtime. The backend does not need a published host port. Only `/tmp` needs to be writable, so the runtime supports `read_only: true` with a `/tmp` tmpfs.

The nginx configuration serves SPA routes, caches hashed assets, avoids caching the HTML entrypoint, and sets CSP and other security headers. CSP restricts scripts/connections to the same origin, permits inline styles for Recharts, and uses no external fonts. Use HTTPS at your deployment edge for production cookies and transport security.
