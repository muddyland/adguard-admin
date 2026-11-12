# Configuration reference

All configuration is via environment variables (read from `.env` in development, or the
container environment in production). Defaults are shown; values you should override in
production are flagged.

## Core

| Variable | Default | Notes |
|---|---|---|
| `APP_NAME` | `AdGuard Admin` | Display name. |
| `DATABASE_URL` | `sqlite:///./adguard_admin.db` | The Docker image uses `sqlite:////data/adguard_admin.db` on a persistent volume. |
| `DB_POOL_SIZE` | `10` | Pooled database connections. |
| `DB_MAX_OVERFLOW` | `20` | Extra connections allowed above the pool size under load. |
| `DB_POOL_TIMEOUT_SECONDS` | `10` | How long a request waits for a free connection before erroring. Deliberately short: a long wait reads as a hung UI.

## Security — required

**The app refuses to start** if any of these is missing or left at a placeholder.
Startup prints every problem it found and exits; fix them all, or set
`ALLOW_INSECURE_CONFIG=true` for local development only.

| Variable | Default | Notes |
|---|---|---|
| `SECRET_KEY` | _(insecure placeholder)_ | **Required, min 32 chars.** Signs JWTs and the OIDC session. Generate: `python3 -c "import secrets; print(secrets.token_urlsafe(48))"`. Startup rejects the shipped placeholder — anyone who has read this repository could otherwise forge an admin token. |
| `FERNET_KEY` | _(empty)_ | **Required.** Encrypts AdGuard server passwords at rest. Generate: `python3 -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`. Validated at startup, so a malformed key fails fast instead of surfacing as a per-server sync error. |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | `720` | JWT lifetime (12h). |
| `JWT_ALGORITHM` | `HS256` | Signing algorithm (pinned on decode). |
| `ALLOW_INSECURE_CONFIG` | `false` | Downgrades the startup checks above to warnings. **Local development only.** |

## Bootstrap admin

Created only on first start, when no users exist.

| Variable | Default | Notes |
|---|---|---|
| `ADMIN_USERNAME` | `admin` | Bootstrap admin username. |
| `ADMIN_PASSWORD` | `admin` | **Required.** Startup rejects the literal value `admin`. Rotate it after first login. |

## Login brute-force protection

Failed logins are counted per client IP *and* per username; exceeding the budget
returns `429` with a `Retry-After` header. Counters reset on a successful login.
State is per-process — if you run multiple workers, also rate-limit at your
reverse proxy.

| Variable | Default | Notes |
|---|---|---|
| `LOGIN_MAX_ATTEMPTS` | `10` | Failures allowed inside the window. |
| `LOGIN_WINDOW_SECONDS` | `300` | Sliding window for counting failures. |
| `LOGIN_LOCKOUT_SECONDS` | `300` | How long a tripped key stays locked. |

## Syncing

How changes reach servers is described in [reconciliation](concepts.md#reconciliation).
In short, saving pushes to the affected servers straight away, and a periodic drift
check repairs everything else.

| Variable | Default | Allowed | Notes |
|---|---|---|---|
| `SYNC_PUSH_DELAY_SECONDS` | `1` | 0–60 | How long a push waits after a save, so a burst of edits goes out as one push per server. |
| `SYNC_INTERVAL_SECONDS` | `60` | 10–86400 | The drift check: every server is re-read and repaired this often. It catches edits made directly on a server and servers that were offline during a push. Hosts and balancers are reconciled, and metrics sampled, on the same beat. |
| `SYNC_MAX_CONCURRENCY` | `8` | 1–64 | Servers talked to at once, by pushes and drift checks alike. Each unreachable server costs a full timeout. |
| `ADGUARD_TIMEOUT_SECONDS` | `10` | 1–120 | Per-request timeout when talking to an AdGuard instance. Must be shorter than `SYNC_INTERVAL_SECONDS`. |
| `DEFAULT_PRUNE` | `false` | | Default [removal setting](concepts.md#prune) for new servers: `false` removes only what the app added; `true` mirrors exactly. Each server can override it. |

Startup refuses values outside these ranges, as it does for a placeholder secret.

Passes are serialised **per server**, not globally, so a manual sync never waits
for the rest of the fleet. A push for a server that is already mid-pass runs
straight after that pass rather than being dropped. If a drift check overruns
`SYNC_INTERVAL_SECONDS`, the next tick is skipped (and logged) instead of piling up.

The background jobs belong to **one process per database**. A second process on
the same database (`uvicorn --workers 2`, or two containers sharing a volume)
finds the lock file next to the SQLite database taken, logs an error, and serves
the UI and API only. Its changes then reach servers on the first process's next
drift check rather than straight away.

Database connections are never held while talking to an AdGuard instance, so a
fleet of slow or unreachable servers cannot starve the API of connections.

## Metrics store and Prometheus

The collector that rides on each reconcile cycle keeps samples for the
Dashboard, the Traffic page and `GET /metrics`. See
[observability](observability.md).

| Variable | Default | Notes |
|---|---|---|
| `METRICS_ENABLED` | `true` | Store one sample per server, host and balancer each cycle. |
| `METRICS_RETENTION_DAYS` | `7` | How long raw per-cycle samples are kept. |
| `METRICS_ROLLUP_RETENTION_DAYS` | `90` | How long hourly rollups are kept. |
| `METRICS_TOKEN` | _(empty)_ | Bearer token Prometheus presents to `GET /metrics`. Empty disables the endpoint (404). Generate: `python3 -c "import secrets; print(secrets.token_urlsafe(32))"`. |

## Automatic updates

Keeps the **AdGuard Home installations** current — see the [Updates guide](updates.md).
Off per server by default: a server is only upgraded when its own **auto-update**
flag is set *and* `AUTO_UPDATE_ENABLED` is true.

| Variable | Default | Notes |
|---|---|---|
| `AUTO_UPDATE_ENABLED` | `true` | Master switch for the scheduler. `false` stops all automatic upgrades without touching per-server flags; the manual buttons still work. |
| `AUTO_UPDATE_DEFAULT` | `false` | Value the auto-update flag takes for newly added and newly provisioned servers. |
| `AUTO_UPDATE_INTERVAL_SECONDS` | `3600` | How often the updater looks for servers that are due. |
| `AUTO_UPDATE_WINDOW` | _(empty)_ | Maintenance window as `HH:MM-HH:MM` in **UTC**; empty means any time. May wrap midnight (`23:00-02:00`). A malformed value is rejected at startup. |
| `AUTO_UPDATE_RETRY_HOURS` | `6` | How long to wait before retrying a server whose upgrade failed (keyed on the target version). |
| `AUTO_UPDATE_RESTART_TIMEOUT_SECONDS` | `300` | How long to wait for a server to come back on the new version before recording a failure. |
| `AUTO_UPDATE_MAX_CONCURRENCY` | `1` | Servers upgraded at once. Deliberately 1 — an upgrade restarts AdGuard Home, and a whole fleet restarting together takes DNS down everywhere at the same moment. |

An upgrade restarts AdGuard Home, so DNS on that server stops for a few seconds.
Only bare-metal installs are upgraded from here; a container cannot replace its
own image, so Docker hosts run an [on-box updater](updates.md#docker-servers-the-on-box-updater)
instead. Reconciliation is locked out of a server while it is being upgraded.

## AdGuard-compatible API (Home Assistant)

Serves a subset of AdGuard Home's own `/control` API at this app's root, so Home
Assistant's built-in AdGuard integration can drive the whole fleet as one device.
Full guide: [Home Assistant](home-assistant.md).

It is a **second authentication surface**: HTTP Basic against local accounts,
`viewer` to read and `editor` to write, rate-limited per IP and per username on its
own budget so a stale Home Assistant password cannot lock you out of the web UI.
The app logs which mode it is in at startup.

| Variable | Default | Notes |
|---|---|---|
| `HA_COMPAT_ENABLED` | `true` | Set to `false` to make every `/control` path answer `404`. |
| `HA_COMPAT_SCOPE` | `fleet` | What the bare `/control` tree covers: `fleet`, `zone:<slug>` or `server:<id-or-name>`. A typo fails at startup. The `/zone/{slug}/control` and `/server/{id}/control` trees work regardless. |
| `HA_COMPAT_CACHE_SECONDS` | `15` | How long a fleet read is held in memory. Home Assistant polls 14 entities independently and 7 of them read `/control/stats`, so without this each poll cycle fans out to every server a dozen times. Writes clear the cache; `0` disables it. |

## Embedded AdGuard UI proxy

Renders a managed server's own AdGuard interface inside the admin SPA.

**This is a trust decision, not a sandboxed one.** The proxied HTML and
JavaScript are written by the remote AdGuard instance and run in *this app's*
origin, so a compromised or hostile managed server can read your admin session
token out of `localStorage`.

Confining the frame to an opaque origin (an iframe `sandbox` without
`allow-same-origin`) was tried and does not work. AdGuard Home's dashboard reads
`window.localStorage` from an inline script and `document.cookie` from its main
bundle; both throw `SecurityError` in an opaque origin and its UI never starts.
Verified against AdGuard Home v0.107.78. The app logs this trade-off at startup.

If you do not trust every managed server, set `UI_PROXY_ENABLED=false`. The
*Open UI in new tab* action still works and involves no proxying at all.

| Variable | Default | Notes |
|---|---|---|
| `UI_PROXY_ENABLED` | `true` | Set to `false` to remove the embedded-UI feature entirely. |
| `PROXY_TOKEN_TTL_MINUTES` | `60` | Lifetime of the path-scoped UI session cookie. The cookie's user is re-checked against the database on every request, so disabling or demoting a user revokes access immediately. |

`/api/servers/{id}/ui-session` reports the active mode in its `isolation` field
(currently always `same-origin`) and the `sandbox` attribute the SPA applies.

## Provisioning

The public URL must be reachable by the hosts you [provision](provisioning.md),
and should be HTTPS: the enrollment token and the issued certificate travel over it.

| Variable | Default | Notes |
|---|---|---|
| `PUBLIC_BASE_URL` | `http://localhost:8000` | **Externally reachable** URL of this admin app. Used to build the install command, the agent download and the enrollment request. |
| `PROVISION_TOKEN_TTL_HOURS` | `24` | How long a provisioning token stays valid. |
| `ADGUARD_DNS_PORT` | `53` | DNS port AdGuard serves on a provisioned host that has no balancer of its own. |
| `ADGUARD_COLOCATED_DNS_PORT` | `5335` | Loopback DNS port for an AdGuard that shares its host with a dnsdist balancer (the balancer owns :53). |
| `ADGUARD_IMAGE` | `adguard/adguardhome:latest` | Image the agent runs for the AdGuard role (Docker installs). |
| `DNSDIST_IMAGE` | `powerdns/dnsdist-20:2.0.8` | Default image for new load balancers; overridable per balancer. |

## Hosts and agents

| Variable | Default | Notes |
|---|---|---|
| `AGENT_BIN_DIR` | `/app/agent-bin` | Where the agent binaries served to the install one-liner live. Built into the image; empty in an API-only dev run, in which case provisioning one-liners cannot download an agent. |
| `PKI_DIR` | _(beside the SQLite file)_ | Where the CA certificate and this app's client certificate and key are written for outbound mutual TLS (mode 0600). Defaults to a `pki/` folder next to the database, i.e. on the data volume. |
| `AGENT_TIMEOUT_SECONDS` | `15` | Per-request timeout when talking to an agent. |
| `AGENT_DEFAULT_PORT` | `8443` | Port new agents listen on, unless set per token. |
| `AGENT_AUTO_UPDATE` | `true` | Push the shipped agent build to hosts running another version; the agent verifies the SHA-256 and restarts itself. `false` leaves updates to the **Update agent** action. |
| `AGENT_UPDATE_RETRY_MINUTES` | `30` | How long to wait before re-trying a host whose update was refused or did not take. |

The CA itself lives in the database with its key encrypted by `FERNET_KEY`; see
[Hosts](hosts.md#security-model).

## Networking / CORS

| Variable | Default | Notes |
|---|---|---|
| `FRONTEND_URL` | `http://localhost:5173` | Where OIDC login redirects the SPA back to. With the single-container build, set it to the app's own URL. |
| `CORS_ORIGINS` | `http://localhost:5173,http://localhost:8000` | Comma-separated allowed origins. `*` is rejected at startup: credentialed requests are enabled, so a wildcard is never valid here. |

Setting `PUBLIC_BASE_URL` to an `https://` URL also marks cookies `Secure` and
enables HSTS.

## OIDC single sign-on

All optional; OIDC is off unless `OIDC_ENABLED=true` and an issuer is set. The
client is provider-agnostic — everything past the issuer and the client
credentials comes from the discovery document. See
[Users & SSO](users-and-sso.md).

| Variable | Default | Notes |
|---|---|---|
| `OIDC_ENABLED` | `false` | Master switch for SSO. |
| `OIDC_ISSUER` | _(empty)_ | Kanidm: `https://idm.example.com/oauth2/openid/<client-id>`. Authentik: `https://authentik.example.com/application/o/<app-slug>/`. |
| `OIDC_CLIENT_ID` | _(empty)_ | OAuth2 client ID. |
| `OIDC_CLIENT_SECRET` | _(empty)_ | OAuth2 client secret. Sent as HTTP Basic, which Kanidm requires. |
| `OIDC_DISPLAY_NAME` | `SSO` | Provider name on the login button: `Kanidm` gives "Sign in with Kanidm". Cosmetic. |
| `OIDC_SCOPES` | `openid email profile` | Requested scopes. Add `groups` if you use `OIDC_ADMIN_GROUP` and your provider gates the claim behind it (Kanidm does; Authentik folds groups into `profile`). |
| `OIDC_PKCE` | `true` | Send an S256 PKCE challenge. Kanidm rejects the authorization request without one. Turn off only for a provider that chokes on it. |
| `OIDC_REDIRECT_URI` | `http://localhost:8000/api/auth/oidc/callback` | Must match the IdP client config. |
| `OIDC_DEFAULT_ROLE` | `viewer` | Role for first-time SSO users. Validated at startup. |
| `OIDC_ADMIN_GROUP` | _(empty)_ | Members of this IdP group become admins. Matched exactly against each entry of the `groups` claim; a bare name also matches a Kanidm SPN (`adguard-admins` ≡ `adguard-admins@idm.example.com`). Promotes only — it never demotes. |
| `OIDC_ALLOW_USERNAME_LINKING` | `false` | Let an OIDC identity adopt a pre-existing local account with a matching username. Off by default: many IdPs let users choose their own `preferred_username`, which would allow claiming someone else's account. Even when enabled, an account that has a local password is never adopted. |

Only an email the provider marked `email_verified` is trusted; an unverified
address is self-asserted and is ignored.

## Security notes

- **Startup gate.** The app refuses to run with placeholder secrets, a default
  bootstrap password, a wildcard CORS origin, an invalid OIDC role, or a
  malformed Fernet key. See the table above.
- **Passwords at rest.** AdGuard server passwords are encrypted with `FERNET_KEY`;
  the backend refuses to store them if the key is unset. Revealing a stored
  password is an admin-only `POST` (never a `GET`, so it stays out of browser
  history and access logs) and is written to the audit log.
- **Tokens.** JWTs are signed with `SECRET_KEY` and decode pins the algorithm.
  Authorization always re-reads the user from the database, so disabling,
  deleting, or demoting a user takes effect immediately rather than at expiry.
- **Provisioning.** Values that reach the root-run `install.sh` are validated on
  input and shell-quoted on output. The endpoints serving the generated admin
  password and the TLS private key are **single-fetch** — a replay of the
  (log-visible) token URL returns `410`.
- **Response headers.** A strict CSP, `X-Frame-Options: DENY`,
  `X-Content-Type-Options`, `Referrer-Policy` and `Cross-Origin-Opener-Policy` are
  set on every response except the UI proxy, which is isolated by iframe
  sandboxing instead.
- **Container.** The application process runs as uid 10001 with no effective
  capabilities and a read-only `/app`; only `/data` is writable. A `HEALTHCHECK`
  polls `/api/health`. See [upgrading from a root-era image](#upgrading-from-a-root-era-image).
- Dependency versions are pinned to patched releases — see `backend/requirements.txt`
  for the CVEs each pin addresses. CI runs `pip-audit`, `npm audit` and
  `osv-scanner` on every pipeline.

## Upgrading from a root-era image

Builds before the security hardening ran the container as **root**, so any
`/data` volume they created contains root-owned files. The app now runs as uid
10001, which cannot write them — SQLite reports this as the rather unhelpful:

```
sqlite3.OperationalError: attempt to write a readonly database
```

**You do not normally need to do anything.** The container starts as root purely
so its entrypoint can take ownership of `/data`, then immediately drops to uid
10001 before exec'ing the app. You will see this once, on the first start after
upgrading:

```
entrypoint: /data is not writable by uid 10001; taking ownership
entrypoint: ownership of /data updated
```

The application process itself never runs as root.

If you have overridden `user:` in your compose file, or dropped `CAP_CHOWN`, the
entrypoint cannot repair the volume and will say so. Fix it once by running the
entrypoint as root with a no-op command. It repairs `/data`, then exits:

```bash
docker compose run --rm --user root app python -c pass
docker compose up -d
```

This works on both the slim and the hardened image. The hardened image has no
shell, so `--entrypoint sh` is not an option there.

Once the volume is correct you can pin `user: "10001:10001"` in compose to skip
the root phase entirely.
