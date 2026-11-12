# Servers

The **Servers** page is your fleet at a glance: status, AdGuard version, sync state, and
which zone each box belongs to.

![Servers](images/servers.png)

## Managed and direct servers

A server is either **managed** — it lives on a [host](hosts.md) with an agent,
which installed it and fronts its API over mutual TLS — or **direct**, added by
URL and credentials as described below. Managed servers show their host in the
**Host** column, read-only connection details, and the state of the AdGuard role
while it is being installed (`provisioning`). The **Balancer** column shows what
the zone's [load balancers](load-balancing.md) think of the server: up, down,
drained, and its share of queries.

## Adding an existing server

**Servers → + Add server**, then provide:

- **Name** — a friendly label (`living-room-pi`, `hetzner-vps`).
- **URL** — the AdGuard Home admin URL, e.g. `http://192.168.1.2:3000` or
  `https://dns.example.com`.
- **Username / password** — the server's AdGuard admin credentials. The password is
  **encrypted at rest** with your `FERNET_KEY` and never returned to the browser.
- **Zone** — which [zone](concepts.md#zones) this server joins.
- **Sync** — whether to keep it in sync, what the app manages on it, and what happens
  when you remove something (see below).

Use **Test** to probe connectivity and credentials before saving. Once saved and
reachable, the server flips to **online** and starts receiving the desired state.

**Show credentials** decrypts and displays the stored password. It is
**admin-only** and every use is written to the audit log — an editor can already
*use* the credential through the embedded UI, but extracting the plaintext is a
separate, higher-privilege act.

### Embedded UI

**Open UI (embedded)** proxies the server's own AdGuard interface into a modal.
Those bytes come from the remote instance but run in this app's origin, because
AdGuard's UI needs `localStorage` and `document.cookie` and so cannot be
sandboxed into an opaque origin. Embedding a server therefore means trusting it
with your admin session — see
[the trust note](configuration.md#embedded-adguard-ui-proxy). Use
*Open UI in new tab*, or `UI_PROXY_ENABLED=false`, if you would rather not.

The UI session is authorized by a short-lived cookie whose user is re-checked on
every request, so disabling or demoting an account revokes embedded access
immediately.

> Starting from scratch with no AdGuard Home installed yet? Use
> [Provisioning](provisioning.md) instead — it installs and registers the server for you.

## Status & sync columns

- **Status** — `online`, `offline`, `error`, or `unknown`, based on the last contact.
- **Version** — the AdGuard Home version reported by the server; an *update available*
  hint appears when a newer release exists, linking to [Updates](updates.md).
- **Sync** — *In sync*, *Drift* (hover for the reason), or *Queued* / *Syncing* while a
  push is running. *N unmanaged* links to rewrites on the server that the app didn't
  create; review them there and, if you want, remove them once.
- **Last synced** — when the engine last reconciled this server.

## Per-server options

| Option | Effect |
|---|---|
| **Keep this server in sync** (`enabled`) | When off, the app leaves the server alone entirely (no pushes, no metrics). |
| **DNS settings** (`manage_upstreams`) | When on, the server also receives [DNS settings](dns-settings.md) (upstream resolvers and forward zones). When off, the server keeps its own DNS config. DNS records are always managed. |
| **Filtering** (`manage_filtering`) | When on, the server also receives [filtering](filtering.md) (blocklists, allowlists and blocked services). When off, the server keeps its own filtering config. |
| **When something is removed** (`prune`) | *Remove only what AdGuard Admin added* (default) or *Mirror exactly*, which also removes entries made by hand on the server. Defaults to `DEFAULT_PRUNE`. See [prune](concepts.md#prune). |
| **Auto-update** | When on, AdGuard Home *itself* is kept on the latest release — see [Updates](updates.md). Off by default: an upgrade restarts AdGuard Home, briefly stopping DNS on that server. |
| **Install method** | How AdGuard Home was installed here (`Docker` / `Bare-metal`). It decides who performs an upgrade: this app over AdGuard's control API for bare-metal, the [on-box updater](updates.md#docker-servers-the-on-box-updater) for a container. Set automatically for [provisioned](provisioning.md) servers. |

## Importing existing config

Adopting a server that already has records, upstreams, or filtering? Use **import** (from
the server's row menu):

- **Import records** pulls the server's existing DNS rewrites into the admin DB so they
  become managed going forward.
- **Import settings** pulls the server's upstream/forward-zone configuration in.
- **Import filtering** pulls the server's blocklists, allowlists and blocked services in.

This lets you onboard a hand-configured server without retyping everything — and without
risking deletion, since the app only removes what it added unless you turn on
[mirroring](concepts.md#prune).

## Per-server sync & the AdGuard UI

Each server row lets you **sync just that server** on demand and **Open UI** to jump
straight into that box's native AdGuard Home interface when you need something the fleet
manager doesn't cover.
