# AdGuard Admin — Documentation

AdGuard Admin is a **fleet manager for [AdGuard Home](https://github.com/AdguardTeam/AdGuardHome)**.
Instead of logging into each AdGuard box one by one, you define your DNS records and
settings *once* in a single control plane and let the reconciliation engine push them
out to every server — and keep them that way.

![Walkthrough](images/walkthrough.gif)

## Guides

| Guide | What it covers |
|---|---|
| [Getting started](getting-started.md) | Run the app with Docker, log in, add your first server |
| [Core concepts](concepts.md) | Source-of-truth model, zones, scopes, reconciliation, prune |
| [Zones & DNS records](zones-and-records.md) | Grouping servers and managing rewrites |
| [Servers](servers.md) | Adding, testing, importing, and tuning per-server behavior |
| [DNS settings](dns-settings.md) | Upstream resolvers and per-domain forward zones |
| [Filtering](filtering.md) | Blocklists, allowlists and blocked services |
| [Provisioning](provisioning.md) | One-line install of a managed host running AdGuard Home and/or dnsdist |
| [Hosts](hosts.md) | The host agent, its mutual-TLS security model, and the Hosts page |
| [Load balancing](load-balancing.md) | dnsdist balancers per zone, virtual IPs, and the balancer stats |
| [Updates](updates.md) | Keeping the AdGuard Home containers and binaries themselves current |
| [Dashboard, traffic & query log](dashboard-and-query-log.md) | The health view, traffic history and a combined, searchable query log |
| [Observability](observability.md) | The sample store, retention, and scraping the fleet with Prometheus |
| [Users & SSO](users-and-sso.md) | Roles (admin/editor/viewer) and OIDC single sign-on |
| [Home Assistant](home-assistant.md) | Driving the fleet from Home Assistant's built-in AdGuard integration |
| [Configuration reference](configuration.md) | Every environment variable |

## The 30-second version

1. **Group** your AdGuard servers into [zones](concepts.md#zones) (`home`, `cloud`, `iot`…).
2. **Define** DNS records once — [globally](concepts.md#scopes) or scoped to a zone.
3. Saving pushes the change to the affected servers within about a second, in the
   background. A periodic drift check repairs anything changed directly on a server and
   retries offline servers until they converge.
4. Watch it all from one **dashboard** and a combined **query log**.

> The admin database is the **source of truth**. Records you manage here are owned by
> the app; everything else on your servers is left untouched unless you explicitly opt
> into [prune](concepts.md#prune).
