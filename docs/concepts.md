# Core concepts

Understanding these five ideas explains everything else in the app.

## Source of truth

The **admin database is the source of truth** for the DNS records and settings it
manages. You declare *desired state* in the UI; the app makes each server match it.

This is the opposite of editing servers by hand. You never wonder "which box has which
record?" — you define it once and the fleet converges.

Crucially, the app only owns what it created. It remembers what it added to each server,
so editing or deleting something here takes back exactly that. Records and settings
already present on a server that the app didn't add are left alone, unless you turn on
[mirror (prune)](#prune).

## Zones

A **zone** is a logical group of servers — `home`, `cloud`, `iot-vlan`, `branch-office`.

Zones do two jobs:

- They're the unit you **scope records and settings to** (see below).
- They're a **filter** everywhere — the Dashboard and Traffic pages, the query log, and server lists
  can all be narrowed to a single zone.

A zone can have zero servers (handy when planning) and a server belongs to at most one
zone.

![Zones](images/zones.png)

## Scopes

Every DNS record and DNS setting has a **scope** that decides *which servers it applies
to*:

| Scope | Applies to | Use it for |
|---|---|---|
| **Global** | Every enabled server in every zone | Records true everywhere (`nas.lan`, company-wide split-horizon) |
| **Zone** | Servers in the selected zone(s) | Site-specific records (`printer.branch.lan`) |
| **Server** | A single server *(DNS settings only)* | One-off upstream overrides |

For a given server, its **desired record set** is:

```
desired(server) = { enabled global records } ∪ { enabled records in server's zone }
```

![DNS records with scope badges](images/records.png)

## Reconciliation

A pass over one server does this:

1. Read the server's current DNS rewrites via the AdGuard API (`/control/rewrite/list`).
2. Compute the desired set for that server (global ∪ zone records).
3. **Add** anything missing. When a record's answer changed, the new answer is added
   before the old one is removed, so the name never stops resolving.
4. **Remove** what the app itself added and you have since edited or deleted. With
   [mirror (prune)](#prune) on, also remove anything else that isn't in the desired set.
5. If the server also manages [DNS settings](dns-settings.md) or [filtering](filtering.md),
   apply those too.

Each change is applied on its own. If the server refuses one (AdGuard rejects an
invalid upstream, say), the rest still go through; the server stays **online**, shows
**Drift**, and its row shows AdGuard's reason. Only an unreachable server is **offline**.

Two background jobs run passes, and the UI never waits for either:

- **Push on change.** Saving anything (a record, a DNS setting, a filter list, a server)
  pushes it to the servers it affects about a second later
  (`SYNC_PUSH_DELAY_SECONDS`). Several quick edits go out together. A bottom-right
  notice shows the push and whether every server took it.
- **Drift check.** Every `SYNC_INTERVAL_SECONDS` (60 s by default) every server is
  re-read and repaired. This catches edits made directly on an AdGuard box, and
  servers that were offline when a change was pushed. Pushes skip servers that the
  last pass found offline, so a dead box never slows them down.

**Sync now** (Dashboard, or per server on the Servers page) starts a pass at once, in
the background.

> After an authentication failure or rate limit a server is left alone for a few minutes
> so AdGuard's brute-force lockout isn't made worse. **Sync now** overrides that.

## Prune

Each server has a setting for **what happens when you remove something here**. In the
server form it is under *Sync*; the setting is called `prune` in the API.

- **Remove only what AdGuard Admin added** (default): a record, filter list or blocked
  service you delete or edit here is taken off the server, because the app remembers
  adding it. Anything created by hand on the server is never touched.
- **Mirror exactly** (prune on): also removes rewrites, filter lists and blocked services
  that were added by hand on the server, making it an exact copy of the admin DB.

Because mirroring is opt-in, adopting AdGuard Admin for an existing server is safe: it
won't delete anything it didn't add until you ask it to.

Rewrites on a server that the app neither wants nor added are listed as **unmanaged**
on the Servers page. From there you can review them and remove them once, without
turning mirroring on. That covers rewrites left behind from before the app tracked what
it added: back then, editing or deleting a record with prune off left the old rewrite
on the server.
