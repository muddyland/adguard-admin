# Zones & DNS records

## Zones

Create and manage zones from the **Zones** page.

![Zones](images/zones.png)

Each zone has:

- **Name** — display name (`Home`, `Cloud`, `IoT VLAN`).
- **Slug** — short identifier shown as a colored badge across the app (auto-derived from
  the name if you leave it blank).
- **Description** — free text to remind future-you what the zone is for.
- **Virtual IP** (optional) — one address for the whole zone, floated between its load
  balancers, plus an optional **IPv6 virtual IP** next to it. Each has its own VRRP router
  id. See [Load balancing](load-balancing.md#ipv6-dual-stack-zones).

The list shows how many **servers** and **records** each zone contains. Deleting a zone
is blocked while servers still reference it — move or remove those servers first.

See [Core concepts → Zones](concepts.md#zones) for how zones drive scoping and filtering.

## DNS records

DNS records are **rewrites** — a domain mapped to an answer (an IP, or another hostname
for a CNAME-style rewrite). Manage them from the **DNS Records** page.

![DNS records](images/records.png)

Each record has:

- **Domain** — the name to rewrite. AdGuard wildcards like `*.lan` are supported.
- **Answer** — the IP address (`192.168.1.10`) or hostname to return.
- **Scope** — `global` or `zone` (see [scopes](concepts.md#scopes)).
- **Zone(s)** — which zone(s) a zone-scoped record applies to (a record can target more
  than one zone).
- **Description** — optional note.
- **Enabled** — disable a record to stop pushing it without deleting it. On the next
  reconcile, a disabled record is treated as "not desired."

### How records reach your servers

When you add, edit, disable, or delete a record, the change is pushed to the servers
in scope about a second after you save, in the background. A notice in the
bottom-right corner shows the push and whether every server accepted it. See
[reconciliation](concepts.md#reconciliation).

- **Adding/enabling** a record pushes it to every server in scope.
- **Editing** a record's answer adds the new rewrite, then removes the old one.
- **Disabling/deleting** a record removes the rewrite the app added from every server in
  scope. Rewrites made by hand on a server are left alone unless that server is set to
  [mirror](concepts.md#prune).
- **Moving** a record to other zones takes it off the servers it no longer applies to.

### Managed vs. imported records

Records the app generates automatically (for example, a global rewrite mapping each
managed server's own hostname to its IP, so servers can resolve each other) are marked
**managed** and are maintained by the engine — you don't edit those by hand.

You can also pull a server's *existing* rewrites into the admin DB with
[import](servers.md#importing-existing-config), which is the easy way to adopt a server
that already has records.

### Filtering

Use the search box to filter by domain or answer, and the scope/zone dropdowns to narrow
the list — useful once you have hundreds of records across many zones.
