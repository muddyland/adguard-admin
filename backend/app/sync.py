"""Reconciliation engine and the background jobs that drive it.

The admin database is the source of truth. For each enabled server we compute
its *desired* state, (all enabled global records) + (all enabled records in
the server's zone), plus upstreams and filtering when the server opts in. We
then diff that against what is actually on the server and apply the
difference.

Two background jobs run the engine, and neither is ever awaited by a request:

* **Push.** Saving a record, setting or server queues a push (see
  app.change_tracking). After SYNC_PUSH_DELAY_SECONDS, so that a burst of edits
  coalesces, the affected servers are reconciled. A change that arrives while
  one of those servers is mid-pass is pushed again right after it, never
  dropped.
* **Drift check.** Every SYNC_INTERVAL_SECONDS every server is re-read and
  repaired. That catches edits made directly on an AdGuard box and servers
  that were offline when a change was pushed. Hosts, balancers and metrics
  ride on the same beat.

What the app put on each server is remembered (ManagedState), so deleting or
editing a record here removes the old rewrite from the server even with prune
off. Prune ("mirror") additionally removes things the app never added.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import socket
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from sqlmodel import Session, select

from .adguard_client import AdGuardClient, AdGuardError, Rewrite
from .certs import verify_for
from .config import settings
from .database import engine
from .models import (
    BlockedService,
    ConfigScope,
    DnsServerKind,
    DNSRecord,
    FilterKind,
    FilterList,
    ForwardZone,
    RecordScope,
    Server,
    SyncStatus,
    Upstream,
)
from .security import decrypt_secret

logger = logging.getLogger("adguard_admin.sync")

# Session.info key that stops a commit from queueing a push (see
# app.change_tracking). Set by the engine's own writes, which are already part
# of a pass and would otherwise trigger a pointless second one.
NO_PUSH = "adguard_admin.no_push"

# Unmanaged rewrites listed per server. Enough to act on; bounded so a server
# with thousands of hand-made rewrites cannot bloat every /api/servers reply.
UNMANAGED_LIST_LIMIT = 200


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class FilterSpec:
    """The parts of a FilterList the apply phase needs, detached from the ORM."""
    name: str
    url: str
    enabled: bool


@dataclass
class ManagedState:
    """What this app has put on one server, persisted as Server.managed_state.

    Prune off used to mean "only ever add", so a record edited or deleted here
    left its old rewrite on every server indefinitely, and the server still
    reported In sync. Remembering what we added lets us take back exactly our
    own changes, while hand-made entries on the box stay untouched.
    """
    rewrites: set[tuple[str, str]] = field(default_factory=set)
    filters: set[str] = field(default_factory=set)
    whitelist_filters: set[str] = field(default_factory=set)
    blocked_services: set[str] = field(default_factory=set)
    # Informational: rewrites on the server that we neither want nor added.
    unmanaged_rewrites: list[str] = field(default_factory=list)

    @classmethod
    def from_json(cls, data: dict | None) -> "ManagedState":
        data = data if isinstance(data, dict) else {}
        rewrites: set[tuple[str, str]] = set()
        for item in data.get("rewrites") or []:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                rewrites.add((str(item[0]), str(item[1])))
        return cls(
            rewrites=rewrites,
            filters={str(u) for u in data.get("filters") or []},
            whitelist_filters={str(u) for u in data.get("whitelist_filters") or []},
            blocked_services={str(i) for i in data.get("blocked_services") or []},
            unmanaged_rewrites=[str(r) for r in data.get("unmanaged_rewrites") or []],
        )

    def to_json(self) -> dict:
        return {
            "rewrites": [list(k) for k in sorted(self.rewrites)],
            "filters": sorted(self.filters),
            "whitelist_filters": sorted(self.whitelist_filters),
            "blocked_services": sorted(self.blocked_services),
            "unmanaged_rewrites": self.unmanaged_rewrites[:UNMANAGED_LIST_LIMIT],
        }

    def copy(self) -> "ManagedState":
        return ManagedState(
            rewrites=set(self.rewrites),
            filters=set(self.filters),
            whitelist_filters=set(self.whitelist_filters),
            blocked_services=set(self.blocked_services),
            unmanaged_rewrites=list(self.unmanaged_rewrites),
        )

    def urls_for(self, key: str) -> set[str]:
        return self.filters if key == "filters" else self.whitelist_filters


@dataclass
class ServerPlan:
    """Everything reconciliation needs, read in one short transaction.

    The apply phase does only network I/O against this snapshot. Querying the
    database between HTTP calls kept a pooled SQLite connection checked out
    for the whole of a server's round-trips, and with several slow servers in
    flight the pool ran dry and API requests stalled.
    """
    server_id: int
    name: str
    url: str
    username: str | None
    password_enc: str | None
    tls_cert: str | None
    prune: bool
    manage_upstreams: bool
    manage_filtering: bool
    # Prune rewrites on this pass only (the "remove unmanaged rewrites" action).
    prune_rewrites_once: bool = False
    managed: ManagedState = field(default_factory=ManagedState)
    rewrites: set[Rewrite] = field(default_factory=set)
    upstream_lists: dict[str, list[str]] = field(default_factory=dict)
    filters: dict[str, list[FilterSpec]] = field(default_factory=dict)
    blocked_services: list[str] = field(default_factory=list)

    @property
    def prune_rewrites(self) -> bool:
        return self.prune or self.prune_rewrites_once


@dataclass
class ServerUpdates:
    """Columns the apply phase decided to write back."""
    status: SyncStatus = SyncStatus.unknown
    in_sync: bool = False
    version: str | None = None
    latest_version: str | None = None
    update_available: bool = False
    # Whether AdGuard says it can replace its own binary (false inside Docker).
    can_autoupdate: bool = False
    update_check_disabled: bool = False
    last_error: str | None = None
    last_seen: datetime | None = None
    last_synced: datetime | None = None
    cooldown_until: datetime | None = None
    clear_cooldown: bool = False
    # None leaves the stored state alone (dry run, or the pass never got far
    # enough to learn anything).
    managed: ManagedState | None = None


@dataclass
class ServerSyncResult:
    server_id: int
    server_name: str
    status: SyncStatus
    added: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    upstreams_changed: bool = False
    filtering_changed: bool = False
    error: str | None = None
    # Individual changes the server refused; the rest of the pass still applied.
    errors: list[str] = field(default_factory=list)
    version: str | None = None
    finished_at: datetime | None = None


def desired_rewrites_for_server(session: Session, server: Server) -> set[Rewrite]:
    """Global records + records scoped to this server's zone."""
    stmt = select(DNSRecord).where(DNSRecord.enabled == True)  # noqa: E712
    desired: set[Rewrite] = set()
    for rec in session.exec(stmt).all():
        if rec.scope == RecordScope.global_:
            desired.add(Rewrite(domain=rec.domain, answer=rec.answer))
        elif rec.scope == RecordScope.zone and server.zone_id is not None and server.zone_id in (rec.zone_ids or []):
            desired.add(Rewrite(domain=rec.domain, answer=rec.answer))
    return desired


def _scope_matches(item, server: Server) -> bool:
    if item.scope == ConfigScope.global_:
        return True
    if item.scope == ConfigScope.zone:
        return server.zone_id is not None and server.zone_id in (item.zone_ids or [])
    if item.scope == ConfigScope.server:
        return item.server_id == server.id
    return False


def _dedupe(entries: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for e in entries:
        if e and e not in seen:
            seen.add(e)
            out.append(e)
    return out


def _addresses_of_kind(session: Session, server: Server, kind: DnsServerKind) -> list[str]:
    """Plain matching addresses for a given DNS server kind (no forward zones)."""
    rows = session.exec(
        select(Upstream).where(Upstream.enabled == True, Upstream.kind == kind)  # noqa: E712
    ).all()
    return _dedupe([u.address.strip() for u in rows if _scope_matches(u, server) and u.address.strip()])


def desired_upstreams_for_server(session: Session, server: Server) -> list[str]:
    """Build the AdGuard upstream_dns list: general upstreams + forward-zone entries.

    General entries are plain addresses; forward zones render to AdGuard's
    per-domain syntax, e.g. [/internal.lan/corp.lan/]10.0.0.53.
    """
    entries: list[str] = _addresses_of_kind(session, server, DnsServerKind.upstream)

    for fz in session.exec(select(ForwardZone).where(ForwardZone.enabled == True)).all():  # noqa: E712
        if not _scope_matches(fz, server):
            continue
        domains = [d for d in re.split(r"[,\s]+", fz.domains.strip()) if d]
        upstreams = [a for a in re.split(r"[,\s]+", fz.upstreams.strip()) if a]
        if not domains or not upstreams:
            continue
        # AdGuard syntax: one entry, space-separated upstreams:
        #   [/domain1/domain2/]server1 server2 server3
        entries.append("[/" + "/".join(domains) + "/]" + " ".join(upstreams))

    return _dedupe(entries)


def _filters_for_server(session: Session, server: Server, kind: FilterKind) -> list[FilterList]:
    """Filter lists of one kind (blocklist/allowlist) that apply to this server."""
    rows = session.exec(select(FilterList).where(FilterList.kind == kind)).all()
    return [f for f in rows if _scope_matches(f, server) and f.url.strip()]


def desired_blocked_services_for_server(session: Session, server: Server) -> list[str]:
    """Sorted set of service ids that should be blocked on this server."""
    rows = session.exec(
        select(BlockedService).where(BlockedService.enabled == True)  # noqa: E712
    ).all()
    return sorted({r.service_id.strip() for r in rows if _scope_matches(r, server) and r.service_id.strip()})


# AdGuard's filtering/status splits lists into these two response keys.
_FILTER_KINDS = [
    (FilterKind.blocklist, False, "filters"),
    (FilterKind.allowlist, True, "whitelist_filters"),
]


def build_plan(session: Session, server: Server, *, prune_rewrites_once: bool = False) -> ServerPlan:
    """Snapshot everything the apply phase needs, in one short read.

    Deliberately eager: the alternative is querying between HTTP calls, which
    keeps a pooled connection checked out for the whole exchange.
    """
    plan = ServerPlan(
        server_id=server.id,
        name=server.name,
        url=server.url,
        username=server.username,
        password_enc=server.password_enc,
        tls_cert=server.tls_cert,
        prune=server.prune,
        manage_upstreams=server.manage_upstreams,
        manage_filtering=server.manage_filtering,
        prune_rewrites_once=prune_rewrites_once,
        managed=ManagedState.from_json(server.managed_state),
        rewrites=desired_rewrites_for_server(session, server),
    )

    if server.manage_upstreams:
        plan.upstream_lists = {
            "upstream_dns": desired_upstreams_for_server(session, server),
            "bootstrap_dns": _addresses_of_kind(session, server, DnsServerKind.bootstrap),
            "fallback_dns": _addresses_of_kind(session, server, DnsServerKind.fallback),
            "local_ptr_upstreams": _addresses_of_kind(session, server, DnsServerKind.private),
        }

    if server.manage_filtering:
        plan.filters = {
            key: [
                FilterSpec(name=f.name, url=f.url, enabled=f.enabled)
                for f in _filters_for_server(session, server, kind)
            ]
            for kind, _whitelist, key in _FILTER_KINDS
        }
        plan.blocked_services = desired_blocked_services_for_server(session, server)

    return plan


def apply_updates(session: Session, server_id: int, updates: ServerUpdates) -> None:
    """Write the apply phase's decisions back, in its own short transaction."""
    server = session.get(Server, server_id)
    if server is None:  # deleted while we were talking to it
        return
    server.status = updates.status
    server.in_sync = updates.in_sync
    server.last_error = updates.last_error
    if updates.version is not None:
        server.version = updates.version
    if updates.latest_version is not None or updates.status == SyncStatus.online:
        server.latest_version = updates.latest_version
        server.update_available = updates.update_available
        server.can_autoupdate = updates.can_autoupdate
        server.update_check_disabled = updates.update_check_disabled
    if updates.last_seen is not None:
        server.last_seen = updates.last_seen
    if updates.last_synced is not None:
        server.last_synced = updates.last_synced
    if updates.clear_cooldown:
        server.cooldown_until = None
    elif updates.cooldown_until is not None:
        server.cooldown_until = updates.cooldown_until
    if updates.managed is not None:
        server.managed_state = updates.managed.to_json()
    session.add(server)
    # Bookkeeping of a pass, not a change to desired state.
    session.info[NO_PUSH] = True
    session.commit()


# --------------------------------------------------------------------------- #
# Apply phase
# --------------------------------------------------------------------------- #
_AUTH_CODES = (401, 403, 429)


def _ends_the_pass(exc: AdGuardError) -> bool:
    """Whether an error means we cannot go on talking to this server at all.

    Transport failures (no HTTP status) mean the box is gone; auth refusals
    must stop at once so we don't deepen AdGuard's brute-force lockout. Any
    other HTTP error is about the one request that got it: one invalid
    upstream or rewrite must not stop every other change from being applied,
    which is how one bad entry used to leave a server "offline" for good.
    """
    return exc.status_code is None or exc.status_code in _AUTH_CODES


class _Pass:
    """Per-server error collector for the apply phase."""

    def __init__(self, dry_run: bool) -> None:
        self.dry_run = dry_run
        self.errors: list[str] = []

    async def attempt(self, what: str, call) -> bool:
        """Run one change. False (and an entry in errors) if the server refused it."""
        if self.dry_run:
            return True
        try:
            await call()
            return True
        except AdGuardError as exc:
            if _ends_the_pass(exc):
                raise
            self.errors.append(f"{what}: {exc}")
            return False


def _label(r: Rewrite) -> str:
    return f"{r.domain} -> {r.answer}"


async def _reconcile_rewrites(
    plan: ServerPlan, client: AdGuardClient, p: _Pass, result: ServerSyncResult, state: ManagedState
) -> bool:
    """Apply DNS rewrites and record ours in `state`. Returns True if anything differed."""
    current = {r.key(): r for r in await client.list_rewrites()}
    desired = {r.key(): r for r in plan.rewrites}
    managed = plan.managed.rewrites

    to_add = [desired[k] for k in sorted(desired) if k not in current]
    # Ours to remove: what we added and no longer want. With prune, anything
    # we don't want.
    to_delete = [
        k for k in sorted(current)
        if k not in desired and (plan.prune_rewrites or k in managed)
    ]

    on_server = set(current)
    # Adds first: an edited record's new answer is live before the old one goes.
    for r in to_add:
        if await p.attempt(f"add rewrite {_label(r)}", lambda r=r: client.add_rewrite(r)):
            on_server.add(r.key())
            result.added.append(_label(r))
    for k in to_delete:
        r = current[k]
        if await p.attempt(f"remove rewrite {_label(r)}", lambda r=r: client.delete_rewrite(r)):
            on_server.discard(k)
            result.deleted.append(_label(r))

    # Everything we want that is there, plus anything of ours that we failed
    # to remove (so the next pass tries again).
    state.rewrites = (set(desired) | managed) & on_server
    leftover = on_server - set(desired) - state.rewrites
    state.unmanaged_rewrites = sorted(_label(current[k]) for k in leftover if k in current)
    return bool(to_add or to_delete)


async def _reconcile_upstreams(plan: ServerPlan, client: AdGuardClient, p: _Pass) -> bool:
    """Push upstream_dns, bootstrap_dns, fallback_dns and local_ptr_upstreams.

    A list is only pushed when its desired set is non-empty, so a server's DNS
    is never blanked out just because nothing is defined here. Returns True
    when something differed.
    """
    info = await client.dns_info()
    payload: dict = {}
    for key, desired_vals in plan.upstream_lists.items():
        if desired_vals and set(info.get(key) or []) != set(desired_vals):
            payload[key] = desired_vals
    # Ensure private resolvers actually take effect when we set them.
    if "local_ptr_upstreams" in payload:
        payload["use_private_ptr_resolvers"] = True
    if payload:
        await p.attempt("apply DNS settings", lambda: client.set_dns_config(payload))
    return bool(payload)


async def _reconcile_filtering(
    plan: ServerPlan, client: AdGuardClient, p: _Pass, state: ManagedState
) -> bool:
    """Apply blocklists, allowlists and blocked services; record ours in `state`.

    Returns True if anything differed. Lists and services the app added are
    taken back when they are removed here; prune also removes ones it didn't add.
    """
    changed = False
    status = await client.filtering_status()

    desired_block_enabled = 0
    for kind, whitelist, key in _FILTER_KINDS:
        desired = plan.filters.get(key, [])
        if kind == FilterKind.blocklist:
            desired_block_enabled = sum(1 for f in desired if f.enabled)
        managed = plan.managed.urls_for(key)
        current = {(it.get("url") or "").strip(): it for it in (status.get(key) or []) if it.get("url")}
        on_server = set(current)
        desired_urls: set[str] = set()
        for f in desired:
            url = f.url.strip()
            desired_urls.add(url)
            cur = current.get(url)
            if cur is None:
                changed = True
                if await p.attempt(f"add list {url}", lambda f=f, url=url: client.filtering_add_url(f.name, url, whitelist)):
                    on_server.add(url)
                    # add_url always adds enabled; disable afterwards if needed.
                    if not f.enabled:
                        await p.attempt(f"disable list {url}", lambda f=f, url=url: client.filtering_set_url(
                            url, {"enabled": False, "name": f.name, "url": url}, whitelist))
            elif bool(cur.get("enabled")) != f.enabled or (cur.get("name") or "") != f.name:
                changed = True
                await p.attempt(f"update list {url}", lambda f=f, url=url: client.filtering_set_url(
                    url, {"enabled": f.enabled, "name": f.name, "url": url}, whitelist))
        for url in sorted(current):
            if url and url not in desired_urls and (plan.prune or url in managed):
                changed = True
                if await p.attempt(f"remove list {url}", lambda url=url: client.filtering_remove_url(url, whitelist)):
                    on_server.discard(url)
        ours = (desired_urls | managed) & on_server
        if key == "filters":
            state.filters = ours
        else:
            state.whitelist_filters = ours

    # Make sure the filtering engine itself is on when we manage blocklists.
    if desired_block_enabled and not status.get("enabled"):
        changed = True
        await p.attempt("enable filtering", lambda: client.filtering_config(True, int(status.get("interval") or 24)))

    # Blocked services. With nothing defined here and nothing of ours on the
    # server, leave the server's own selection alone (as with upstreams).
    desired_ids = set(plan.blocked_services)
    managed_ids = plan.managed.blocked_services
    if desired_ids or managed_ids:
        try:
            cur = await client.blocked_services_get()
        except AdGuardError as exc:
            if _ends_the_pass(exc):
                raise
            # 404/405: an AdGuard too old to have the endpoint. Nothing to do.
            if exc.status_code not in (404, 405):
                p.errors.append(f"read blocked services: {exc}")
            return changed
        cur_ids = set(cur.get("ids") or [])
        if plan.prune and desired_ids:
            target = desired_ids
        else:
            target = (cur_ids - (managed_ids - desired_ids)) | desired_ids
        if target != cur_ids:
            changed = True
            if await p.attempt("update blocked services", lambda: client.blocked_services_update(
                    sorted(target), cur.get("schedule"))):
                state.blocked_services = set(desired_ids)
        else:
            state.blocked_services = set(desired_ids)

    return changed


def _summarise(errors: list[str]) -> str:
    head = "; ".join(errors[:3])
    more = len(errors) - 3
    noun = "change failed" if len(errors) == 1 else "changes failed"
    return f"{len(errors)} {noun}: {head}" + (f" (+{more} more)" if more > 0 else "")


async def apply_plan(plan: ServerPlan, *, dry_run: bool = False) -> tuple[ServerSyncResult, ServerUpdates]:
    """Talk to one AdGuard instance. Performs no database access at all.

    Everything it needs is in `plan`; everything it decides comes back in
    ServerUpdates for the caller to persist in a separate short transaction.
    """
    result = ServerSyncResult(
        server_id=plan.server_id, server_name=plan.name, status=SyncStatus.unknown
    )
    updates = ServerUpdates()

    # Building the client can itself fail: decrypt_secret raises on a malformed
    # FERNET_KEY and verify_for raises ssl.SSLError on an unparseable pinned
    # cert. Both used to happen outside the try, so a single bad server aborted
    # the whole cycle and every server after it silently stopped reconciling.
    try:
        password = decrypt_secret(plan.password_enc)
        client = AdGuardClient(
            plan.url, plan.username, password,
            timeout=settings.adguard_timeout_seconds,
            verify=verify_for(plan.tls_cert),
        )
    except Exception as exc:
        logger.exception("could not build a client for %s", plan.name)
        result.status = SyncStatus.error
        result.error = str(exc)
        updates.status = SyncStatus.error
        updates.in_sync = False
        updates.last_error = f"Server configuration error: {exc}"
        return result, updates

    p = _Pass(dry_run)
    try:
        status = await client.status()
        result.version = status.get("version")
        updates.version = result.version
        updates.last_seen = _utcnow()

        # Update-available check (best-effort; uses AdGuard's cached result).
        try:
            vinfo = await client.version_check()
            new_version = (vinfo.get("new_version") or "").strip()
            updates.latest_version = new_version or None
            updates.update_available = bool(new_version) and new_version != (result.version or "")
            updates.can_autoupdate = bool(vinfo.get("can_autoupdate"))
            # AdGuard answers {"disabled": true} when its update check is off; it
            # then never reports a new release, which is not the same as being
            # current. Record it so the UI can say which one it is.
            updates.update_check_disabled = bool(vinfo.get("disabled"))
        except AdGuardError as exc:
            if exc.status_code in _AUTH_CODES:
                raise
            # Update checks may be disabled or unreachable; never fail the sync.

        # Each area is applied independently: a refusal in one (an upstream
        # AdGuard rejects, say) must not stop the others from converging.
        state = plan.managed.copy()
        changed = False
        try:
            changed |= await _reconcile_rewrites(plan, client, p, result, state)
        except AdGuardError as exc:
            if _ends_the_pass(exc):
                raise
            p.errors.append(f"read rewrites: {exc}")

        if plan.manage_upstreams:
            try:
                result.upstreams_changed = await _reconcile_upstreams(plan, client, p)
            except AdGuardError as exc:
                if _ends_the_pass(exc):
                    raise
                p.errors.append(f"read DNS settings: {exc}")

        if plan.manage_filtering:
            try:
                result.filtering_changed = await _reconcile_filtering(plan, client, p, state)
            except AdGuardError as exc:
                if _ends_the_pass(exc):
                    raise
                p.errors.append(f"read filtering: {exc}")
        changed |= result.upstreams_changed or result.filtering_changed

        result.status = SyncStatus.online
        result.errors = list(p.errors)
        updates.status = SyncStatus.online
        if dry_run:
            # Nothing was applied: in sync means there was nothing to apply.
            updates.in_sync = not changed and not p.errors
        else:
            # Everything that differed was just applied; only failures remain.
            updates.in_sync = not p.errors
            updates.last_synced = _utcnow()
            updates.managed = state
        updates.last_error = _summarise(p.errors) if p.errors else None
        updates.clear_cooldown = True  # healthy again

    except AdGuardError as exc:
        logger.warning("reconcile failed for %s: %s", plan.name, exc)
        result.status = SyncStatus.error if exc.status_code is not None else SyncStatus.offline
        result.error = str(exc)
        result.errors = list(p.errors)
        updates.in_sync = False
        if exc.status_code in _AUTH_CODES:
            # Auth rejected / rate-limited: back off so we don't deepen the lockout.
            secs = exc.retry_after or (900 if exc.status_code == 429 else 300)
            updates.cooldown_until = _utcnow() + timedelta(seconds=secs)
            updates.status = SyncStatus.error
            if exc.status_code == 429:
                updates.last_error = f"Auth rate-limited by AdGuard (429); backing off ~{secs // 60}m. Check the server's credentials."
            else:
                updates.last_error = f"Authentication failed (HTTP {exc.status_code}); retrying in ~{secs // 60}m. Check the server's credentials."
        elif exc.status_code is not None:
            # Reachable, but AdGuard itself is failing (e.g. 500 on /status).
            updates.status = SyncStatus.error
            updates.last_error = str(exc)
        else:
            updates.status = SyncStatus.offline
            updates.last_error = str(exc)
    except Exception as exc:  # defensive: never let one server kill the loop
        logger.exception("unexpected error reconciling %s", plan.name)
        result.status = SyncStatus.error
        result.error = str(exc)
        updates.status = SyncStatus.error
        updates.in_sync = False
        updates.last_error = str(exc)
    finally:
        await client.aclose()

    return result, updates


async def reconcile_server(
    session: Session, server: Server, *, dry_run: bool = False, prune_rewrites_once: bool = False
) -> ServerSyncResult:
    """Reconcile one server: snapshot -> network -> persist.

    The session's connection is released back to the pool before any network
    I/O and only re-acquired to write the outcome, so a slow or unreachable
    server never ties up a database connection for the whole exchange.
    """
    plan = build_plan(session, server, prune_rewrites_once=prune_rewrites_once)
    server_id = plan.server_id
    # Ends the read transaction, returning the connection to the pool.
    session.commit()

    result, updates = await apply_plan(plan, dry_run=dry_run)

    apply_updates(session, server_id, updates)
    if server in session:
        session.refresh(server)
    result.finished_at = _utcnow()
    return result


# --------------------------------------------------------------------------- #
# Server-hostname records
# --------------------------------------------------------------------------- #
def _host_from_url(url: str) -> str | None:
    try:
        u = url if "://" in url else "//" + url
        return urllib.parse.urlparse(u).hostname
    except ValueError:
        return None


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _resolve(host: str) -> str | None:
    try:
        return socket.gethostbyname(host)
    except OSError:
        logger.debug("could not resolve server hostname %s", host)
        return None


def _resolve_all(hosts: set[str]) -> dict[str, str]:
    """Resolve in parallel: one slow lookup used to hold up every other."""
    if not hosts:
        return {}
    ordered = sorted(hosts)
    with ThreadPoolExecutor(max_workers=min(8, len(ordered))) as pool:
        answers = list(pool.map(_resolve, ordered))
    return {h: ip for h, ip in zip(ordered, answers) if ip}


def reconcile_hostname_records() -> bool:
    """Auto-maintain global rewrites mapping each server's hostname URL to its IP,
    so every server can resolve the others by name. Servers given by bare IP are
    skipped. User-defined records of the same name are left untouched. Blocking
    DNS lookups here are fine; this runs in a worker thread.

    Returns True when a record changed (every server then needs it pushed).
    """
    with Session(engine) as session:
        managed_hostnames: set[str] = set()
        for srv in session.exec(select(Server)).all():
            host = _host_from_url(srv.url)
            if not host or _is_ip(host):
                continue
            managed_hostnames.add(host.lower())
        # Give the connection back while the lookups run.
        session.commit()
        resolved = _resolve_all(managed_hostnames)

        autos = {r.domain: r for r in session.exec(
            select(DNSRecord).where(DNSRecord.managed == True)  # noqa: E712
        ).all()}
        user_global = {r.domain for r in session.exec(
            select(DNSRecord).where(DNSRecord.managed == False, DNSRecord.scope == RecordScope.global_)  # noqa: E712
        ).all()}

        changed = False
        for host, ip in resolved.items():
            if host in user_global:
                continue  # respect an explicit user record for this name
            rec = autos.get(host)
            if rec is None:
                session.add(DNSRecord(
                    domain=host, answer=ip, scope=RecordScope.global_, zone_ids=[],
                    enabled=True, managed=True, description="Auto-registered from servers list",
                ))
                changed = True
            elif rec.answer != ip:
                rec.answer = ip
                rec.updated_at = _utcnow()
                session.add(rec)
                changed = True

        # Drop auto records whose hostname is no longer a server (or became an IP).
        for domain, rec in autos.items():
            if domain not in managed_hostnames:
                session.delete(rec)
                changed = True

        if changed:
            # Our caller pushes the result itself, to every server.
            session.info[NO_PUSH] = True
            session.commit()
        return changed


# --------------------------------------------------------------------------- #
# Running passes
# --------------------------------------------------------------------------- #
def _cooling_down(server: Server, now: datetime) -> bool:
    cu = server.cooldown_until
    if not cu:
        return False
    if cu.tzinfo is None:
        cu = cu.replace(tzinfo=timezone.utc)
    return cu > now


def _not_ready(server: Server) -> bool:
    # An agent-managed host whose AdGuard role is still installing has nothing
    # to talk to yet; the host pass records that on the row.
    return server.agent_id is not None and (server.agent_state or {}).get("state") != "ready"


def _due_servers(force: bool, only_server_id: int | None) -> list[int]:
    """Ids of enabled servers that are due this cycle. Read in its own short
    session so we don't hold a connection open across the network I/O below."""
    now = _utcnow()
    with Session(engine) as session:
        stmt = select(Server).where(Server.enabled == True)  # noqa: E712
        if only_server_id is not None:
            stmt = stmt.where(Server.id == only_server_id)
        due: list[int] = []
        for server in session.exec(stmt).all():
            if _not_ready(server):
                continue
            # Honor an auth/rate-limit cooldown (unless this is a forced/manual run).
            if not force and _cooling_down(server, now):
                continue
            due.append(server.id)
        return due


# One lock per server. This is the only mutual exclusion reconciliation actually
# needs: two concurrent passes over the *same* server would compute the same diff
# and both apply it. A single global lock also prevented that, but it made a
# manual "Sync now" queue behind the entire in-flight fleet cycle.
_server_locks: dict[int, asyncio.Lock] = {}

# Live activity, for /api/sync/status. Only ever touched on the event loop.
_running: set[int] = set()
_queued: set[int] = set()
_latest: dict[int, ServerSyncResult] = {}


def lock_for(server_id: int) -> asyncio.Lock:
    """The mutual-exclusion lock for one server.

    Shared with the auto-updater (app.updater): an upgrade restarts AdGuard
    Home, so a reconcile pass must not be talking to the same box at the time.
    """
    lock = _server_locks.get(server_id)
    if lock is None:
        lock = _server_locks.setdefault(server_id, asyncio.Lock())
    return lock


def forget_activity() -> None:
    """Drop the in-memory activity record (tests; a fresh start)."""
    _running.clear()
    _queued.clear()
    _latest.clear()


async def _reconcile_one(
    server_id: int, *, dry_run: bool, wait: bool = False, prune_rewrites_once: bool = False
) -> ServerSyncResult | None:
    """Reconcile a single server, never raising.

    By default skips the server if another pass is already mid-flight for it:
    the drift check will come back around anyway. Pushes pass wait=True and
    queue behind it instead, because their change may postdate the snapshot
    the running pass took.
    """
    lock = lock_for(server_id)
    if lock.locked() and not wait:
        logger.info("server id=%s is already reconciling; skipping this pass", server_id)
        return ServerSyncResult(
            server_id=server_id,
            server_name=f"server #{server_id}",
            status=SyncStatus.unknown,
            error="A sync for this server is already in progress.",
        )

    async with lock:
        if not dry_run:
            _running.add(server_id)
        try:
            # The session is deliberately NOT held across the HTTP calls below;
            # see reconcile_server.
            with Session(engine) as session:
                server = session.get(Server, server_id)
                if server is None:  # deleted mid-cycle
                    _latest.pop(server_id, None)
                    return None
                result = await reconcile_server(
                    session, server, dry_run=dry_run, prune_rewrites_once=prune_rewrites_once
                )
        except Exception as exc:
            # Last line of defence. One server must never take down the cycle.
            logger.exception("reconcile of server id=%s failed outright", server_id)
            result = ServerSyncResult(
                server_id=server_id,
                server_name=f"server #{server_id}",
                status=SyncStatus.error,
                error=str(exc),
                finished_at=_utcnow(),
            )
        finally:
            _running.discard(server_id)
        if not dry_run:
            _latest[server_id] = result
        return result


async def reconcile_all(
    *, dry_run: bool = False, only_server_id: int | None = None, force: bool = False
) -> list[ServerSyncResult]:
    # Refresh server-hostname records first so they're part of this cycle's
    # desired state. Run in a thread: gethostbyname blocks.
    if not dry_run:
        try:
            await asyncio.to_thread(reconcile_hostname_records)
        except Exception:
            logger.exception("hostname record reconcile failed")

    # Hosts first: push each agent its AdGuard spec and learn whether the role is
    # ready, so a box that just finished installing is synced in this same cycle.
    from . import hosts

    limit = max(1, settings.sync_max_concurrency)
    if not dry_run:
        try:
            if only_server_id is None:
                await hosts.reconcile_hosts(limit=limit)
            else:
                agent_id = await asyncio.to_thread(_agent_of_server, only_server_id)
                if agent_id is not None:
                    await hosts.reconcile_agent(agent_id)
        except Exception:
            logger.exception("host reconcile failed")

    server_ids = await asyncio.to_thread(_due_servers, force, only_server_id)
    if not server_ids:
        if not dry_run and only_server_id is None:
            await _reconcile_balancers_safely(limit)
        return []

    results = await _reconcile_many(server_ids, limit=limit, dry_run=dry_run)

    # Balancers last, so a server that first became ready above is already a
    # backend when its zone's dnsdist config is rendered.
    if not dry_run and only_server_id is None:
        await _reconcile_balancers_safely(limit)
    return results


async def _reconcile_many(
    server_ids: list[int], *, limit: int, dry_run: bool = False,
    wait: bool = False, prune_once: set[int] | None = None,
) -> list[ServerSyncResult]:
    """Bounded fan-out over servers.

    Strictly sequential reconciliation could not finish a cycle within the
    interval once a handful of servers were slow or unreachable (each burns the
    full per-request timeout).
    """
    semaphore = asyncio.Semaphore(max(1, limit))
    prune_once = prune_once or set()

    async def _guarded(server_id: int) -> ServerSyncResult | None:
        try:
            async with semaphore:
                _queued.discard(server_id)
                return await _reconcile_one(
                    server_id, dry_run=dry_run, wait=wait,
                    prune_rewrites_once=server_id in prune_once,
                )
        finally:
            _queued.discard(server_id)

    settled = await asyncio.gather(
        *(_guarded(sid) for sid in server_ids), return_exceptions=True
    )

    results: list[ServerSyncResult] = []
    for server_id, item in zip(server_ids, settled):
        if isinstance(item, BaseException):
            logger.error(
                "reconcile task for server id=%s raised", server_id, exc_info=item
            )
            results.append(ServerSyncResult(
                server_id=server_id, server_name=f"server #{server_id}",
                status=SyncStatus.error, error=str(item),
            ))
        elif item is not None:
            results.append(item)
    return results


def _agent_of_server(server_id: int) -> int | None:
    with Session(engine) as session:
        server = session.get(Server, server_id)
        return server.agent_id if server else None


async def _reconcile_balancers_safely(limit: int) -> None:
    from . import hosts

    try:
        await hosts.reconcile_balancers(limit=limit)
    except Exception:
        logger.exception("load balancer reconcile failed")


# --------------------------------------------------------------------------- #
# Pushes
# --------------------------------------------------------------------------- #
@dataclass
class PushRequest:
    """Which servers a change affects. Requests merge, so a burst of edits
    becomes one push per server."""
    all_servers: bool = False
    zone_ids: set[int] = field(default_factory=set)
    server_ids: set[int] = field(default_factory=set)
    # Re-resolve server-hostname records first (a server was added or moved).
    hostnames: bool = False
    # Also reconcile hosts and balancers (a server's zone, port or state moved).
    hosts: bool = False
    # Include servers the last pass found offline. Pushes skip them by default
    # (each would burn a full timeout); the drift check retries them anyway.
    include_offline: bool = False
    # Bypass an auth cooldown (an explicit "Sync now").
    force: bool = False
    # Servers to prune rewrites on, this pass only.
    prune_once: set[int] = field(default_factory=set)

    def merge(self, other: "PushRequest") -> None:
        self.all_servers |= other.all_servers
        self.zone_ids |= other.zone_ids
        self.server_ids |= other.server_ids
        self.hostnames |= other.hostnames
        self.hosts |= other.hosts
        self.include_offline |= other.include_offline
        self.force |= other.force
        self.prune_once |= other.prune_once

    def empty(self) -> bool:
        return not (self.all_servers or self.zone_ids or self.server_ids
                    or self.hostnames or self.hosts or self.prune_once)


def _push_targets(req: PushRequest) -> list[int]:
    now = _utcnow()
    with Session(engine) as session:
        out: list[int] = []
        for s in session.exec(select(Server).where(Server.enabled == True)).all():  # noqa: E712
            wanted = (
                req.all_servers
                or s.id in req.server_ids
                or s.id in req.prune_once
                or (s.zone_id is not None and s.zone_id in req.zone_ids)
            )
            if not wanted or _not_ready(s):
                continue
            if not req.force and _cooling_down(s, now):
                continue
            if s.status == SyncStatus.offline and not (req.include_offline or req.force):
                continue
            out.append(s.id)
        return sorted(out)


def _lock_path() -> str | None:
    url = settings.database_url
    if not url.startswith("sqlite:///"):
        return None
    path = url[len("sqlite:///"):]
    if not path or path == ":memory:":
        return None
    return os.path.abspath(path) + ".sync.lock"


class SyncManager:
    """Owns the background drift check and the push worker."""

    # How long to wait for in-flight work during shutdown before cancelling.
    SHUTDOWN_GRACE_SECONDS = 15.0

    def __init__(self) -> None:
        self._task: asyncio.Task | None = None
        self._push_task: asyncio.Task | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stop = asyncio.Event()
        self._cycle_wake = asyncio.Event()
        self._push_wake = asyncio.Event()
        # Guards the *periodic* cycle only, and is never waited on: if a cycle
        # overruns the interval we skip the next tick rather than queueing more.
        # Concurrent passes over the same server are prevented by the
        # per-server locks, so callers never block on the whole fleet.
        self._cycle_lock = asyncio.Lock()
        self._cycle_force = False
        self._pending = PushRequest()
        self._pushing = False
        self._lock_fh = None
        # "running", "stopped", or "standby" (another process owns syncing).
        self.state = "stopped"
        self.last_run: datetime | None = None
        self.last_results: list[ServerSyncResult] = []
        self.last_push: datetime | None = None

    @property
    def cycle_in_progress(self) -> bool:
        return self._cycle_lock.locked()

    @property
    def running(self) -> bool:
        return self.state == "running"

    # ---- requests (safe to call from any thread) ---------------------------
    def _call_on_loop(self, fn, *args) -> bool:
        loop = self._loop
        if loop is None or loop.is_closed():
            return False
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is loop:
            fn(*args)
        else:
            # Sync endpoints run in the threadpool; hand the work to the loop.
            try:
                loop.call_soon_threadsafe(fn, *args)
            except RuntimeError:  # loop closed under us (shutdown)
                return False
        return True

    def request(self, req: PushRequest) -> bool:
        """Queue a push. Returns False when no background job runs in this process."""
        if req.empty():
            return False
        return self._call_on_loop(self._enqueue, req)

    def request_full(self, *, force: bool = False) -> bool:
        """Run a full drift check now, or right after the one in progress."""
        return self._call_on_loop(self._wake_cycle, force)

    def _enqueue(self, req: PushRequest) -> None:
        self._pending.merge(req)
        self._push_wake.set()

    def _wake_cycle(self, force: bool) -> None:
        self._cycle_force |= force
        self._cycle_wake.set()

    # ---- status ------------------------------------------------------------
    def snapshot(self) -> dict:
        return {
            "state": self.state,
            "last_run": self.last_run,
            "last_push": self.last_push,
            "results": [r.__dict__ for r in self.last_results],
            "cycle_running": self.cycle_in_progress,
            "cycle_requested": self.running and self._cycle_wake.is_set(),
            "push_pending": self._pushing or not self._pending.empty(),
            "running": sorted(_running),
            "queued": sorted(_queued),
            "servers": {str(sid): r.__dict__ for sid, r in _latest.items()},
            "settings": {
                "push_delay_seconds": settings.sync_push_delay_seconds,
                "interval_seconds": settings.sync_interval_seconds,
                "max_concurrency": settings.sync_max_concurrency,
                "adguard_timeout_seconds": settings.adguard_timeout_seconds,
                "default_prune": settings.default_prune,
            },
        }

    # ---- full cycles ---------------------------------------------------------
    async def run_once(
        self, *, dry_run: bool = False, only_server_id: int | None = None, force: bool = False
    ) -> list[ServerSyncResult]:
        """Run a reconcile pass now and wait for it (dry runs, tests, the loop).

        Does not wait for an in-flight periodic cycle. Any server that cycle is
        currently working on is reported as already-in-progress and left alone.
        """
        results = await reconcile_all(
            dry_run=dry_run, only_server_id=only_server_id, force=force
        )
        if not dry_run and only_server_id is None:
            self.last_results = results
            self.last_run = _utcnow()
            # Samples ride on the cycle: every server and agent was just asked
            # for its state, so one more stats call per server is cheap, and
            # the balancer rows are at their freshest.
            from . import telemetry

            try:
                await telemetry.collect_all(limit=max(1, settings.sync_max_concurrency))
            except Exception:
                logger.exception("metrics collection failed")
        return results

    async def _run_periodic_cycle(self) -> None:
        if self._cycle_lock.locked():
            logger.warning(
                "previous reconcile cycle is still running after %ss; skipping this tick",
                settings.sync_interval_seconds,
            )
            return
        async with self._cycle_lock:
            force, self._cycle_force = self._cycle_force, False
            self._cycle_wake.clear()
            await self.run_once(force=force)

    async def _cycle_body(self) -> None:
        logger.info(
            "sync started: changes pushed after %gs, drift check every %ss, concurrency %s",
            settings.sync_push_delay_seconds, settings.sync_interval_seconds,
            settings.sync_max_concurrency,
        )
        while not self._stop.is_set():
            try:
                await self._run_periodic_cycle()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("reconcile_all crashed")
            try:
                await asyncio.wait_for(self._cycle_wake.wait(), timeout=settings.sync_interval_seconds)
            except asyncio.TimeoutError:
                pass

    # ---- pushes --------------------------------------------------------------
    async def _debounce(self) -> None:
        """Wait until edits stop arriving for SYNC_PUSH_DELAY_SECONDS.

        Capped, so a steady trickle of edits cannot postpone the push forever.
        """
        delay = settings.sync_push_delay_seconds
        if delay <= 0:
            return
        loop = asyncio.get_running_loop()
        deadline = loop.time() + max(delay * 5, delay + 5)
        while not self._stop.is_set():
            self._push_wake.clear()
            remaining = deadline - loop.time()
            if remaining <= 0:
                return
            try:
                await asyncio.wait_for(self._push_wake.wait(), timeout=min(delay, remaining))
            except asyncio.TimeoutError:
                return

    async def _push_body(self) -> None:
        while not self._stop.is_set():
            await self._push_wake.wait()
            if self._stop.is_set():
                return
            await self._debounce()
            self._push_wake.clear()
            req, self._pending = self._pending, PushRequest()
            if req.empty():
                continue
            self._pushing = True
            try:
                await self.push_now(req)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("push failed")
            finally:
                self._pushing = False

    async def push_now(self, req: PushRequest) -> list[ServerSyncResult]:
        """Push one request and wait for it. The worker's body; tests call it directly."""
        from . import hosts

        limit = max(1, settings.sync_max_concurrency)
        if req.hostnames:
            try:
                if await asyncio.to_thread(reconcile_hostname_records):
                    req.all_servers = True
            except Exception:
                logger.exception("hostname record reconcile failed")
        if req.hosts:
            try:
                await hosts.reconcile_hosts(limit=limit)
            except Exception:
                logger.exception("host reconcile failed")

        ids = await asyncio.to_thread(_push_targets, req)
        _queued.update(ids)
        if ids:
            logger.info("pushing changes to %d server(s)", len(ids))
        results = await _reconcile_many(ids, limit=limit, wait=True, prune_once=req.prune_once)

        if req.hosts:
            await _reconcile_balancers_safely(limit)
        self.last_push = _utcnow()
        return results

    # ---- lifecycle -------------------------------------------------------------
    def _acquire_process_lock(self) -> bool:
        """Only one process may run the background jobs against a database.

        The locks above are in-process, so a second worker (uvicorn --workers,
        or two containers on one volume) would run its own passes over the same
        servers and apply every diff twice. The OS drops the lock when the
        process dies, so a crash never leaves it stale.
        """
        path = _lock_path()
        if path is None:
            return True
        try:
            import fcntl
        except ImportError:  # pragma: no cover - not POSIX
            return True
        try:
            fh = open(path, "a+")
        except OSError as exc:
            logger.warning("could not open sync lock %s (%s); continuing without it", path, exc)
            return True
        try:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            fh.close()
            return False
        self._lock_fh = fh
        return True

    def _release_process_lock(self) -> None:
        fh, self._lock_fh = self._lock_fh, None
        if fh is not None:
            try:
                fh.close()  # closing drops the flock
            except OSError:
                pass

    def start(self) -> None:
        if self._task is not None and not self._task.done():
            return
        if not self._acquire_process_lock():
            self.state = "standby"
            logger.error(
                "Another AdGuard Admin process is already syncing this database (%s is locked). "
                "This one serves the UI and API only, and its changes reach servers on the other "
                "process's next drift check. Run one worker per database.", _lock_path(),
            )
            return
        self._loop = asyncio.get_running_loop()
        # Fresh events: an asyncio.Event binds to the loop it is first used on.
        self._stop = asyncio.Event()
        self._cycle_wake = asyncio.Event()
        self._push_wake = asyncio.Event()
        self._pending = PushRequest()
        self._task = asyncio.create_task(self._cycle_body())
        self._push_task = asyncio.create_task(self._push_body())
        self.state = "running"

    async def stop(self) -> None:
        self._stop.set()
        self._push_wake.set()
        self._cycle_wake.set()
        self._loop = None
        tasks = [t for t in (self._task, self._push_task) if t]
        try:
            if tasks:
                # Don't let shutdown block for a whole cycle over slow servers.
                done, pending = await asyncio.wait(tasks, timeout=self.SHUTDOWN_GRACE_SECONDS)
                if pending:
                    logger.warning(
                        "sync did not finish within %ss; cancelling",
                        self.SHUTDOWN_GRACE_SECONDS,
                    )
                    for task in pending:
                        task.cancel()
                    for task in pending:
                        try:
                            await task
                        except (asyncio.CancelledError, Exception):  # noqa: B014 - shutdown path
                            pass
        finally:
            self._task = None
            self._push_task = None
            self._release_process_lock()
            self.state = "stopped"


sync_manager = SyncManager()
