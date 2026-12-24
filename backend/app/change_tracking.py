"""Queue a push whenever a commit changes what servers should look like.

Hooked into every SQLAlchemy session rather than called from each router, so
no write path can forget it: the web UI, the Home Assistant compatibility API,
imports and provisioning all reach servers the same way, straight after their
transaction commits and without waiting for the push.

Only changes to *desired state* count. The sync engine writes Server rows all
the time (status, version, metrics); those columns are ignored here, and the
engine's own sessions are marked NO_PUSH, so a pass can never trigger itself.
"""
from __future__ import annotations

import logging

from sqlalchemy import event, inspect
from sqlalchemy.orm import Session

from .models import (
    Agent,
    BlockedService,
    ConfigScope,
    DNSRecord,
    FilterList,
    ForwardZone,
    RecordScope,
    Server,
    Upstream,
    Zone,
)
from .sync import NO_PUSH, PushRequest, sync_manager

logger = logging.getLogger("adguard_admin.change_tracking")

_INFO_KEY = "adguard_admin.pending_push"

# Server columns that change what a server should be sent, or how to reach it.
_SERVER_CONFIG = (
    "url", "username", "password_enc", "tls_cert", "zone_id", "enabled",
    "prune", "manage_upstreams", "manage_filtering", "dns_port", "expose_web_ui",
)
# ...of which these also affect hosts/balancers or the server-hostname records.
_SERVER_HOSTS = ("zone_id", "enabled", "dns_port", "expose_web_ui")
_SERVER_HOSTNAMES = ("url",)

_SCOPED = (Upstream, ForwardZone, FilterList, BlockedService)


def _values(obj, attr: str) -> list:
    """Current and previous value(s) of an attribute, as far as history knows."""
    state = inspect(obj)
    hist = state.attrs[attr].history
    values = list(hist.added) + list(hist.unchanged) + list(hist.deleted)
    if not values:
        values = [getattr(obj, attr, None)]
    return values


def _changed(obj, attrs: tuple[str, ...]) -> bool:
    state = inspect(obj)
    return any(state.attrs[a].history.has_changes() for a in attrs)


def _zone_ids(values: list) -> set[int]:
    out: set[int] = set()
    for v in values:
        for zid in v or []:
            if isinstance(zid, int):
                out.add(zid)
    return out


def _record_targets(obj: DNSRecord, req: PushRequest) -> None:
    # Old and new scope both count: a record moved from global to one zone must
    # still be taken off every other server.
    if all(s == RecordScope.zone for s in _values(obj, "scope")):
        req.zone_ids |= _zone_ids(_values(obj, "zone_ids"))
    else:
        req.all_servers = True


def _scoped_targets(obj, req: PushRequest) -> None:
    scopes = _values(obj, "scope")
    if ConfigScope.global_ in scopes:
        req.all_servers = True
        return
    if ConfigScope.zone in scopes:
        req.zone_ids |= _zone_ids(_values(obj, "zone_ids"))
    if ConfigScope.server in scopes:
        req.server_ids |= {v for v in _values(obj, "server_id") if isinstance(v, int)}
    if not (req.zone_ids or req.server_ids):
        req.all_servers = True  # unknown scope: be safe, re-check everyone


def _collect(session: Session) -> PushRequest:
    req = PushRequest()
    new, dirty, deleted = session.new, session.dirty, session.deleted
    for obj in [*new, *dirty, *deleted]:
        is_new_or_gone = obj in new or obj in deleted
        if isinstance(obj, DNSRecord):
            if is_new_or_gone or session.is_modified(obj):
                _record_targets(obj, req)
        elif isinstance(obj, _SCOPED):
            if is_new_or_gone or session.is_modified(obj):
                _scoped_targets(obj, req)
        elif isinstance(obj, Server):
            if obj in deleted:
                # Its auto hostname record goes; balancers lose a backend.
                req.hostnames = True
                req.hosts = True
                continue
            if obj in new or _changed(obj, _SERVER_CONFIG):
                if obj.id is not None:
                    req.server_ids.add(obj.id)
                # The user just edited it: try it even if it was offline.
                req.include_offline = True
                if obj in new or _changed(obj, _SERVER_HOSTNAMES):
                    req.hostnames = True
                if obj in new or _changed(obj, _SERVER_HOSTS):
                    req.hosts = True
        elif isinstance(obj, Zone):
            if is_new_or_gone or session.is_modified(obj):
                # VIP / VRRP settings live on the hosts and balancers.
                req.hosts = True
        elif isinstance(obj, Agent) and obj in dirty and _changed(obj, ("address6",)):
            # The host's IPv6 address is in its own and its peers' VRRP config.
            req.hosts = True
    return req


@event.listens_for(Session, "after_flush")
def _after_flush(session: Session, _flush_context) -> None:
    # after_flush still sees the pre-flush new/dirty/deleted sets and attribute
    # history, and new rows already have their primary keys.
    if session.info.get(NO_PUSH):
        return
    try:
        req = _collect(session)
    except Exception:  # never let bookkeeping break a user's save
        logger.exception("could not work out which servers a change affects; pushing to all")
        req = PushRequest(all_servers=True)
    if req.empty():
        return
    pending = session.info.get(_INFO_KEY)
    if pending is None:
        session.info[_INFO_KEY] = req
    else:
        pending.merge(req)


@event.listens_for(Session, "after_commit")
def _after_commit(session: Session) -> None:
    req = session.info.pop(_INFO_KEY, None)
    session.info.pop(NO_PUSH, None)
    if req is None or req.empty():
        return
    if not sync_manager.request(req):
        logger.debug("no sync job in this process; change goes out on the next drift check")


@event.listens_for(Session, "after_rollback")
def _after_rollback(session: Session) -> None:
    session.info.pop(_INFO_KEY, None)
    session.info.pop(NO_PUSH, None)
