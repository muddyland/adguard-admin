"""Push-on-change, managed-state tracking and partial-failure handling.

The engine used to only ever *add* rewrites unless prune was on, so editing or
deleting a record here left the old rewrite on every server. One refused
change aborted the rest of a server's pass. And nothing reached a server until
the next 60 s cycle. These tests pin the replacements down.
"""
from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from app import sync as sync_mod
from app.adguard_client import AdGuardClient, AdGuardError, Rewrite
from app.config import Settings, settings, sync_setting_problems
from app.models import (
    BlockedService,
    ConfigScope,
    DNSRecord,
    FilterKind,
    FilterList,
    RecordScope,
    Server,
    SyncStatus,
    Upstream,
)
from app.sync import PushRequest, SyncManager, reconcile_server, sync_manager



class FakeAdGuard:
    """An in-memory AdGuard Home: state persists across passes, like a real box."""

    def __init__(self, *, rewrites=None, filters=None, blocked=None):
        self.rewrites: list[Rewrite] = list(rewrites or [])
        self.filters: list[dict] = list(filters or [])
        self.whitelist: list[dict] = []
        self.blocked: list[str] = list(blocked or [])
        self.dns: dict = {"upstream_dns": ["9.9.9.9"]}
        self.refuse: dict[str, AdGuardError] = {}   # domain/url/op -> error
        self.down: AdGuardError | None = None
        self.calls: list[str] = []
        self.passes = 0

    def client(self, *a, **k):
        return _Client(self)


class _Client:
    def __init__(self, box: FakeAdGuard):
        self.box = box

    def _maybe(self, key: str):
        if key in self.box.refuse:
            raise self.box.refuse[key]

    async def status(self):
        if self.box.down:
            raise self.box.down
        self.box.passes += 1
        return {"version": "v0.107.70", "running": True}

    async def version_check(self, recheck=False):
        return {"new_version": ""}

    async def list_rewrites(self):
        self._maybe("list_rewrites")
        return list(self.box.rewrites)

    async def add_rewrite(self, r):
        self.box.calls.append(f"add {r.domain} {r.answer}")
        self._maybe(r.domain)
        self.box.rewrites.append(r)

    async def delete_rewrite(self, r):
        self.box.calls.append(f"delete {r.domain} {r.answer}")
        self._maybe(r.domain)
        self.box.rewrites = [x for x in self.box.rewrites if x.key() != r.key()]

    async def dns_info(self):
        return dict(self.box.dns)

    async def set_dns_config(self, payload):
        self.box.calls.append("set_dns_config")
        self._maybe("set_dns_config")
        self.box.dns.update(payload)

    async def filtering_status(self):
        return {"enabled": True, "interval": 24,
                "filters": list(self.box.filters), "whitelist_filters": list(self.box.whitelist)}

    async def filtering_add_url(self, name, url, whitelist=False):
        self.box.calls.append(f"add_url {url}")
        self._maybe(url)
        (self.box.whitelist if whitelist else self.box.filters).append({"url": url, "name": name, "enabled": True})

    async def filtering_set_url(self, url, data, whitelist=False):
        pass

    async def filtering_remove_url(self, url, whitelist=False):
        self.box.calls.append(f"remove_url {url}")
        lst = self.box.whitelist if whitelist else self.box.filters
        lst[:] = [f for f in lst if f["url"] != url]

    async def filtering_config(self, enabled, interval):
        pass

    async def blocked_services_get(self):
        return {"ids": list(self.box.blocked), "schedule": None}

    async def blocked_services_update(self, ids, schedule=None):
        self.box.calls.append(f"blocked {','.join(ids)}")
        self.box.blocked = list(ids)

    async def aclose(self):
        pass


def _server(session, name="agh-1", url="http://10.0.0.2:3000", **kw) -> Server:
    s = Server(name=name, url=url, **kw)
    session.add(s)
    session.commit()
    session.refresh(s)
    return s


def _record(session, domain, answer="10.0.0.1", **kw) -> DNSRecord:
    r = DNSRecord(domain=domain, answer=answer, scope=kw.pop("scope", RecordScope.global_), enabled=True, **kw)
    session.add(r)
    session.commit()
    session.refresh(r)
    return r


async def _pass(session, server_id, **kw):
    session.expire_all()
    return await reconcile_server(session, session.get(Server, server_id), **kw)


@pytest.fixture
def box(monkeypatch):
    b = FakeAdGuard()
    monkeypatch.setattr(sync_mod, "AdGuardClient", b.client)
    return b


@pytest.fixture
def captured(monkeypatch):
    """Capture push requests instead of running them."""
    seen: list[PushRequest] = []
    monkeypatch.setattr(sync_manager, "request", lambda req: seen.append(req) or True)
    return seen


# --------------------------------------------------------------------------- #
# Managed state: our own changes are taken back, hand-made entries are not
# --------------------------------------------------------------------------- #
@pytest.mark.anyio
async def test_deleted_record_is_removed_from_server_without_prune(session, box):
    server = _server(session, prune=False)
    rec = _record(session, "nas.home.lan", "10.0.0.10")
    await _pass(session, server.id)
    assert [r.domain for r in box.rewrites] == ["nas.home.lan"]

    session.delete(session.get(DNSRecord, rec.id))
    session.commit()
    result = await _pass(session, server.id)

    assert box.rewrites == []
    assert result.deleted == ["nas.home.lan -> 10.0.0.10"]


@pytest.mark.anyio
async def test_edited_answer_replaces_old_rewrite_new_first(session, box):
    server = _server(session)
    rec = _record(session, "nas.home.lan", "10.0.0.10")
    await _pass(session, server.id)

    row = session.get(DNSRecord, rec.id)
    row.answer = "10.0.0.11"
    session.add(row)
    session.commit()
    box.calls.clear()
    await _pass(session, server.id)

    assert [(r.domain, r.answer) for r in box.rewrites] == [("nas.home.lan", "10.0.0.11")]
    # No moment without an answer: the new one goes in before the old one goes.
    assert box.calls == ["add nas.home.lan 10.0.0.11", "delete nas.home.lan 10.0.0.10"]


@pytest.mark.anyio
async def test_hand_made_rewrites_are_kept_and_reported(session, box):
    box.rewrites = [Rewrite("printer.lan", "10.0.0.50")]
    server = _server(session, prune=False)
    _record(session, "nas.home.lan")

    await _pass(session, server.id)
    assert {r.domain for r in box.rewrites} == {"printer.lan", "nas.home.lan"}

    session.expire_all()
    row = session.get(Server, server.id)
    assert row.in_sync is True, "a hand-made rewrite is not drift when prune is off"
    assert row.managed_state["unmanaged_rewrites"] == ["printer.lan -> 10.0.0.50"]


@pytest.mark.anyio
async def test_prune_once_removes_unmanaged_rewrites_only_this_pass(session, box):
    box.rewrites = [Rewrite("printer.lan", "10.0.0.50")]
    server = _server(session, prune=False)
    _record(session, "nas.home.lan")
    await _pass(session, server.id, prune_rewrites_once=True)

    assert [r.domain for r in box.rewrites] == ["nas.home.lan"]
    session.expire_all()
    assert session.get(Server, server.id).prune is False
    assert session.get(Server, server.id).managed_state["unmanaged_rewrites"] == []


@pytest.mark.anyio
async def test_server_moving_zone_loses_the_old_zones_records(session, box, zone):
    server = _server(session, zone_id=zone.id)
    _record(session, "cam.iot.lan", scope=RecordScope.zone, zone_ids=[zone.id])
    await _pass(session, server.id)
    assert [r.domain for r in box.rewrites] == ["cam.iot.lan"]

    row = session.get(Server, server.id)
    row.zone_id = None
    session.add(row)
    session.commit()
    await _pass(session, server.id)
    assert box.rewrites == []


@pytest.mark.anyio
async def test_dry_run_leaves_managed_state_alone(session, box):
    server = _server(session)
    _record(session, "nas.home.lan")
    await _pass(session, server.id, dry_run=True)
    session.expire_all()
    assert session.get(Server, server.id).managed_state is None
    assert box.rewrites == []


@pytest.mark.anyio
async def test_removed_filter_list_is_taken_back_but_hand_added_list_kept(session, box):
    box.filters = [{"url": "https://mine.example/list.txt", "name": "mine", "enabled": True}]
    server = _server(session, manage_filtering=True)
    fl = FilterList(name="ours", url="https://ours.example/list.txt", kind=FilterKind.blocklist,
                    scope=ConfigScope.global_, enabled=True)
    session.add(fl)
    session.commit()
    await _pass(session, server.id)
    assert {f["url"] for f in box.filters} == {"https://mine.example/list.txt", "https://ours.example/list.txt"}

    session.delete(session.get(FilterList, fl.id))
    session.commit()
    await _pass(session, server.id)
    assert {f["url"] for f in box.filters} == {"https://mine.example/list.txt"}


@pytest.mark.anyio
async def test_removed_blocked_service_is_unblocked_but_hand_blocked_kept(session, box):
    box.blocked = ["tiktok"]
    server = _server(session, manage_filtering=True)
    bs = BlockedService(service_id="facebook", scope=ConfigScope.global_, enabled=True)
    session.add(bs)
    session.commit()
    await _pass(session, server.id)
    assert sorted(box.blocked) == ["facebook", "tiktok"]

    session.delete(session.get(BlockedService, bs.id))
    session.commit()
    await _pass(session, server.id)
    assert box.blocked == ["tiktok"]


# --------------------------------------------------------------------------- #
# Partial failure: one refused change must not stop the rest
# --------------------------------------------------------------------------- #
@pytest.mark.anyio
async def test_one_refused_rewrite_does_not_block_the_others(session, box):
    server = _server(session, manage_upstreams=True)
    _record(session, "bad.lan")
    _record(session, "good.lan")
    session.add(Upstream(address="1.1.1.1", scope=ConfigScope.global_, enabled=True))
    session.commit()
    box.refuse["bad.lan"] = AdGuardError("POST /control/rewrite/add -> HTTP 400: invalid", status_code=400)

    result = await _pass(session, server.id)

    assert result.status == SyncStatus.online
    assert [r.domain for r in box.rewrites] == ["good.lan"]
    assert "set_dns_config" in box.calls, "upstreams still applied after a refused rewrite"
    session.expire_all()
    row = session.get(Server, server.id)
    assert row.status == SyncStatus.online
    assert row.in_sync is False
    assert "bad.lan" in row.last_error and "HTTP 400" in row.last_error
    assert result.errors and "bad.lan" in result.errors[0]


@pytest.mark.anyio
async def test_refused_upstreams_do_not_block_filtering(session, box):
    server = _server(session, manage_upstreams=True, manage_filtering=True)
    session.add(Upstream(address="not-an-upstream", scope=ConfigScope.global_, enabled=True))
    session.add(FilterList(name="ours", url="https://ours.example/l.txt", kind=FilterKind.blocklist,
                           scope=ConfigScope.global_, enabled=True))
    session.commit()
    box.refuse["set_dns_config"] = AdGuardError("POST /control/dns_config -> HTTP 400", status_code=400)

    await _pass(session, server.id)
    assert [f["url"] for f in box.filters] == ["https://ours.example/l.txt"]


@pytest.mark.anyio
async def test_success_after_a_change_reports_in_sync_immediately(session, box):
    """A push that applied everything leaves the server In sync, not Drift
    until the next drift check confirms it."""
    server = _server(session)
    _record(session, "nas.home.lan")
    await _pass(session, server.id)
    session.expire_all()
    assert session.get(Server, server.id).in_sync is True


@pytest.mark.anyio
async def test_transport_failure_marks_offline_and_keeps_managed_state(session, box):
    server = _server(session)
    _record(session, "nas.home.lan")
    await _pass(session, server.id)
    before = session.get(Server, server.id).managed_state

    box.down = AdGuardError("GET /control/status failed: timed out")
    await _pass(session, server.id)
    session.expire_all()
    row = session.get(Server, server.id)
    assert row.status == SyncStatus.offline
    assert row.managed_state == before


@pytest.mark.anyio
async def test_server_error_on_status_is_error_not_offline(session, box):
    server = _server(session)
    box.down = AdGuardError("GET /control/status -> HTTP 500", status_code=500)
    await _pass(session, server.id)
    session.expire_all()
    assert session.get(Server, server.id).status == SyncStatus.error


def test_error_detail_is_included_and_sanitised():
    def handler(request):
        if request.url.path.endswith("/add"):
            return httpx.Response(400, text="upstream \x1b[31mis invalid\n")
        if request.url.path.endswith("/delete"):
            return httpx.Response(502, text="<html><body>Bad gateway</body></html>")
        return httpx.Response(401, text="secret-ish detail")

    async def go():
        c = AdGuardClient("http://agh.test")
        c._client = httpx.AsyncClient(base_url="http://agh.test", transport=httpx.MockTransport(handler))
        msgs = []
        for call in (c.add_rewrite(Rewrite("a", "1")), c.delete_rewrite(Rewrite("a", "1")), c.status()):
            try:
                await call
            except AdGuardError as exc:
                msgs.append(str(exc))
        await c.aclose()
        return msgs

    add, delete, status = asyncio.run(go())
    assert add == "POST /control/rewrite/add -> HTTP 400: upstream [31mis invalid"
    assert "\x1b" not in add
    assert delete == "POST /control/rewrite/delete -> HTTP 502"
    assert status == "GET /control/status -> HTTP 401"


# --------------------------------------------------------------------------- #
# Which commits queue a push, and for whom
# --------------------------------------------------------------------------- #
def test_global_record_change_targets_every_server(session, captured):
    _record(session, "nas.home.lan")
    assert len(captured) == 1 and captured[0].all_servers


def test_zone_record_targets_its_zones_old_and_new(session, captured, zone):
    rec = _record(session, "cam.iot.lan", scope=RecordScope.zone, zone_ids=[zone.id])
    assert captured[-1].zone_ids == {zone.id} and not captured[-1].all_servers

    row = session.get(DNSRecord, rec.id)
    row.zone_ids = [zone.id + 100]
    session.add(row)
    session.commit()
    assert captured[-1].zone_ids == {zone.id, zone.id + 100}


def test_server_scoped_setting_targets_that_server(session, captured):
    server = _server(session)
    captured.clear()
    session.add(Upstream(address="1.1.1.1", scope=ConfigScope.server, server_id=server.id, enabled=True))
    session.commit()
    assert captured[-1].server_ids == {server.id} and not captured[-1].all_servers


def test_server_edit_targets_it_even_if_offline(session, captured):
    server = _server(session)
    captured.clear()
    row = session.get(Server, server.id)
    row.prune = True
    session.add(row)
    session.commit()
    assert captured[-1].server_ids == {server.id}
    assert captured[-1].include_offline


def test_engine_bookkeeping_does_not_queue_a_push(session, captured):
    """The engine and collectors write Server rows every pass; none of that may
    trigger another pass, or the app would push to itself forever."""
    server = _server(session)
    captured.clear()
    row = session.get(Server, server.id)
    row.status = SyncStatus.online
    row.in_sync = True
    row.version = "v0.107.70"
    row.stats_snapshot = {"x": 1}
    row.agent_state = {"state": "ready"}
    session.add(row)
    session.commit()
    assert captured == []

    sync_mod.apply_updates(session, server.id, sync_mod.ServerUpdates(status=SyncStatus.online, in_sync=True))
    assert captured == []


def test_hostname_records_written_by_the_engine_queue_nothing(session, captured, monkeypatch):
    """The push that refreshes hostname records pushes them itself; its own
    commit must not queue a second, identical push."""
    _server(session, url="http://agh-1.home.lan:3000")
    captured.clear()
    monkeypatch.setattr(sync_mod, "_resolve", lambda host: "10.0.0.2")
    assert sync_mod.reconcile_hostname_records() is True
    assert captured == []
    assert sync_mod.reconcile_hostname_records() is False


def test_a_rolled_back_change_queues_nothing(session, captured):
    session.add(DNSRecord(domain="x.lan", answer="1.1.1.1", scope=RecordScope.global_))
    session.flush()
    session.rollback()
    session.commit()
    assert captured == []


# --------------------------------------------------------------------------- #
# The push worker
# --------------------------------------------------------------------------- #
@pytest.fixture
async def running_manager(monkeypatch):
    monkeypatch.setattr(settings, "sync_push_delay_seconds", 0.05)
    # Keep the drift check out of the way: one pass at start, then an hour.
    monkeypatch.setattr(settings, "sync_interval_seconds", 3600)
    sync_manager.start()
    # Let the start-up drift check run against the empty database.
    for _ in range(50):
        if not sync_manager.cycle_in_progress and sync_manager.last_run:
            break
        await asyncio.sleep(0.02)
    yield sync_manager
    await sync_manager.stop()
    sync_mod.forget_activity()


async def _until(pred, timeout=3.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while loop.time() < end:
        if pred():
            return True
        await asyncio.sleep(0.02)
    return False


@pytest.mark.anyio
async def test_saving_a_record_pushes_it_without_waiting_for_the_interval(session, box, running_manager):
    _server(session)
    _record(session, "nas.home.lan")
    assert await _until(lambda: [r.domain for r in box.rewrites] == ["nas.home.lan"])


@pytest.mark.anyio
async def test_a_burst_of_edits_is_one_push(session, box, running_manager):
    _server(session)
    passes_before = box.passes
    for i in range(5):
        _record(session, f"host{i}.lan")
    assert await _until(lambda: len(box.rewrites) == 5)
    await asyncio.sleep(0.2)
    assert box.passes - passes_before == 1


@pytest.mark.anyio
async def test_change_during_a_running_pass_is_pushed_after_it(session, box, running_manager):
    server = _server(session)
    await _until(lambda: not sync_manager.snapshot()["push_pending"])
    lock = sync_mod.lock_for(server.id)
    await lock.acquire()  # stands in for a pass that took its snapshot already
    try:
        _record(session, "late.lan")
        await asyncio.sleep(0.3)
        assert box.rewrites == [], "applied while another pass held the server"
        assert server.id in sync_manager.snapshot()["queued"] + sync_manager.snapshot()["running"] \
            or sync_manager.snapshot()["push_pending"]
    finally:
        lock.release()
    assert await _until(lambda: [r.domain for r in box.rewrites] == ["late.lan"])


@pytest.mark.anyio
async def test_push_skips_offline_and_cooling_servers(session, box):
    off = _server(session, "off", status=SyncStatus.offline)
    cool = _server(session, "cool", url="http://10.0.0.3:3000",
                   cooldown_until=datetime.now(timezone.utc) + timedelta(minutes=5))
    ok = _server(session, "ok", url="http://10.0.0.4:3000")

    assert sync_mod._push_targets(PushRequest(all_servers=True)) == [ok.id]
    assert sync_mod._push_targets(PushRequest(all_servers=True, include_offline=True)) == [off.id, ok.id]
    assert sync_mod._push_targets(PushRequest(all_servers=True, force=True)) == [off.id, cool.id, ok.id]


@pytest.mark.anyio
async def test_status_reports_settings_and_per_server_results(session, box, running_manager):
    server = _server(session)
    _record(session, "nas.home.lan")
    assert await _until(lambda: str(server.id) in sync_manager.snapshot()["servers"])
    snap = sync_manager.snapshot()
    assert snap["state"] == "running"
    assert snap["servers"][str(server.id)]["added"] == ["nas.home.lan -> 10.0.0.1"]
    assert snap["settings"]["push_delay_seconds"] == 0.05


@pytest.mark.anyio
async def test_second_process_goes_to_standby(running_manager):
    other = SyncManager()
    other.start()
    try:
        assert other.state == "standby"
        assert other.request(PushRequest(all_servers=True)) is False
    finally:
        await other.stop()


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #
def test_sync_now_answers_at_once_with_202(client, editor_headers, monkeypatch):
    calls = []
    monkeypatch.setattr(sync_manager, "request_full", lambda force=False: calls.append(force) or True)
    resp = client.post("/api/sync/run", headers=editor_headers)
    assert resp.status_code == 202 and resp.json()["queued"] is True
    assert calls == [True]


def test_sync_now_without_a_running_job_says_so(client, editor_headers):
    resp = client.post("/api/sync/run", headers=editor_headers)
    assert resp.status_code == 503
    assert "drift check" in resp.json()["detail"]


def test_remove_unmanaged_queues_a_one_off_prune(client, session, editor_headers, captured):
    server = _server(session, managed_state={"unmanaged_rewrites": ["printer.lan -> 10.0.0.50"]})
    captured.clear()
    resp = client.post(f"/api/sync/run/{server.id}/remove-unmanaged", headers=editor_headers)
    assert resp.status_code == 202
    assert resp.json()["unmanaged_rewrites"] == 1
    assert captured[-1].prune_once == {server.id}
    session.expire_all()
    assert session.get(Server, server.id).prune is False


def test_remove_unmanaged_needs_editor(client, session, viewer_headers):
    server = _server(session)
    assert client.post(f"/api/sync/run/{server.id}/remove-unmanaged", headers=viewer_headers).status_code == 403


def test_server_read_lists_unmanaged_and_hides_state(client, session, viewer_headers):
    _server(session, managed_state={"rewrites": [["nas.lan", "1.1.1.1"]],
                                    "unmanaged_rewrites": ["printer.lan -> 10.0.0.50"]})
    row = client.get("/api/servers", headers=viewer_headers).json()[0]
    assert row["unmanaged_rewrites"] == ["printer.lan -> 10.0.0.50"]
    assert "managed_state" not in row


def test_new_server_defaults_to_default_prune(client, editor_headers, monkeypatch):
    monkeypatch.setattr(settings, "default_prune", True)
    resp = client.post("/api/servers", headers=editor_headers,
                       json={"name": "agh-new", "url": "http://10.0.0.9:3000"})
    assert resp.status_code == 201 and resp.json()["prune"] is True
    resp = client.post("/api/servers", headers=editor_headers,
                       json={"name": "agh-new2", "url": "http://10.0.0.8:3000", "prune": False})
    assert resp.json()["prune"] is False


def test_repointing_a_server_forgets_what_was_on_the_old_box(client, session, editor_headers):
    server = _server(session, managed_state={"rewrites": [["nas.lan", "1.1.1.1"]]})
    resp = client.patch(f"/api/servers/{server.id}", headers=editor_headers,
                        json={"url": "http://10.0.0.99:3000"})
    assert resp.status_code == 200
    session.expire_all()
    assert session.get(Server, server.id).managed_state is None


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("overrides, needle", [
    ({"sync_interval_seconds": 2}, "SYNC_INTERVAL_SECONDS"),
    ({"sync_push_delay_seconds": -1}, "SYNC_PUSH_DELAY_SECONDS"),
    ({"sync_max_concurrency": 0}, "SYNC_MAX_CONCURRENCY"),
    ({"adguard_timeout_seconds": 0}, "ADGUARD_TIMEOUT_SECONDS"),
    ({"sync_interval_seconds": 15, "adguard_timeout_seconds": 20}, "shorter than"),
])
def test_bad_sync_settings_are_refused(overrides, needle):
    s = Settings(**{"secret_key": "x" * 40, **overrides})
    problems = sync_setting_problems(s)
    assert problems and needle in problems[0]


def test_default_sync_settings_are_valid():
    assert sync_setting_problems(Settings()) == []
