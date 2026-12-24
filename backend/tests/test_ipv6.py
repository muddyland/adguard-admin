"""Dual-stack zones: an IPv6 VIP alongside the IPv4 one."""
from __future__ import annotations

import pytest
from sqlmodel import select

from app import hosts, telemetry
from app.models import Agent, LbMode, LoadBalancer, SyncStatus, Zone
from app.validators import ValidationError, validate_ipv6_address, validate_vip
from tests.test_hosts import fake_agent, make_agent, make_lb, make_server  # noqa: F401  (fixture)


def dual_zone(session, zone, *, vip6="fd00::53/64"):
    zone.vip = "10.0.0.53/24"
    zone.vip6 = vip6
    session.add(zone)
    session.commit()
    hosts.ensure_zone_vrrp(session, zone)
    session.refresh(zone)
    return zone


def with_ipv6(session, agent: Agent, *addrs: str) -> Agent:
    agent.info = {"ipv6_addresses": [{"address": a, "prefix_len": 64, "interface": "eth0"} for a in addrs]}
    session.add(agent)
    session.commit()
    session.refresh(agent)
    return agent


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #
def test_vip_families_are_pinned():
    assert validate_vip("10.0.0.53/24", version=4) == "10.0.0.53/24"
    assert validate_vip("FD00:0::53/64", field="vip6", version=6) == "fd00::53/64"
    for value, version in (("fd00::53/64", 4), ("10.0.0.53/24", 6), ("fe80::53/64", 6), ("fd00::53", 6)):
        with pytest.raises(ValidationError):
            validate_vip(value, version=version)
    assert validate_ipv6_address(" fd00:0::11 ") == "fd00::11"
    assert validate_ipv6_address("") is None
    for bad in ("10.0.0.11", "fe80::1", "::1", "fd00::/64", "host"):
        with pytest.raises(ValidationError):
            validate_ipv6_address(bad)


def test_zone_api_ipv6_vip(client, editor_headers, session, zone):
    url = f"/api/zones/{zone.id}"
    # The IPv6 VIP rides alongside an IPv4 one.
    r = client.patch(url, json={"vip6": "fd00::53/64"}, headers=editor_headers)
    assert r.status_code == 400 and "IPv4 VIP first" in r.json()["detail"]
    assert client.patch(url, json={"vip": "fd00::53/64"}, headers=editor_headers).status_code == 422
    assert client.patch(url, json={"vip": "10.0.0.53/24", "vip6": "10.0.0.54/24"}, headers=editor_headers).status_code == 422
    r = client.patch(url, json={"vip": "10.0.0.53/24", "vip6": "fd00::53/64"}, headers=editor_headers)
    assert r.status_code == 200
    body = r.json()
    assert body["vip6"] == "fd00::53/64"
    # The IPv6 router id defaults to the IPv4 one (router ids are per family).
    assert body["vrrp_router_id6"] == body["vrrp_router_id"]
    r = client.patch(url, json={"vrrp_router_id6": 77}, headers=editor_headers)
    assert r.status_code == 200 and r.json()["vrrp_router_id6"] == 77 and r.json()["vrrp_router_id"] != 77
    # Dropping the IPv4 VIP while the IPv6 one is set is refused; both together work.
    assert client.patch(url, json={"vip": None}, headers=editor_headers).status_code == 400
    r = client.patch(url, json={"vip": None, "vip6": None}, headers=editor_headers)
    assert r.status_code == 200 and r.json()["vip"] is None and r.json()["vip6"] is None


def test_zone_create_with_ipv6_vip(client, editor_headers):
    r = client.post("/api/zones", json={"name": "Dual", "vip": "10.1.0.53/24", "vip6": "fd01::53/64",
                                        "vrrp_router_id": 20, "vrrp_router_id6": 21}, headers=editor_headers)
    assert r.status_code == 201, r.text
    assert (r.json()["vrrp_router_id"], r.json()["vrrp_router_id6"]) == (20, 21)
    r = client.post("/api/zones", json={"name": "Only6", "vip6": "fd02::53/64"}, headers=editor_headers)
    assert r.status_code == 400


# --------------------------------------------------------------------------- #
# Picking each host's IPv6 address
# --------------------------------------------------------------------------- #
def test_agent_ipv6_selection(session, zone):
    dual_zone(session, zone)
    a = make_agent(session, "host-a", "10.0.0.11", zone)
    assert hosts.agent_ipv6(a, zone) is None  # an old agent reports nothing
    # Lowest address inside the VIP's prefix; the VIP itself (held by the
    # owner) and addresses in other prefixes are not candidates.
    with_ipv6(session, a, "2001:db8::11", "fd00::53", "fd00::99", "fd00::11")
    assert hosts.agent_ipv6(a, zone) == "fd00::11"
    with_ipv6(session, a, "2001:db8::11")
    assert hosts.agent_ipv6(a, zone) is None
    # The Hosts page override wins.
    a.address6 = "fd00::77"
    assert hosts.agent_ipv6(a, zone) == "fd00::77"
    # A host enrolled over IPv6 uses that address.
    b = make_agent(session, "host-b", "fd00::12", zone)
    assert hosts.agent_ipv6(b, zone) == "fd00::12"
    # Junk in the info blob is ignored.
    a.address6 = None
    a.info = {"ipv6_addresses": [None, {"address": "nope"}, {"address": "fe80::1"}, "x"]}
    assert hosts.reported_ipv6(a) == []


# --------------------------------------------------------------------------- #
# Spec builders
# --------------------------------------------------------------------------- #
def test_specs_without_ipv6_vip_are_unchanged(session, zone):
    """A zone without an IPv6 VIP must hash exactly as before the feature."""
    zone.vip = "10.0.0.53/24"
    session.add(zone)
    session.commit()
    hosts.ensure_zone_vrrp(session, zone)
    a = with_ipv6(session, make_agent(session, "host-a", "10.0.0.11", zone), "fd00::11")
    make_server(session, "dns-a", zone, a)
    lb = make_lb(session, "lb-a", zone, a, mode=LbMode.ipvs)
    backends = hosts.desired_backends(session, lb)
    ka = hosts.keepalived_spec(lb, zone, a, [], backends, src6="fd00::11")
    assert "v6" not in ka and "vip6" not in ka["ipvs"] and "address6" not in ka["ipvs"]["backends"][0]
    assert hosts.ipvs_backend_spec(zone, enabled=True) == {"enabled": True, "vip": "10.0.0.53"}
    assert hosts.dnsdist_listen(lb, zone) == ["0.0.0.0:53"]


def test_dnsdist_mode_dual_stack_plan(session, zone):
    dual_zone(session, zone)
    a = with_ipv6(session, make_agent(session, "host-a", "10.0.0.11", zone), "fd00::11")
    b = with_ipv6(session, make_agent(session, "host-b", "10.0.0.12", zone), "fd00::12")
    c = make_agent(session, "host-c", "10.0.0.13", zone)  # old agent, no IPv6 reported
    make_server(session, "dns-a", zone, a)
    lb = make_lb(session, "lb-a", zone, a, vrrp_priority=150)
    make_lb(session, "lb-b", zone, b)
    make_lb(session, "lb-c", zone, c)
    plan = hosts._lb_plan(session, lb.id)
    assert plan.problem is None
    ka = plan.keepalived
    assert ka["peers"] == ["10.0.0.12", "10.0.0.13"]
    assert ka["v6"] == {
        "vip": "fd00::53/64", "router_id": zone.vrrp_router_id6,
        # host-c has no IPv6 address yet: left out here, reported on its own balancer.
        "peers": ["fd00::12"], "src_ip": "fd00::11", "check_dns": "[::1]:53",
    }
    # dnsdist must also answer on IPv6 for the VIP.
    assert plan.dnsdist["listen"] == ["0.0.0.0:53", "[::]:53"]
    lb.listen_addresses = ["0.0.0.0:53", "[fd00::11]:53"]
    session.add(lb)
    session.commit()
    assert hosts._lb_plan(session, lb.id).dnsdist["listen"] == ["0.0.0.0:53", "[fd00::11]:53"]

    lb_c = session.exec(select(LoadBalancer).where(LoadBalancer.name == "lb-c")).one()
    plan_c = hosts._lb_plan(session, lb_c.id)
    assert "v6" not in plan_c.keepalived and "IPv6 VIP fd00::53/64" in plan_c.problem


def test_ipvs_mode_dual_stack_plan(session, zone):
    dual_zone(session, zone)
    a = with_ipv6(session, make_agent(session, "host-a", "10.0.0.11", zone), "fd00::11")
    b = with_ipv6(session, make_agent(session, "host-b", "10.0.0.12", zone), "fd00::12")
    c = make_agent(session, "host-c", "10.0.0.13", zone)
    make_server(session, "dns-a", zone, a)
    make_server(session, "dns-b", zone, b)
    make_server(session, "dns-c", zone, c)
    make_server(session, "dns-url", zone, url="http://10.0.0.20:3000")
    lb = make_lb(session, "lb-a", zone, a, mode=LbMode.ipvs)
    make_lb(session, "lb-b", zone, b, mode=LbMode.ipvs)
    ka = hosts._lb_plan(session, lb.id).keepalived
    assert ka["v6"]["check_dns"] == "" and ka["v6"]["peers"] == ["fd00::12"]
    assert ka["ipvs"]["vip"] == "10.0.0.53" and ka["ipvs"]["vip6"] == "fd00::53"
    rows = {r["name"].split("-")[1]: r for r in ka["ipvs"]["backends"]}
    assert rows["a"]["address6"] == "fd00::11" and rows["b"]["address6"] == "fd00::12"
    # No IPv6 address known (old agent / added by URL): IPv4 VIP only.
    assert "address6" not in rows["c"] and "address6" not in rows["url"]
    # Every backend host gets the IPv6 VIP on loopback too.
    assert hosts.ipvs_backend_spec(zone, enabled=True) == {"enabled": True, "vip": "10.0.0.53", "vip6": "fd00::53"}


@pytest.mark.anyio
async def test_reconcile_reports_missing_ipv6_address_but_keeps_ipv4(session, zone, fake_agent):  # noqa: F811
    dual_zone(session, zone)
    a = make_agent(session, "host-a", "10.0.0.11", zone)
    make_server(session, "dns-a", zone, a)
    lb = make_lb(session, "lb-a", zone, a)
    fake_agent.roles["dnsdist"] = {"state": "ready", "backends": []}
    fake_agent.roles["keepalived"] = {"state": "ready", "vip_owner": True}
    outcome = await hosts.reconcile_load_balancer(lb.id)
    ka = dict(fake_agent.puts)["keepalived"]
    assert ka["vip"] == "10.0.0.53/24" and "v6" not in ka
    assert outcome.status == SyncStatus.error and "Hosts page" in outcome.error

    # Setting the address on the host fixes it on the next pass.
    a.address6 = "fd00::11"
    session.add(a)
    session.commit()
    fake_agent.puts.clear()
    outcome = await hosts.reconcile_load_balancer(lb.id)
    assert dict(fake_agent.puts)["keepalived"]["v6"]["src_ip"] == "fd00::11"
    assert outcome.status == SyncStatus.online and outcome.error is None


# --------------------------------------------------------------------------- #
# API surfaces
# --------------------------------------------------------------------------- #
def test_agent_api_ipv6_fields(client, editor_headers, session, zone):
    dual_zone(session, zone)
    a = with_ipv6(session, make_agent(session, "host-a", "10.0.0.11", zone), "2001:db8::11", "fd00::11")
    r = client.get(f"/api/agents/{a.id}", headers=editor_headers).json()
    assert r["ipv6_addresses"] == ["2001:db8::11", "fd00::11"] and r["ipv6_address"] == "fd00::11"
    assert r["address6"] is None
    assert client.patch(f"/api/agents/{a.id}", json={"address6": "10.0.0.11"}, headers=editor_headers).status_code == 422
    r = client.patch(f"/api/agents/{a.id}", json={"address6": "FD00::77"}, headers=editor_headers)
    assert r.status_code == 200 and r.json()["address6"] == "fd00::77" and r.json()["ipv6_address"] == "fd00::77"
    r = client.patch(f"/api/agents/{a.id}", json={"address6": ""}, headers=editor_headers)
    assert r.json()["address6"] is None and r.json()["ipv6_address"] == "fd00::11"


def test_balancer_read_shows_ipv6(client, viewer_headers, session, zone):
    dual_zone(session, zone)
    a = with_ipv6(session, make_agent(session, "host-a", "10.0.0.11", zone), "fd00::11")
    s = make_server(session, "dns-a", zone, a)
    lb = make_lb(session, "lb-a", zone, a, mode=LbMode.ipvs)
    lb.keepalived_state = {"state": "ready", "vip_owner": True, "vip6_owner": False, "ipvs": {"backends": [
        {"name": f"dns-a-{s.id}", "address": "10.0.0.11", "address6": "fd00::11", "state": "up", "state6": "down",
         "in_pps": 3.0, "in_pkts": 10.0}]}}
    session.add(lb)
    session.commit()
    r = client.get(f"/api/load-balancers/{lb.id}", headers=viewer_headers).json()
    assert r["vip6"] == "fd00::53/64"
    be = r["backends"][0]
    assert be["address6"] == "fd00::11" and be["live"]["state"] == "up" and be["live"]["state6"] == "down"


def test_telemetry_ipv6_alerts(session, zone):
    dual_zone(session, zone)
    a = make_agent(session, "host-a", "10.0.0.11", zone)
    s = make_server(session, "dns-a", zone, a)
    lb = make_lb(session, "lb-a", zone, a, mode=LbMode.ipvs)
    lb.status, lb.in_sync = SyncStatus.online, True
    lb.keepalived_state = {"state": "ready", "vip_owner": True, "vip6_owner": False, "ipvs": {
        "present": True, "present6": True, "backends": [
            {"name": f"dns-a-{s.id}", "state": "up", "state6": "down", "drained": False}]}}
    session.add(lb)
    session.commit()
    text = [x["message"] for x in telemetry.attention(session, last_sync=None)]
    assert any("no balancer holds the IPv6 VIP fd00::53/64" in m for m in text), text
    assert any(f"dns-a-{s.id} (IPv6)" in m for m in text), text
    assert not any("no balancer holds the VIP 10.0.0.53/24" in m for m in text)
    v = telemetry.balancer_values(lb, prev=None, at=telemetry.now_utc())
    assert v["vip_owner"] == 1 and v["vip6_owner"] == 0


def test_editing_a_hosts_ipv6_address_reconciles_hosts(session, zone, monkeypatch):
    from app import change_tracking

    a = make_agent(session, "host-a", "10.0.0.11", zone)
    seen = []
    monkeypatch.setattr(change_tracking.sync_manager, "request", lambda req: seen.append(req))
    a.address6 = "fd00::11"
    session.add(a)
    session.commit()
    assert any(r.hosts for r in seen)
    seen.clear()
    a.hostname = "renamed"
    session.add(a)
    session.commit()
    assert not any(r.hosts for r in seen)


def test_zone_model_defaults(session):
    z = Zone(name="z6", slug="z6")
    assert z.vip6 is None and z.vrrp_router_id6 is None
