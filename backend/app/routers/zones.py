import re

from fastapi import APIRouter, HTTPException, status
from sqlmodel import func, select

from ..deps import CurrentUser, RequireEditor, SessionDep
from ..hosts import ensure_zone_vrrp
from ..models import DNSRecord, ForwardZone, LoadBalancer, Server, Upstream, Zone
from ..schemas import ZoneCreate, ZoneRead, ZoneUpdate

router = APIRouter(prefix="/api/zones", tags=["zones"])


def slugify(value: str) -> str:
    value = re.sub(r"[^a-zA-Z0-9]+", "-", value.strip().lower())
    return re.sub(r"-+", "-", value).strip("-") or "zone"


def _check_vips(vip: str | None, vip6: str | None) -> None:
    if vip6 and not vip:
        raise HTTPException(
            status_code=400,
            detail="An IPv6 VIP is added alongside an IPv4 VIP; set the IPv4 VIP first",
        )


def _zone_member_count(session, model, zone_id: int) -> int:
    # zone_ids is a JSON list, so count membership in Python.
    return sum(1 for row in session.exec(select(model)).all() if zone_id in (row.zone_ids or []))


def _to_read(session, zone: Zone) -> ZoneRead:
    server_count = session.exec(
        select(func.count()).select_from(Server).where(Server.zone_id == zone.id)
    ).one()
    record_count = _zone_member_count(session, DNSRecord, zone.id)
    lb_count = session.exec(
        select(func.count()).select_from(LoadBalancer).where(LoadBalancer.zone_id == zone.id)
    ).one()
    return ZoneRead(
        id=zone.id, name=zone.name, slug=zone.slug, description=zone.description,
        vip=zone.vip, vrrp_router_id=zone.vrrp_router_id,
        vip6=zone.vip6, vrrp_router_id6=zone.vrrp_router_id6,
        created_at=zone.created_at, server_count=server_count, record_count=record_count,
        load_balancer_count=lb_count,
    )


@router.get("", response_model=list[ZoneRead])
def list_zones(_: CurrentUser, session: SessionDep):
    return [_to_read(session, z) for z in session.exec(select(Zone)).all()]


@router.post("", response_model=ZoneRead, status_code=status.HTTP_201_CREATED)
def create_zone(payload: ZoneCreate, _: RequireEditor, session: SessionDep):
    slug = slugify(payload.slug or payload.name)
    if session.exec(select(Zone).where((Zone.name == payload.name) | (Zone.slug == slug))).first():
        raise HTTPException(status_code=409, detail="Zone name or slug already exists")
    _check_vips(payload.vip, payload.vip6)
    zone = Zone(
        name=payload.name, slug=slug, description=payload.description,
        vip=payload.vip, vrrp_router_id=payload.vrrp_router_id,
        vip6=payload.vip6, vrrp_router_id6=payload.vrrp_router_id6,
    )
    session.add(zone)
    session.commit()
    session.refresh(zone)
    if zone.vip:
        ensure_zone_vrrp(session, zone)
    return _to_read(session, zone)


@router.patch("/{zone_id}", response_model=ZoneRead)
def update_zone(zone_id: int, payload: ZoneUpdate, _: RequireEditor, session: SessionDep):
    zone = session.get(Zone, zone_id)
    if not zone:
        raise HTTPException(status_code=404, detail="Zone not found")
    data = payload.model_dump(exclude_unset=True)
    if "slug" in data and data["slug"]:
        data["slug"] = slugify(data["slug"])
    _check_vips(data.get("vip", zone.vip), data.get("vip6", zone.vip6))
    for key, value in data.items():
        setattr(zone, key, value)
    session.add(zone)
    session.commit()
    session.refresh(zone)
    if zone.vip:
        # A VIP needs a router id and a VRRP password; generate them once so
        # every balancer in the zone renders the same instance.
        ensure_zone_vrrp(session, zone)
    return _to_read(session, zone)


@router.delete("/{zone_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_zone(zone_id: int, _: RequireEditor, session: SessionDep):
    zone = session.get(Zone, zone_id)
    if not zone:
        raise HTTPException(status_code=404, detail="Zone not found")
    if session.exec(select(Server).where(Server.zone_id == zone_id)).first():
        raise HTTPException(status_code=400, detail="Zone has servers; reassign or remove them first")
    if session.exec(select(LoadBalancer).where(LoadBalancer.zone_id == zone_id)).first():
        raise HTTPException(status_code=400, detail="Zone has load balancers; reassign or remove them first")
    # Require cleanup of any zone-scoped records / DNS settings referencing this zone.
    if _zone_member_count(session, DNSRecord, zone_id):
        raise HTTPException(status_code=400, detail="Zone has DNS records; remove them first")
    if _zone_member_count(session, Upstream, zone_id) or _zone_member_count(session, ForwardZone, zone_id):
        raise HTTPException(status_code=400, detail="Zone has DNS settings; remove them first")
    session.delete(zone)
    session.commit()
