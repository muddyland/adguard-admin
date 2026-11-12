"""Sync status and manual triggers.

Nothing here waits for a server. Saving anything already queues a push (see
app.change_tracking); these endpoints only queue extra work and report on it,
so the UI never hangs on an unreachable box.
"""
from fastapi import APIRouter, HTTPException, status
from fastapi.responses import JSONResponse

from ..deps import CurrentUser, RequireEditor, SessionDep
from ..models import Server
from ..schemas import SyncResultRead
from ..sync import PushRequest, sync_manager

router = APIRouter(prefix="/api/sync", tags=["sync"])


def _not_running() -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail=(
            "Background sync is not running in this process"
            + (" (another process owns it)" if sync_manager.state == "standby" else "")
            + "; changes are applied on the next drift check."
        ),
    )


def _results(results) -> JSONResponse:
    return JSONResponse(content=[SyncResultRead(**r.__dict__).model_dump(mode="json") for r in results])


def _queued(**extra) -> JSONResponse:
    return JSONResponse(status_code=status.HTTP_202_ACCEPTED, content={"queued": True, **extra})


@router.get("/status")
def sync_status(_: CurrentUser):
    """What the background jobs are doing: queued and running servers, the
    latest result per server, the last full drift check, and the settings."""
    return sync_manager.snapshot()


@router.post("/run")
async def run_sync(_: RequireEditor, dry_run: bool = False):
    """Start a full drift check of every server now (bypasses auth cooldowns).

    Returns 202 at once; follow progress on GET /api/sync/status. With
    dry_run=true nothing is changed and the would-be changes are returned
    (this one does wait for the servers, since the answer is the point).
    """
    if dry_run:
        results = await sync_manager.run_once(dry_run=True, force=True)
        return _results(results)
    if not sync_manager.request_full(force=True):
        raise _not_running()
    return _queued(scope="all")


@router.post("/run/{server_id}")
async def run_sync_server(server_id: int, _: RequireEditor, session: SessionDep, dry_run: bool = False):
    """Sync one server now, in the background (bypasses its auth cooldown)."""
    if session.get(Server, server_id) is None:
        raise HTTPException(status_code=404, detail="Server not found")
    session.close()
    if dry_run:
        results = await sync_manager.run_once(dry_run=True, only_server_id=server_id, force=True)
        return _results(results)
    req = PushRequest(server_ids={server_id}, hosts=True, include_offline=True, force=True)
    if not sync_manager.request(req):
        raise _not_running()
    return _queued(server_id=server_id)


@router.post("/run/{server_id}/remove-unmanaged", status_code=status.HTTP_202_ACCEPTED)
def remove_unmanaged(server_id: int, _: RequireEditor, session: SessionDep):
    """Remove, once, the rewrites on this server that AdGuard Admin doesn't manage.

    The same as one pass with prune on, for rewrites only: for cleaning up
    leftovers on a server adopted before the app tracked what it added, or
    entries made by hand on the box. The list is on the server row
    (unmanaged_rewrites).
    """
    server = session.get(Server, server_id)
    if server is None:
        raise HTTPException(status_code=404, detail="Server not found")
    count = len((server.managed_state or {}).get("unmanaged_rewrites") or [])
    if not sync_manager.request(PushRequest(prune_once={server_id}, include_offline=True, force=True)):
        raise _not_running()
    return _queued(server_id=server_id, unmanaged_rewrites=count)
