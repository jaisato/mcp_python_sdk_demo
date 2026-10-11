"""Watchlist: alta, consulta, activación, baja, ejecución inmediata e historial de alertas."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Path, Response, status

from depsentinel.entrypoints.http.deps import ContainerDep, PrincipalDep
from depsentinel.entrypoints.presenters import delivery_out, watch_out, watch_run_out
from depsentinel.entrypoints.schemas import (
    UUID_PATTERN,
    DeliveryOut,
    WatchListOut,
    WatchOut,
    WatchPatchInput,
    WatchRepositoryInput,
    WatchRunOut,
)

router = APIRouter(prefix="/api/v1/watches", tags=["vigilancias"])
WatchId = Annotated[str, Path(pattern=UUID_PATTERN)]


@router.post("", summary="Vigilar un repositorio", status_code=status.HTTP_201_CREATED, response_model=WatchOut)
async def create_watch(body: WatchRepositoryInput, principal: PrincipalDep, container: ContainerDep) -> WatchOut:
    watch = await container.watches.create(
        principal,
        body.repository,
        ref=body.ref,
        policy=body.policy,
        cron=body.cron,
        timezone=body.timezone,
        channels=[(c.type, c.url) for c in body.channels],
    )
    return watch_out(watch)


@router.get("", summary="Listar vigilancias", response_model=WatchListOut)
async def list_watches(principal: PrincipalDep, container: ContainerDep) -> WatchListOut:
    return WatchListOut(items=[watch_out(w) for w in await container.watches.list_watches(principal)])


@router.get("/{watch_id}", summary="Consultar una vigilancia", response_model=WatchOut)
async def get_watch(watch_id: WatchId, principal: PrincipalDep, container: ContainerDep) -> WatchOut:
    return watch_out(await container.watches.get(principal, watch_id))


@router.patch("/{watch_id}", summary="Activar o pausar una vigilancia", response_model=WatchOut)
async def patch_watch(
    watch_id: WatchId, body: WatchPatchInput, principal: PrincipalDep, container: ContainerDep
) -> WatchOut:
    return watch_out(await container.watches.set_enabled(principal, watch_id, body.enabled))


@router.delete("/{watch_id}", summary="Eliminar una vigilancia", status_code=status.HTTP_204_NO_CONTENT)
async def delete_watch(watch_id: WatchId, principal: PrincipalDep, container: ContainerDep) -> Response:
    await container.watches.delete(principal, watch_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/{watch_id}/run", summary="Ejecutar ahora (audita, compara y alerta si empeora)", response_model=WatchRunOut
)
async def run_watch(watch_id: WatchId, principal: PrincipalDep, container: ContainerDep) -> WatchRunOut:
    return watch_run_out(await container.watches.run_now(principal, watch_id))


@router.get("/{watch_id}/deliveries", summary="Historial de alertas enviadas", response_model=list[DeliveryOut])
async def list_deliveries(watch_id: WatchId, principal: PrincipalDep, container: ContainerDep) -> list[DeliveryOut]:
    return [delivery_out(d) for d in await container.watches.deliveries(principal, watch_id)]
