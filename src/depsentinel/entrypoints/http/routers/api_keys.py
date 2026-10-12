"""API keys (scope ``admin``)."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Path, status

from depsentinel.entrypoints.http.deps import ContainerDep, PrincipalDep
from depsentinel.entrypoints.presenters import api_key_out
from depsentinel.entrypoints.schemas import UUID_PATTERN, ApiKeyCreatedOut, ApiKeyCreateInput, ApiKeyOut

router = APIRouter(prefix="/api/v1/api-keys", tags=["api keys"])


@router.post("", summary="Crear una API key (el secreto solo se muestra ahora)", status_code=status.HTTP_201_CREATED,
             response_model=ApiKeyCreatedOut)  # fmt: skip
async def create_key(body: ApiKeyCreateInput, principal: PrincipalDep, container: ContainerDep) -> ApiKeyCreatedOut:
    key, token = await container.api_keys.create(principal, body.name, body.scopes, body.expires_at)
    return ApiKeyCreatedOut(**api_key_out(key).model_dump(), token=token)


@router.get("", summary="Listar API keys", response_model=list[ApiKeyOut])
async def list_keys(principal: PrincipalDep, container: ContainerDep) -> list[ApiKeyOut]:
    return [api_key_out(k) for k in await container.api_keys.list_keys(principal)]


@router.delete("/{key_id}", summary="Revocar una API key", response_model=ApiKeyOut)
async def revoke_key(
    key_id: Annotated[str, Path(pattern=UUID_PATTERN)], principal: PrincipalDep, container: ContainerDep
) -> ApiKeyOut:
    return api_key_out(await container.api_keys.revoke(principal, key_id))
