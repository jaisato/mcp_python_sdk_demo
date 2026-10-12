"""Políticas: listar, consultar (JSON o YAML), crear/reemplazar (JSON o YAML) y borrar."""

from __future__ import annotations

import json
from typing import Annotated, Any

from fastapi import APIRouter, Path, Query, Request, Response, status

from depsentinel.application.errors import InvalidInput
from depsentinel.entrypoints.http.deps import ContainerDep, PrincipalDep
from depsentinel.entrypoints.presenters import policy_out, policy_summary_out
from depsentinel.entrypoints.schemas import POLICY_PATTERN, PolicyListOut, PolicyOut

router = APIRouter(prefix="/api/v1/policies", tags=["políticas"])
PolicyNameParam = Annotated[str, Path(pattern=POLICY_PATTERN)]
_MAX_BODY = 256_000


@router.get("", summary="Listar políticas", response_model=PolicyListOut)
async def list_policies(principal: PrincipalDep, container: ContainerDep) -> PolicyListOut:
    return PolicyListOut(items=[policy_summary_out(s) for s in await container.policies.list_policies(principal)])


@router.get("/{name}", summary="Consultar una política (format=yaml para YAML)", response_model=None)
async def get_policy(
    name: PolicyNameParam,
    principal: PrincipalDep,
    container: ContainerDep,
    output: Annotated[str, Query(alias="format", pattern="^(json|yaml)$")] = "json",
) -> PolicyOut | Response:
    if output == "yaml":
        text = await container.policies.export(principal, name)
        return Response(text, media_type="application/yaml")
    return policy_out(await container.policies.get(principal, name))


@router.put(
    "/{name}",
    summary="Crear o reemplazar una política personalizada",
    response_model=PolicyOut,
    openapi_extra={
        "requestBody": {
            "content": {
                "application/json": {"schema": {"type": "object"}},
                "application/yaml": {"schema": {"type": "string"}},
            },
            "required": True,
        }
    },
)
async def put_policy(
    name: PolicyNameParam, request: Request, principal: PrincipalDep, container: ContainerDep
) -> PolicyOut:
    raw = await request.body()
    if len(raw) > _MAX_BODY:
        raise InvalidInput("la política es demasiado grande")
    content_type = request.headers.get("content-type", "application/json").split(";")[0].strip().lower()
    definition: dict[str, Any] | str
    if content_type in ("application/yaml", "application/x-yaml", "text/yaml"):
        policy = container.policies.parse(raw.decode("utf-8", errors="replace"))
        definition = policy.to_mapping()
    else:
        try:
            parsed = json.loads(raw or b"null")
        except json.JSONDecodeError:
            raise InvalidInput("el cuerpo no es JSON válido") from None
        if not isinstance(parsed, dict):
            raise InvalidInput("se esperaba un objeto JSON con la definición de la política")
        definition = parsed
    if definition.get("name", name) != name:
        raise InvalidInput("el nombre del cuerpo no coincide con el de la URL")
    stored = await container.policies.save(principal, {**definition, "name": name})
    return policy_out(stored)


@router.delete("/{name}", summary="Borrar una política personalizada", status_code=status.HTTP_204_NO_CONTENT)
async def delete_policy(name: PolicyNameParam, principal: PrincipalDep, container: ContainerDep) -> Response:
    await container.policies.delete(principal, name)
    return Response(status_code=status.HTTP_204_NO_CONTENT)
