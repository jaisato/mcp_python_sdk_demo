"""Dependencias de FastAPI: contenedor y autenticación por API key (``Authorization: Bearer dsk_...``)."""

from __future__ import annotations

from typing import Annotated

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from depsentinel.application.errors import AuthenticationFailed
from depsentinel.application.security import Principal
from depsentinel.bootstrap import Container
from depsentinel.entrypoints.container_ref import ContainerRef

bearer = HTTPBearer(auto_error=False, description="API key de DepSentinel (dsk_...)")


def get_container(request: Request) -> Container:
    ref: ContainerRef = request.app.state.container_ref
    return ref.get()


async def get_principal(
    container: Annotated[Container, Depends(get_container)],
    credentials: Annotated[HTTPAuthorizationCredentials | None, Depends(bearer)],
) -> Principal:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise AuthenticationFailed("falta la cabecera 'Authorization: Bearer <API key>'")
    principal = await container.api_keys.authenticate(credentials.credentials.strip())
    if principal is None:
        raise AuthenticationFailed("API key no válida, caducada o revocada")
    return principal


ContainerDep = Annotated[Container, Depends(get_container)]
PrincipalDep = Annotated[Principal, Depends(get_principal)]
