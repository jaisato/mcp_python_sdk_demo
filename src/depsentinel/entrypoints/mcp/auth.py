"""Autenticación MCP: las API keys de DepSentinel como ``TokenVerifier`` del SDK (ver ADR 0007).

Por HTTP, el middleware del SDK valida ``Authorization: Bearer dsk_...`` antes de que llegue ningún mensaje MCP
(401 sin token válido) y deja el ``AccessToken`` en ``request.scope["user"]``. Por stdio o en memoria no hay
cabeceras: la identidad es la del proceso local (``LOCAL_PRINCIPAL_SCOPES``).
"""

from __future__ import annotations

from typing import Any

from mcp.server import ServerRequestContext
from mcp.server.auth.middleware.bearer_auth import AuthenticatedUser
from mcp.server.auth.provider import AccessToken

from depsentinel.application.errors import AuthenticationFailed
from depsentinel.application.security import Principal, Scope
from depsentinel.entrypoints.container_ref import ContainerRef


class ApiKeyTokenVerifier:
    def __init__(self, ref: ContainerRef) -> None:
        self._ref = ref

    async def verify_token(self, token: str) -> AccessToken | None:
        principal = await self._ref.get().api_keys.authenticate(token)
        if principal is None:
            return None
        return AccessToken(
            token=token,
            client_id=principal.id,
            scopes=sorted(s.value for s in principal.scopes),
            claims={"name": principal.name},
        )


def principal_from_context(ctx: ServerRequestContext[Any], local: Principal) -> Principal:
    request = ctx.request
    if request is None:
        return local
    user = request.scope.get("user")
    if not isinstance(user, AuthenticatedUser):
        raise AuthenticationFailed("petición MCP sin autenticar")
    token = user.access_token
    valid = {s.value for s in Scope}
    name = str((token.claims or {}).get("name", token.client_id))
    return Principal(id=token.client_id, name=name, scopes=frozenset(Scope(s) for s in token.scopes if s in valid))
