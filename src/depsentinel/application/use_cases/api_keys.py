"""API keys: alta (el secreto se muestra una sola vez), autenticación por hash, listado y revocación."""

from __future__ import annotations

import hashlib
import secrets
from collections.abc import Callable, Iterable
from dataclasses import replace
from datetime import datetime, timedelta

from depsentinel.application.errors import InvalidInput, NotFound
from depsentinel.application.ports import Clock, IdGenerator, UnitOfWorkFactory
from depsentinel.application.security import ApiKey, Principal, Scope

TOKEN_PREFIX = "dsk_"  # noqa: S105 - prefijo público de las API keys
_MAX_TOKEN = 200
# Evita una escritura por petición: last_used_at solo se actualiza si han pasado más de 60 s.
_TOUCH_INTERVAL = timedelta(seconds=60)


def hash_token(token: str) -> str:
    """SHA-256 basta: el secreto tiene 256 bits de entropía, así que no hace falta un KDF lento."""
    return hashlib.sha256(token.encode()).hexdigest()


def _default_token() -> str:
    return secrets.token_urlsafe(32)


class ApiKeyService:
    def __init__(
        self,
        uow: UnitOfWorkFactory,
        clock: Clock,
        ids: IdGenerator,
        token_factory: Callable[[], str] = _default_token,
    ) -> None:
        self._uow = uow
        self._clock = clock
        self._ids = ids
        self._token_factory = token_factory

    async def create(
        self,
        principal: Principal,
        name: str,
        scopes: Iterable[str],
        expires_at: datetime | None = None,
    ) -> tuple[ApiKey, str]:
        principal.require(Scope.ADMIN)
        clean = name.strip()
        if not 1 <= len(clean) <= 100:
            raise InvalidInput("el nombre de la API key debe tener entre 1 y 100 caracteres")
        parsed = Scope.parse_many(scopes)
        if not parsed:
            raise InvalidInput("indica al menos un scope")
        now = self._clock.now()
        if expires_at is not None and expires_at.utcoffset() is None:
            # Sin zona no se puede comparar con el reloj (TypeError) ni saber cuándo caduca de verdad.
            raise InvalidInput("la caducidad debe llevar zona horaria (p. ej. 2027-01-01T00:00:00Z)")
        if expires_at is not None and expires_at <= now:
            raise InvalidInput("la caducidad debe estar en el futuro")
        token = TOKEN_PREFIX + self._token_factory()
        key = ApiKey(
            id=self._ids(),
            name=clean,
            prefix=token[:12],
            key_hash=hash_token(token),
            scopes=parsed,
            created_at=now,
            created_by=principal.name,
            expires_at=expires_at,
        )
        async with self._uow() as uow:
            await uow.api_keys.add(key)
            await uow.commit()
        return key, token

    async def authenticate(self, token: str) -> Principal | None:
        if not token.startswith(TOKEN_PREFIX) or len(token) > _MAX_TOKEN:
            return None
        now = self._clock.now()
        async with self._uow() as uow:
            key = await uow.api_keys.get_by_hash(hash_token(token))
            if key is None or not key.is_valid(now):
                return None
            if key.last_used_at is None or now - key.last_used_at > _TOUCH_INTERVAL:
                await uow.api_keys.update(replace(key, last_used_at=now))
                await uow.commit()
        return key.principal()

    async def list_keys(self, principal: Principal) -> list[ApiKey]:
        principal.require(Scope.ADMIN)
        async with self._uow() as uow:
            return sorted(await uow.api_keys.all(), key=lambda k: k.created_at)

    async def revoke(self, principal: Principal, key_id: str) -> ApiKey:
        principal.require(Scope.ADMIN)
        async with self._uow() as uow:
            key = await uow.api_keys.get(key_id.strip())
            if key is None:
                raise NotFound(f"no existe la API key {key_id!r}")
            if key.revoked_at is None:
                key = replace(key, revoked_at=self._clock.now())
                await uow.api_keys.update(key)
                await uow.commit()
        return key
