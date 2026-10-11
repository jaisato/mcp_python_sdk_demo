"""Gestión de políticas: integradas (YAML empaquetado, solo lectura) y personalizadas (persistidas)."""

from __future__ import annotations

from collections.abc import Mapping

from depsentinel.application.errors import Conflict, InvalidInput, NotFound
from depsentinel.application.ports import Clock, PolicyCodec, StoredPolicy, UnitOfWorkFactory
from depsentinel.application.security import Principal, Scope
from depsentinel.domain.errors import DomainError
from depsentinel.domain.policy import POLICY_NAME_RE, Policy


class PolicyService:
    def __init__(
        self,
        uow: UnitOfWorkFactory,
        builtin: Mapping[str, Policy],
        codec: PolicyCodec,
        clock: Clock,
    ) -> None:
        self._uow = uow
        self._builtin = dict(builtin)
        self._codec = codec
        self._clock = clock

    async def resolve(self, name: str) -> Policy:
        """Política a aplicar en una auditoría (sin control de acceso: lo hace el caso de uso que la usa)."""
        stored = await self._find(name)
        if stored is None:
            raise NotFound(f"no existe la política '{name}'")
        return stored.policy

    async def _find(self, name: str) -> StoredPolicy | None:
        key = name.strip().lower()
        if key in self._builtin:
            return StoredPolicy(self._builtin[key], builtin=True)
        if not POLICY_NAME_RE.match(key):
            return None
        async with self._uow() as uow:
            return await uow.policies.get(key)

    async def list_policies(self, principal: Principal) -> list[StoredPolicy]:
        principal.require(Scope.AUDITS_READ)
        async with self._uow() as uow:
            stored = await uow.policies.all()
        builtin = [StoredPolicy(p, builtin=True) for p in self._builtin.values()]
        return sorted(builtin, key=lambda s: s.policy.name) + sorted(stored, key=lambda s: s.policy.name)

    async def get(self, principal: Principal, name: str) -> StoredPolicy:
        principal.require(Scope.AUDITS_READ)
        stored = await self._find(name)
        if stored is None:
            raise NotFound(f"no existe la política '{name}'")
        return stored

    async def export(self, principal: Principal, name: str) -> str:
        return self._codec.dumps((await self.get(principal, name)).policy)

    def parse(self, definition: Mapping[str, object] | str) -> Policy:
        try:
            if isinstance(definition, str):
                return self._codec.loads(definition)
            return Policy.from_mapping(definition)
        except DomainError as exc:
            raise InvalidInput(f"política no válida: {exc}") from None

    async def save(self, principal: Principal, definition: Mapping[str, object] | str) -> StoredPolicy:
        principal.require(Scope.POLICIES_WRITE)
        policy = self.parse(definition)
        if policy.name in self._builtin:
            raise Conflict(f"'{policy.name}' es una política integrada y no se puede modificar")
        now = self._clock.now()
        async with self._uow() as uow:
            await uow.policies.save(policy, now)
            await uow.commit()
        return StoredPolicy(policy, builtin=False, updated_at=now)

    async def delete(self, principal: Principal, name: str) -> None:
        principal.require(Scope.POLICIES_WRITE)
        key = name.strip().lower()
        if key in self._builtin:
            raise Conflict(f"'{key}' es una política integrada y no se puede borrar")
        async with self._uow() as uow:
            if await uow.watches.uses_policy(key):
                raise Conflict(f"la política '{key}' está en uso por alguna vigilancia")
            if not await uow.policies.delete(key):
                raise NotFound(f"no existe la política '{key}'")
            await uow.commit()
