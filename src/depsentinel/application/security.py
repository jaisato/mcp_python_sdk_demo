"""Identidad y permisos. La autorización vive en los casos de uso para que MCP, REST y CLI apliquen las mismas
reglas; los entrypoints solo autentican (API key, identidad local de stdio) y construyen el ``Principal``."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum

from depsentinel.application.errors import InvalidInput, PermissionDenied


class Scope(StrEnum):
    AUDITS_READ = "audits:read"
    AUDITS_WRITE = "audits:write"
    POLICIES_WRITE = "policies:write"
    WATCHES_WRITE = "watches:write"
    ADMIN = "admin"

    @classmethod
    def parse_many(cls, values: Iterable[str]) -> frozenset[Scope]:
        scopes: set[Scope] = set()
        for value in values:
            try:
                scopes.add(cls(value.strip()))
            except ValueError:
                valid = ", ".join(s.value for s in cls)
                raise InvalidInput(f"scope desconocido: {value!r} (válidos: {valid})") from None
        return frozenset(scopes)


ALL_SCOPES = frozenset(Scope)


@dataclass(frozen=True, slots=True)
class Principal:
    id: str
    name: str
    scopes: frozenset[Scope]

    def has(self, scope: Scope) -> bool:
        return Scope.ADMIN in self.scopes or scope in self.scopes

    def require(self, scope: Scope) -> None:
        if not self.has(scope):
            raise PermissionDenied(f"permiso denegado: se requiere el scope '{scope.value}'")


# Identidad de procesos internos (scheduler, comandos de operador de la CLI).
SYSTEM = Principal(id="system", name="system", scopes=frozenset({Scope.ADMIN}))


@dataclass(frozen=True, slots=True)
class ApiKey:
    """API key persistida. Solo se guarda el hash SHA-256; el secreto se muestra una vez al crearla."""

    id: str
    name: str
    prefix: str
    key_hash: str
    scopes: frozenset[Scope]
    created_at: datetime
    created_by: str
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    last_used_at: datetime | None = None

    def is_valid(self, now: datetime) -> bool:
        if self.revoked_at is not None:
            return False
        return self.expires_at is None or now < self.expires_at

    def principal(self) -> Principal:
        return Principal(id=self.id, name=self.name, scopes=self.scopes)
