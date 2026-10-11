"""Caché de las fuentes externas como decoradores de los puertos (patrón Decorator).

Los resultados de OSV y deps.dev cambian despacio; cachearlos con TTL hace que una re-auditoría tarde segundos y
reduce la presión sobre APIs públicas. El almacén es intercambiable: memoria (CLI, tests) o Postgres (servidor).
"""

from __future__ import annotations

import time
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from typing import Any, Protocol

from depsentinel.application.codec import vulnerability_from_dict, vulnerability_to_dict
from depsentinel.application.ports import LicenseSource, VulnerabilitySource
from depsentinel.domain.model import PackageRef, Vulnerability


class KeyValueCache(Protocol):
    async def get_many(self, keys: Sequence[str]) -> dict[str, Any]: ...

    async def set_many(self, items: Mapping[str, Any], ttl_seconds: int) -> None: ...


class MemoryCache:
    def __init__(self, *, max_items: int = 50_000, clock: Callable[[], float] = time.monotonic) -> None:
        self._items: OrderedDict[str, tuple[float, Any]] = OrderedDict()
        self._max_items = max_items
        self._clock = clock

    async def get_many(self, keys: Sequence[str]) -> dict[str, Any]:
        now = self._clock()
        found: dict[str, Any] = {}
        for key in keys:
            entry = self._items.get(key)
            if entry is None:
                continue
            expires, value = entry
            if expires <= now:
                del self._items[key]
                continue
            found[key] = value
        return found

    async def set_many(self, items: Mapping[str, Any], ttl_seconds: int) -> None:
        expires = self._clock() + ttl_seconds
        for key, value in items.items():
            self._items[key] = (expires, value)
            self._items.move_to_end(key)
        while len(self._items) > self._max_items:
            self._items.popitem(last=False)


class CachedVulnerabilitySource:
    def __init__(self, inner: VulnerabilitySource, cache: KeyValueCache, ttl_seconds: int) -> None:
        self._inner = inner
        self._cache = cache
        self._ttl = ttl_seconds
        self.name = inner.name

    async def vulnerabilities_for(
        self, packages: Sequence[PackageRef]
    ) -> Mapping[PackageRef, tuple[Vulnerability, ...]]:
        keys = {p: f"osv:pkg:{p.key}" for p in packages}
        hits = await self._cache.get_many(list(keys.values()))
        result: dict[PackageRef, tuple[Vulnerability, ...]] = {}
        misses: list[PackageRef] = []
        for package, key in keys.items():
            if key in hits:
                result[package] = tuple(vulnerability_from_dict(v) for v in hits[key])
            else:
                misses.append(package)
        if misses:
            fresh = await self._inner.vulnerabilities_for(misses)
            for package in misses:
                result[package] = tuple(fresh.get(package, ()))
            await self._cache.set_many(
                {keys[p]: [vulnerability_to_dict(v) for v in result[p]] for p in misses}, self._ttl
            )
        return result

    async def get(self, vulnerability_id: str) -> Vulnerability | None:
        key = f"osv:vuln:{vulnerability_id.upper()}"
        hit = (await self._cache.get_many([key])).get(key)
        if hit is not None:
            return vulnerability_from_dict(hit)
        vulnerability = await self._inner.get(vulnerability_id)
        if vulnerability is not None:
            await self._cache.set_many({key: vulnerability_to_dict(vulnerability)}, self._ttl)
        return vulnerability


class CachedLicenseSource:
    def __init__(self, inner: LicenseSource, cache: KeyValueCache, ttl_seconds: int) -> None:
        self._inner = inner
        self._cache = cache
        self._ttl = ttl_seconds
        self.name = inner.name

    async def licenses_for(self, packages: Sequence[PackageRef]) -> Mapping[PackageRef, str | None]:
        keys = {p: f"depsdev:{p.key}" for p in packages}
        hits = await self._cache.get_many(list(keys.values()))
        result: dict[PackageRef, str | None] = {}
        misses: list[PackageRef] = []
        for package, key in keys.items():
            if key in hits:
                result[package] = hits[key].get("license")
            else:
                misses.append(package)
        if misses:
            fresh = await self._inner.licenses_for(misses)
            for package in misses:
                result[package] = fresh.get(package)
            await self._cache.set_many({keys[p]: {"license": result[p]} for p in misses}, self._ttl)
        return result
