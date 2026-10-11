"""Adaptador de deps.dev (puerto ``LicenseSource``)."""

from __future__ import annotations

import asyncio
from collections.abc import Mapping, Sequence
from urllib.parse import quote

import httpx2

from depsentinel.adapters.http import Retrier, json_body
from depsentinel.application.errors import UpstreamError
from depsentinel.domain import spdx
from depsentinel.domain.model import Ecosystem, PackageRef

SOURCE = "deps.dev"


def license_expression(licenses: object) -> str | None:
    """deps.dev devuelve una lista de licencias detectadas sin decir si son alternativas o acumulativas.

    Se combinan con OR porque el caso más habitual es el licenciamiento múltiple a elección del usuario (p. ej.
    pyphen: GPL, LGPL o MPL). Limitación documentada en docs/policies.md. ``non-standard`` y similares se
    descartan; si no queda ninguna conocida, la licencia es desconocida."""
    if not isinstance(licenses, list):
        return None
    known = [n for n in (spdx.normalize(str(item)) for item in licenses) if n]
    unique = list(dict.fromkeys(known))
    if not unique:
        return None
    if len(unique) == 1:
        return unique[0]
    return " OR ".join(f"({x})" if " AND " in x or " OR " in x else x for x in unique)


class DepsDevLicenseSource:
    name = SOURCE

    def __init__(self, client: httpx2.AsyncClient, retrier: Retrier, *, concurrency: int = 10) -> None:
        self._client = client
        self._retrier = retrier
        self._semaphore = asyncio.Semaphore(concurrency)

    @staticmethod
    def _path(package: PackageRef) -> str:
        version = package.version
        # deps.dev exige el prefijo "v" de las versiones de módulos Go (OSV acepta ambas formas).
        if package.ecosystem is Ecosystem.GO and not version.startswith("v"):
            version = f"v{version}"
        name = quote(package.name, safe="")
        return f"/v3/systems/{package.ecosystem.slug}/packages/{name}/versions/{quote(version, safe='')}"

    async def _one(self, package: PackageRef) -> str | None:
        async with self._semaphore:
            response = await self._retrier.send(self._client, "GET", self._path(package), source=SOURCE)
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise UpstreamError(SOURCE, f"HTTP {response.status_code} consultando {package.key}")
        data = json_body(response, SOURCE)
        return license_expression(data.get("licenses") if isinstance(data, dict) else None)

    async def licenses_for(self, packages: Sequence[PackageRef]) -> Mapping[PackageRef, str | None]:
        results = await asyncio.gather(*(self._one(p) for p in packages))
        return dict(zip(packages, results, strict=True))
