"""Adaptador de OSV.dev (puerto ``VulnerabilitySource``).

1. ``POST /v1/querybatch`` devuelve, por paquete, los IDs de vulnerabilidades (sin detalle).
2. ``GET /v1/vulns/{id}`` trae el detalle de cada ID único (en paralelo, con concurrencia acotada).
3. Los avisos que son alias entre sí (GHSA-x y PYSEC-y del mismo fallo) se fusionan en uno.
"""

from __future__ import annotations

import asyncio
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import replace
from datetime import datetime
from typing import Any
from urllib.parse import quote

import httpx2

from depsentinel.adapters.http import Retrier, json_body
from depsentinel.application.errors import UpstreamError
from depsentinel.domain.errors import InvalidCvssVector
from depsentinel.domain.model import Ecosystem, PackageRef, Vulnerability, normalize_package_name
from depsentinel.domain.severity import Severity, cvss3_base_score

SOURCE = "osv"
_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,99}$")
_MAX_DETAILS = 4000
_MAX_REFERENCES = 20
_MAX_PAGES = 20


def _parse_dt(value: object) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _severity(data: Mapping[str, Any]) -> tuple[Severity, float | None, str | None]:
    """CVSS v3 calculado si existe; si no, la etiqueta de la fuente (GHSA) y el vector v4 como referencia."""
    best_score: float | None = None
    best_vector: str | None = None
    other_vector: str | None = None
    for entry in data.get("severity") or ():
        if not isinstance(entry, dict) or not isinstance(entry.get("score"), str):
            continue
        vector = entry["score"]
        if entry.get("type") == "CVSS_V3":
            try:
                score = cvss3_base_score(vector)
            except InvalidCvssVector:
                continue
            if best_score is None or score > best_score:
                best_score, best_vector = score, vector
        elif other_vector is None:
            other_vector = vector
    if best_score is not None:
        return Severity.from_score(best_score), best_score, best_vector

    labels: list[object] = [(data.get("database_specific") or {}).get("severity")]
    for affected in data.get("affected") or ():
        if isinstance(affected, dict):
            labels.append((affected.get("ecosystem_specific") or {}).get("severity"))
            labels.append((affected.get("database_specific") or {}).get("severity"))
    parsed = [Severity.parse(label) for label in labels if isinstance(label, str)]
    known = [s for s in parsed if s is not Severity.UNKNOWN]
    severity = max(known, key=lambda s: s.rank) if known else Severity.UNKNOWN
    return severity, None, other_vector


def _fixed_versions(data: Mapping[str, Any], package: PackageRef | None) -> tuple[str, ...]:
    fixed: list[str] = []
    for affected in data.get("affected") or ():
        if not isinstance(affected, dict):
            continue
        pkg = affected.get("package") or {}
        if package is not None:
            try:
                eco = Ecosystem.parse(str(pkg.get("ecosystem", "")))
            except ValueError:
                continue
            if eco is not package.ecosystem or normalize_package_name(eco, str(pkg.get("name", ""))) != package.name:
                continue
        for rng in affected.get("ranges") or ():
            # Los rangos GIT dan SHAs de commit, no versiones publicadas: no sirven para recomendar una versión.
            if not isinstance(rng, dict) or rng.get("type") == "GIT":
                continue
            for event in rng.get("events") or ():
                value = event.get("fixed") if isinstance(event, dict) else None
                if isinstance(value, str) and value not in fixed:
                    fixed.append(value)
    return tuple(fixed)


def parse_osv(data: Mapping[str, Any], package: PackageRef | None = None) -> Vulnerability:
    """Convierte un registro OSV (esquema 1.x) en ``Vulnerability``. Filtra las versiones corregidas al paquete."""
    vuln_id = data.get("id")
    if not isinstance(vuln_id, str) or not _ID_RE.match(vuln_id):
        raise UpstreamError(SOURCE, "registro de vulnerabilidad sin id válido")
    severity, score, vector = _severity(data)
    details = str(data.get("details") or "")
    summary = str(data.get("summary") or "").strip() or details.strip().split("\n", 1)[0][:200]
    references = tuple(
        ref["url"]
        for ref in (data.get("references") or ())
        if isinstance(ref, dict) and isinstance(ref.get("url"), str)
    )[:_MAX_REFERENCES]
    cwe_ids = tuple(str(c) for c in ((data.get("database_specific") or {}).get("cwe_ids") or ()))
    return Vulnerability(
        id=vuln_id,
        summary=summary,
        details=details[:_MAX_DETAILS],
        aliases=tuple(str(a) for a in (data.get("aliases") or ()) if isinstance(a, str)),
        severity=severity,
        cvss_score=score,
        cvss_vector=vector,
        fixed_versions=_fixed_versions(data, package),
        references=references,
        cwe_ids=cwe_ids,
        published=_parse_dt(data.get("published")),
        modified=_parse_dt(data.get("modified")),
    )


def _merge(group: Sequence[Vulnerability]) -> Vulnerability:
    # Primario: el aviso de GitHub (GHSA) si existe, porque suele traer resumen y severidad revisada.
    primary = sorted(group, key=lambda v: (not v.id.startswith("GHSA-"), not v.summary, v.id))[0]
    best = max(group, key=lambda v: (v.severity.rank, v.cvss_score or -1.0))
    identifiers: dict[str, str] = {}
    for vuln in group:
        for ident in (vuln.id, *vuln.aliases):
            identifiers.setdefault(ident.upper(), ident)
    identifiers.pop(primary.id.upper(), None)
    fixed = tuple(dict.fromkeys(v for vuln in group for v in vuln.fixed_versions))
    references = tuple(dict.fromkeys(r for vuln in group for r in vuln.references))[:_MAX_REFERENCES]
    return replace(
        primary,
        summary=primary.summary or next((v.summary for v in group if v.summary), ""),
        details=primary.details or next((v.details for v in group if v.details), ""),
        aliases=tuple(sorted(identifiers.values())),
        severity=best.severity,
        cvss_score=best.cvss_score,
        cvss_vector=best.cvss_vector or primary.cvss_vector,
        fixed_versions=fixed,
        references=references,
        cwe_ids=tuple(dict.fromkeys(c for vuln in group for c in vuln.cwe_ids)),
    )


def merge_aliases(vulnerabilities: Iterable[Vulnerability]) -> tuple[Vulnerability, ...]:
    """Agrupa avisos que comparten algún identificador (id o alias) y deja uno por grupo."""
    groups: list[list[Vulnerability]] = []
    for vuln in vulnerabilities:
        related = [g for g in groups if any(vuln.identifiers & other.identifiers for other in g)]
        merged = [vuln]
        for group in related:
            merged.extend(group)
            groups.remove(group)
        groups.append(merged)
    result = [_merge(g) for g in groups]
    return tuple(sorted(result, key=lambda v: (-v.severity.rank, v.id)))


class OsvVulnerabilitySource:
    name = SOURCE

    def __init__(
        self, client: httpx2.AsyncClient, retrier: Retrier, *, batch_size: int = 500, concurrency: int = 8
    ) -> None:
        self._client = client
        self._retrier = retrier
        self._batch_size = batch_size
        self._semaphore = asyncio.Semaphore(concurrency)

    @staticmethod
    def _query(package: PackageRef) -> dict[str, Any]:
        return {"package": {"name": package.name, "ecosystem": package.ecosystem.value}, "version": package.version}

    async def _post(self, path: str, body: Mapping[str, Any]) -> Any:
        response = await self._retrier.send(self._client, "POST", path, source=SOURCE, json=body)
        if response.status_code != 200:
            raise UpstreamError(SOURCE, f"HTTP {response.status_code} en {path}")
        return json_body(response, SOURCE)

    async def _remaining_pages(self, package: PackageRef, token: str) -> list[str]:
        ids: list[str] = []
        for _ in range(_MAX_PAGES):
            data = await self._post("/v1/query", {**self._query(package), "page_token": token})
            ids.extend(v["id"] for v in data.get("vulns") or () if isinstance(v, dict) and "id" in v)
            token = data.get("next_page_token") or ""
            if not token:
                break
        return ids

    async def _ids_for(self, packages: Sequence[PackageRef]) -> dict[PackageRef, list[str]]:
        found: dict[PackageRef, list[str]] = {}
        for start in range(0, len(packages), self._batch_size):
            chunk = packages[start : start + self._batch_size]
            data = await self._post("/v1/querybatch", {"queries": [self._query(p) for p in chunk]})
            results = data.get("results") if isinstance(data, dict) else None
            if not isinstance(results, list) or len(results) != len(chunk):
                raise UpstreamError(SOURCE, "respuesta de querybatch inesperada")
            for package, result in zip(chunk, results, strict=True):
                result_map = result if isinstance(result, dict) else {}
                ids = [v["id"] for v in result_map.get("vulns") or () if isinstance(v, dict) and "id" in v]
                token = result_map.get("next_page_token")
                if isinstance(token, str) and token:
                    ids.extend(await self._remaining_pages(package, token))
                found[package] = list(dict.fromkeys(ids))
        return found

    async def _fetch(self, vuln_id: str) -> Mapping[str, Any] | None:
        if not _ID_RE.match(vuln_id):
            return None
        async with self._semaphore:
            response = await self._retrier.send(
                self._client, "GET", f"/v1/vulns/{quote(vuln_id, safe='')}", source=SOURCE
            )
        if response.status_code == 404:
            return None
        if response.status_code != 200:
            raise UpstreamError(SOURCE, f"HTTP {response.status_code} al leer {vuln_id}")
        data = json_body(response, SOURCE)
        return data if isinstance(data, dict) else None

    async def vulnerabilities_for(
        self, packages: Sequence[PackageRef]
    ) -> Mapping[PackageRef, tuple[Vulnerability, ...]]:
        ids_by_package = await self._ids_for(list(packages))
        unique = sorted({i for ids in ids_by_package.values() for i in ids})
        records = await asyncio.gather(*(self._fetch(i) for i in unique))
        details = {i: r for i, r in zip(unique, records, strict=True) if r is not None}
        return {
            package: merge_aliases(parse_osv(details[i], package) for i in ids if i in details)
            for package, ids in ids_by_package.items()
        }

    async def get(self, vulnerability_id: str) -> Vulnerability | None:
        record = await self._fetch(vulnerability_id)
        return parse_osv(record) if record is not None else None
