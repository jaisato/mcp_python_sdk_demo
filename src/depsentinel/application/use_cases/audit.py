"""Auditorías: repositorio de GitHub, manifiesto suelto o directorio local, y comparación entre auditorías."""

from __future__ import annotations

import asyncio
import posixpath
import re
import time
from collections.abc import Sequence
from dataclasses import dataclass, field

from depsentinel.application.errors import InvalidInput, LimitExceeded, ManifestParseError, NotFound
from depsentinel.application.ports import (
    AuditQuery,
    Clock,
    FileListing,
    IdGenerator,
    LocalFiles,
    ManifestParsers,
    ProgressReporter,
    RepositorySource,
    SourceFile,
    Telemetry,
    UnitOfWorkFactory,
    silent_progress,
)
from depsentinel.application.security import Principal, Scope
from depsentinel.application.use_cases.packages import PackageIntelligence
from depsentinel.application.use_cases.policies import PolicyService
from depsentinel.domain.diff import AuditDiff, compare
from depsentinel.domain.errors import DomainError
from depsentinel.domain.manifests import select_effective
from depsentinel.domain.model import (
    Audit,
    AuditStatus,
    AuditSummary,
    AuditTarget,
    Dependency,
    Manifest,
    ManifestInfo,
    PackageAssessment,
    PackageRef,
    RepositorySlug,
    TargetKind,
    validate_git_ref,
)
from depsentinel.domain.policy import Policy
from depsentinel.domain.scoring import decide_verdict, risk_score

_AUDIT_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_STEPS = 5.0


@dataclass(frozen=True, slots=True)
class AuditLimits:
    """Límites defensivos: una auditoría es síncrona y no debe poder agotar memoria ni cuota de las APIs."""

    max_files: int = 60
    max_file_bytes: int = 2_000_000
    max_dependencies: int = 3_000


@dataclass(slots=True)
class _Collected:
    path: str
    content: bytes


@dataclass(slots=True)
class _PackageUsage:
    direct: bool = False
    dev: bool = True
    manifests: set[str] = field(default_factory=set)


def parse_repository(value: str) -> RepositorySlug:
    try:
        return RepositorySlug.parse(value)
    except DomainError as exc:
        raise InvalidInput(str(exc)) from None


def parse_ref(value: str | None) -> str | None:
    if value is None or not value.strip():
        return None
    try:
        return validate_git_ref(value)
    except DomainError as exc:
        raise InvalidInput(str(exc)) from None


def check_audit_id(audit_id: str) -> str:
    value = audit_id.strip().lower()
    if not _AUDIT_ID_RE.match(value):
        raise NotFound(f"no existe la auditoría {audit_id!r}")
    return value


class AuditService:
    def __init__(
        self,
        *,
        uow: UnitOfWorkFactory,
        repositories: RepositorySource,
        parsers: ManifestParsers,
        intelligence: PackageIntelligence,
        policies: PolicyService,
        clock: Clock,
        ids: IdGenerator,
        telemetry: Telemetry,
        limits: AuditLimits | None = None,
        local_files: LocalFiles | None = None,
    ) -> None:
        self._uow = uow
        self._repositories = repositories
        self._parsers = parsers
        self._intelligence = intelligence
        self._policies = policies
        self._clock = clock
        self._ids = ids
        self._telemetry = telemetry
        self._limits = limits or AuditLimits()
        self._local_files = local_files

    # ----------------------------------------------------------------- auditar

    async def audit_repository(
        self,
        principal: Principal,
        repository: str,
        ref: str | None = None,
        policy: str = "default",
        include_dev: bool | None = None,
        progress: ProgressReporter = silent_progress,
    ) -> Audit:
        principal.require(Scope.AUDITS_WRITE)
        slug = parse_repository(repository)
        clean_ref = parse_ref(ref)
        rules = await self._policies.resolve(policy)
        started = time.perf_counter()

        await progress(0, _STEPS, f"Resolviendo {slug}@{clean_ref or 'rama por defecto'}")
        resolved = await self._repositories.resolve_ref(slug, clean_ref)
        listing = await self._repositories.list_files(slug, resolved.commit_sha)
        candidates, warnings = self._candidates(listing)

        await progress(1, _STEPS, f"Leyendo {len(candidates)} manifiestos de {resolved.commit_sha[:12]}")
        contents = await asyncio.gather(*(self._repositories.read_file(slug, f) for f in candidates))
        files = [_Collected(f.path, data) for f, data in zip(candidates, contents, strict=True)]
        target = AuditTarget(TargetKind.REPOSITORY, slug.full_name, resolved.ref, resolved.commit_sha)
        return await self._execute(target, files, rules, include_dev, progress, warnings, started)

    async def audit_manifest(
        self,
        principal: Principal,
        filename: str,
        content: str | bytes,
        policy: str = "default",
        include_dev: bool | None = None,
        progress: ProgressReporter = silent_progress,
    ) -> Audit:
        principal.require(Scope.AUDITS_WRITE)
        name = posixpath.basename(filename.replace("\\", "/").strip())
        if not name or not self._parsers.is_manifest(name):
            raise InvalidInput(
                f"formato de manifiesto no soportado: {filename!r} (ver docs/policies.md#formatos-soportados)"
            )
        data = content.encode() if isinstance(content, str) else content
        if len(data) > self._limits.max_file_bytes:
            raise LimitExceeded(f"el manifiesto supera {self._limits.max_file_bytes} bytes")
        rules = await self._policies.resolve(policy)
        started = time.perf_counter()
        target = AuditTarget(TargetKind.MANIFEST, name)
        return await self._execute(target, [_Collected(name, data)], rules, include_dev, progress, [], started)

    async def audit_directory(
        self,
        principal: Principal,
        root: str,
        policy: str = "default",
        include_dev: bool | None = None,
        progress: ProgressReporter = silent_progress,
        *,
        policy_override: Policy | None = None,
    ) -> Audit:
        principal.require(Scope.AUDITS_WRITE)
        if self._local_files is None:
            raise InvalidInput("la auditoría de directorios locales solo está disponible en la CLI")
        rules = policy_override or await self._policies.resolve(policy)
        started = time.perf_counter()
        listing = self._local_files.list_files(root)
        candidates, warnings = self._candidates(listing)
        files = [_Collected(f.path, self._local_files.read_file(f)) for f in candidates]
        name = posixpath.basename(root.rstrip("/\\")) or root
        return await self._execute(
            AuditTarget(TargetKind.DIRECTORY, name), files, rules, include_dev, progress, warnings, started
        )

    async def audit_manifest_with(
        self,
        principal: Principal,
        filename: str,
        content: bytes,
        policy: Policy,
        include_dev: bool | None = None,
    ) -> Audit:
        """Variante para la CLI con una política cargada de un fichero local (``--policy-file``)."""
        principal.require(Scope.AUDITS_WRITE)
        name = posixpath.basename(filename)
        if not self._parsers.is_manifest(name):
            raise InvalidInput(f"formato de manifiesto no soportado: {filename!r}")
        started = time.perf_counter()
        target = AuditTarget(TargetKind.MANIFEST, name)
        return await self._execute(
            target, [_Collected(name, content)], policy, include_dev, silent_progress, [], started
        )

    def _candidates(self, listing: FileListing) -> tuple[list[SourceFile], list[str]]:
        warnings: list[str] = []
        if listing.truncated:
            warnings.append("El árbol del repositorio es demasiado grande y llegó truncado: pueden faltar manifiestos.")
        found = [f for f in listing.files if self._parsers.is_manifest(f.path)]
        selected: list[SourceFile] = []
        for file in sorted(found, key=lambda f: (f.path.count("/"), f.path)):
            if file.size > self._limits.max_file_bytes:
                warnings.append(f"Se omite {file.path}: {file.size} bytes supera el límite.")
            else:
                selected.append(file)
        if len(selected) > self._limits.max_files:
            skipped = len(selected) - self._limits.max_files
            warnings.append(
                f"Se auditan los {self._limits.max_files} manifiestos más superficiales; se omiten {skipped}."
            )
            selected = selected[: self._limits.max_files]
        return selected, warnings

    async def _execute(
        self,
        target: AuditTarget,
        files: Sequence[_Collected],
        policy: Policy,
        include_dev: bool | None,
        progress: ProgressReporter,
        warnings: list[str],
        started: float,
    ) -> Audit:
        with_dev = policy.hygiene.include_dev if include_dev is None else include_dev
        manifests: list[Manifest] = []
        for file in files:
            try:
                manifest = self._parsers.parse(file.path, file.content)
            except ManifestParseError as exc:
                warnings.append(f"No se pudo interpretar {exc.message}")
                continue
            manifests.append(manifest)
            warnings.extend(f"{manifest.path}: {w}" for w in manifest.warnings)
        selection = select_effective(manifests)
        dependencies = [d for m in selection.effective for d in m.dependencies if with_dev or not d.dev]
        usage = _aggregate(dependencies)
        if len(usage) > self._limits.max_dependencies:
            raise LimitExceeded(
                f"{len(usage)} paquetes superan el límite de {self._limits.max_dependencies} por auditoría"
            )
        unpinned = _unique_unpinned(dependencies)
        if not selection.effective:
            warnings.append("No se encontraron manifiestos soportados: no hay nada que auditar.")

        packages = sorted(usage)
        await progress(2, _STEPS, f"Consultando OSV y deps.dev para {len(packages)} paquetes")
        lookup = await self._intelligence.lookup(packages)
        warnings.extend(lookup.warnings)

        await progress(4, _STEPS, f"Aplicando la política '{policy.name}'")
        assessments = tuple(
            PackageAssessment(
                package=ref,
                vulnerabilities=lookup.vulnerabilities.get(ref, ()),
                license=lookup.licenses.get(ref),
                direct=usage[ref].direct,
                dev=usage[ref].dev,
                manifests=tuple(sorted(usage[ref].manifests)),
            )
            for ref in packages
        )
        now = self._clock.now()
        findings = policy.evaluate(
            assessments,
            unpinned,
            selection.missing_lockfile,
            today=now.date(),
            check_licenses=lookup.licenses_ok,
        )
        verdict = decide_verdict(findings, degraded=lookup.degraded, analyzed=bool(selection.effective))
        duration = time.perf_counter() - started
        audit = Audit(
            id=self._ids(),
            target=target,
            policy_name=policy.name,
            created_at=now,
            status=AuditStatus.DEGRADED if lookup.degraded else AuditStatus.COMPLETED,
            verdict=verdict,
            risk=risk_score(findings),
            manifests=tuple(
                ManifestInfo(m.path, m.ecosystem, m.kind, len(m.dependencies)) for m in selection.effective
            ),
            packages=assessments,
            findings=findings,
            warnings=tuple(warnings),
            duration_ms=round(duration * 1000),
            include_dev=with_dev,
        )
        async with self._uow() as uow:
            await uow.audits.add(audit)
            await uow.commit()
        self._telemetry.audit_finished(
            verdict=audit.verdict.value,
            status=audit.status.value,
            duration_seconds=duration,
            packages=len(packages),
        )
        await progress(_STEPS, _STEPS, f"Veredicto {audit.verdict.value.upper()} (riesgo {audit.risk.score}/100)")
        return audit

    # ----------------------------------------------------------------- consultar

    async def get(self, principal: Principal, audit_id: str) -> Audit:
        principal.require(Scope.AUDITS_READ)
        key = check_audit_id(audit_id)
        async with self._uow() as uow:
            audit = await uow.audits.get(key)
        if audit is None:
            raise NotFound(f"no existe la auditoría {audit_id!r}")
        return audit

    async def search(self, principal: Principal, query: AuditQuery) -> list[AuditSummary]:
        principal.require(Scope.AUDITS_READ)
        if not 1 <= query.limit <= 100:
            raise InvalidInput("limit debe estar entre 1 y 100")
        async with self._uow() as uow:
            return await uow.audits.search(query)

    async def compare(self, principal: Principal, base_id: str, head_id: str) -> AuditDiff:
        base = await self.get(principal, base_id)
        head = await self.get(principal, head_id)
        return compare(base, head)

    async def compare_refs(
        self,
        principal: Principal,
        repository: str,
        base_ref: str,
        head_ref: str,
        policy: str = "default",
        progress: ProgressReporter = silent_progress,
    ) -> tuple[Audit, Audit, AuditDiff]:
        """Revisión de la cadena de suministro de un PR: audita base y head con la misma política y compara."""
        base = await self.audit_repository(
            principal, repository, base_ref, policy, progress=_offset_progress(progress, 0)
        )
        head = await self.audit_repository(
            principal, repository, head_ref, policy, progress=_offset_progress(progress, _STEPS)
        )
        return base, head, compare(base, head)


def _offset_progress(progress: ProgressReporter, offset: float) -> ProgressReporter:
    async def report(completed: float, total: float | None, message: str) -> None:
        await progress(offset + completed, _STEPS * 2, message)

    return report


def _aggregate(dependencies: Sequence[Dependency]) -> dict[PackageRef, _PackageUsage]:
    """Un paquete es directo si algún manifiesto lo declara directo, y de desarrollo solo si lo es en todos."""
    usage: dict[PackageRef, _PackageUsage] = {}
    for dep in dependencies:
        ref = dep.package()
        if ref is None:
            continue
        entry = usage.setdefault(ref, _PackageUsage())
        entry.direct = entry.direct or dep.direct
        entry.dev = entry.dev and dep.dev
        entry.manifests.add(dep.manifest)
    return usage


def _unique_unpinned(dependencies: Sequence[Dependency]) -> list[Dependency]:
    seen: set[tuple[str, str]] = set()
    result: list[Dependency] = []
    for dep in dependencies:
        if dep.pinned or (dep.coordinate, dep.manifest) in seen:
            continue
        seen.add((dep.coordinate, dep.manifest))
        result.append(dep)
    return result
