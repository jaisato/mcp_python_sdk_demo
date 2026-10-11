"""Puertos: lo que los casos de uso necesitan del exterior, expresado como ``Protocol``.

Los adaptadores (``depsentinel.adapters``) los implementan; ``bootstrap`` decide qué implementación se usa en
cada contexto (servidor con Postgres, CLI en memoria, tests con dobles).
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import StrEnum
from types import TracebackType
from typing import Protocol, Self

from depsentinel.application.security import ApiKey
from depsentinel.domain.model import (
    Audit,
    AuditSummary,
    Manifest,
    PackageRef,
    RepositorySlug,
    Verdict,
    Vulnerability,
)
from depsentinel.domain.policy import Policy
from depsentinel.domain.watch import Alert, Channel, Watch

# --------------------------------------------------------------------------- progreso


class ProgressReporter(Protocol):
    async def __call__(self, completed: float, total: float | None, message: str) -> None: ...


async def silent_progress(completed: float, total: float | None, message: str) -> None:
    """Progreso nulo para contextos sin canal de notificaciones (REST, scheduler)."""


# --------------------------------------------------------------------------- código fuente


@dataclass(frozen=True, slots=True)
class SourceFile:
    path: str
    size: int
    # Identificador opaco para leer el fichero (SHA del blob en GitHub, ruta absoluta en local).
    handle: str


@dataclass(frozen=True, slots=True)
class FileListing:
    files: tuple[SourceFile, ...]
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class ResolvedRef:
    ref: str
    commit_sha: str


class RepositorySource(Protocol):
    async def resolve_ref(self, repository: RepositorySlug, ref: str | None) -> ResolvedRef: ...

    async def list_files(self, repository: RepositorySlug, commit_sha: str) -> FileListing: ...

    async def read_file(self, repository: RepositorySlug, file: SourceFile) -> bytes: ...


class LocalFiles(Protocol):
    def list_files(self, root: str) -> FileListing: ...

    def read_file(self, file: SourceFile) -> bytes: ...


class ManifestParsers(Protocol):
    def is_manifest(self, path: str) -> bool: ...

    def parse(self, path: str, content: bytes) -> Manifest: ...


# --------------------------------------------------------------------------- inteligencia de paquetes


class VulnerabilitySource(Protocol):
    name: str

    async def vulnerabilities_for(
        self, packages: Sequence[PackageRef]
    ) -> Mapping[PackageRef, tuple[Vulnerability, ...]]: ...

    async def get(self, vulnerability_id: str) -> Vulnerability | None: ...


class LicenseSource(Protocol):
    name: str

    async def licenses_for(self, packages: Sequence[PackageRef]) -> Mapping[PackageRef, str | None]: ...


# --------------------------------------------------------------------------- persistencia


@dataclass(frozen=True, slots=True)
class AuditQuery:
    target: str | None = None
    verdict: Verdict | None = None
    limit: int = 20
    before: datetime | None = None


@dataclass(frozen=True, slots=True)
class StoredPolicy:
    policy: Policy
    builtin: bool = False
    updated_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class Delivery:
    id: str
    watch_id: str
    audit_id: str
    channel: str
    status: str
    created_at: datetime
    error: str | None = None


class AuditRepository(Protocol):
    async def add(self, audit: Audit) -> None: ...

    async def get(self, audit_id: str) -> Audit | None: ...

    async def search(self, query: AuditQuery) -> list[AuditSummary]: ...


class PolicyRepository(Protocol):
    async def get(self, name: str) -> StoredPolicy | None: ...

    async def all(self) -> list[StoredPolicy]: ...

    async def save(self, policy: Policy, now: datetime) -> None: ...

    async def delete(self, name: str) -> bool: ...


class WatchRepository(Protocol):
    async def add(self, watch: Watch) -> None: ...

    async def get(self, watch_id: str) -> Watch | None: ...

    async def all(self) -> list[Watch]: ...

    async def update(self, watch: Watch) -> None: ...

    async def delete(self, watch_id: str) -> bool: ...

    async def uses_policy(self, policy_name: str) -> bool: ...

    async def claim_due(self, now: datetime, limit: int, lease_until: datetime) -> list[Watch]:
        """Reserva vigilancias vencidas sin que dos schedulers cojan la misma (``FOR UPDATE SKIP LOCKED``)."""
        ...


class ApiKeyRepository(Protocol):
    async def add(self, key: ApiKey) -> None: ...

    async def get(self, key_id: str) -> ApiKey | None: ...

    async def get_by_hash(self, key_hash: str) -> ApiKey | None: ...

    async def all(self) -> list[ApiKey]: ...

    async def update(self, key: ApiKey) -> None: ...


class DeliveryRepository(Protocol):
    async def add(self, delivery: Delivery) -> None: ...

    async def list_for_watch(self, watch_id: str, limit: int = 20) -> list[Delivery]: ...


class UnitOfWork(Protocol):
    @property
    def audits(self) -> AuditRepository: ...

    @property
    def policies(self) -> PolicyRepository: ...

    @property
    def watches(self) -> WatchRepository: ...

    @property
    def api_keys(self) -> ApiKeyRepository: ...

    @property
    def deliveries(self) -> DeliveryRepository: ...

    async def __aenter__(self) -> Self: ...

    async def __aexit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None, tb: TracebackType | None
    ) -> None: ...

    async def commit(self) -> None: ...


UnitOfWorkFactory = Callable[[], UnitOfWork]


# --------------------------------------------------------------------------- informes y notificaciones


class ReportFormat(StrEnum):
    MARKDOWN = "md"
    HTML = "html"
    PDF = "pdf"
    DOCX = "docx"
    JSON = "json"
    CYCLONEDX = "cyclonedx"


@dataclass(frozen=True, slots=True)
class RenderedReport:
    content: bytes
    media_type: str
    filename: str


class ReportRenderer(Protocol):
    async def render(self, audit: Audit, fmt: ReportFormat) -> RenderedReport: ...


class Notifier(Protocol):
    async def validate(self, channel: Channel) -> None:
        """Rechaza destinos peligrosos (SSRF) antes de guardarlos."""
        ...

    async def send(self, channel: Channel, alert: Alert) -> None: ...


class ScheduleCalculator(Protocol):
    def validate(self, cron: str, timezone: str) -> None: ...

    def next_after(self, cron: str, timezone: str, after: datetime) -> datetime: ...


class PolicyCodec(Protocol):
    def loads(self, text: str) -> Policy: ...

    def dumps(self, policy: Policy) -> str: ...


# --------------------------------------------------------------------------- utilidades


class Clock(Protocol):
    def now(self) -> datetime: ...


class SystemClock:
    def now(self) -> datetime:
        return datetime.now(UTC)


IdGenerator = Callable[[], str]


def new_id() -> str:
    return str(uuid.uuid4())


class Telemetry(Protocol):
    def audit_finished(self, *, verdict: str, status: str, duration_seconds: float, packages: int) -> None: ...

    def watch_run(self, *, outcome: str) -> None: ...

    def alert_delivery(self, *, channel: str, outcome: str) -> None: ...


class NullTelemetry:
    def audit_finished(self, *, verdict: str, status: str, duration_seconds: float, packages: int) -> None:
        return None

    def watch_run(self, *, outcome: str) -> None:
        return None

    def alert_delivery(self, *, channel: str, outcome: str) -> None:
        return None
