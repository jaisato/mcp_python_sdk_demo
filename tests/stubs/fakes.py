"""Dobles en memoria de los puertos de la aplicación (sin red)."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from depsentinel.application.errors import InvalidInput, NotFound, UpstreamError
from depsentinel.application.ports import FileListing, ResolvedRef, SourceFile
from depsentinel.domain.model import PackageRef, RepositorySlug, Vulnerability
from depsentinel.domain.watch import Alert, Channel

T0 = datetime(2026, 10, 1, 8, 0, tzinfo=UTC)


class FixedClock:
    def __init__(self, now: datetime = T0) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current

    def advance(self, **delta: float) -> None:
        self.current += timedelta(**delta)


class SequentialIds:
    def __init__(self) -> None:
        self.count = 0

    def __call__(self) -> str:
        self.count += 1
        return f"00000000-0000-4000-8000-{self.count:012d}"


def blob_sha(content: bytes) -> str:
    return hashlib.sha1(content, usedforsecurity=False).hexdigest()


@dataclass
class FakeRepositorySource:
    """Repositorios en memoria: ``files[(repo, ref)] = {ruta: contenido}``."""

    files: dict[tuple[str, str], dict[str, bytes]] = field(default_factory=dict)
    default_branch: str = "main"
    truncated: bool = False
    fail_with: Exception | None = None
    reads: list[str] = field(default_factory=list)

    def add(self, repository: str, ref: str, files: Mapping[str, str | bytes]) -> None:
        self.files[(repository, ref)] = {k: v.encode() if isinstance(v, str) else v for k, v in files.items()}

    @staticmethod
    def _sha(repository: str, ref: str) -> str:
        return hashlib.sha1(f"{repository}@{ref}".encode(), usedforsecurity=False).hexdigest()

    async def resolve_ref(self, repository: RepositorySlug, ref: str | None) -> ResolvedRef:
        if self.fail_with:
            raise self.fail_with
        name = ref or self.default_branch
        if (repository.full_name, name) not in self.files:
            raise NotFound(f"GitHub: la ref '{name}' de {repository} no existe")
        return ResolvedRef(name, self._sha(repository.full_name, name))

    def _by_sha(self, repository: RepositorySlug, sha: str) -> dict[str, bytes]:
        for (repo, ref), files in self.files.items():
            if repo == repository.full_name and self._sha(repo, ref) == sha:
                return files
        raise NotFound("sha desconocido")

    async def list_files(self, repository: RepositorySlug, commit_sha: str) -> FileListing:
        files = self._by_sha(repository, commit_sha)
        listing = tuple(SourceFile(path, len(data), blob_sha(data)) for path, data in sorted(files.items()))
        return FileListing(listing, truncated=self.truncated)

    async def read_file(self, repository: RepositorySlug, file: SourceFile) -> bytes:
        self.reads.append(file.path)
        for (repo, _), files in self.files.items():
            if repo == repository.full_name and file.path in files and blob_sha(files[file.path]) == file.handle:
                return files[file.path]
        raise NotFound(file.path)


@dataclass
class FakeVulnerabilitySource:
    name: str = "osv"
    by_package: dict[str, tuple[Vulnerability, ...]] = field(default_factory=dict)
    fail: bool = False
    calls: list[tuple[str, ...]] = field(default_factory=list)

    def add(self, key: str, *vulns: Vulnerability) -> None:
        self.by_package[key] = self.by_package.get(key, ()) + vulns

    async def vulnerabilities_for(
        self, packages: Sequence[PackageRef]
    ) -> Mapping[PackageRef, tuple[Vulnerability, ...]]:
        self.calls.append(tuple(p.key for p in packages))
        if self.fail:
            raise UpstreamError(self.name, "caído")
        return {p: self.by_package.get(p.key, ()) for p in packages}

    async def get(self, vulnerability_id: str) -> Vulnerability | None:
        if self.fail:
            raise UpstreamError(self.name, "caído")
        for vulns in self.by_package.values():
            for vuln in vulns:
                if vuln.matches(vulnerability_id):
                    return vuln
        return None


@dataclass
class FakeLicenseSource:
    name: str = "deps.dev"
    licenses: dict[str, str | None] = field(default_factory=dict)
    default: str | None = "MIT"
    fail: bool = False

    async def licenses_for(self, packages: Sequence[PackageRef]) -> Mapping[PackageRef, str | None]:
        if self.fail:
            raise UpstreamError(self.name, "caído")
        return {p: self.licenses.get(p.key, self.default) for p in packages}


@dataclass
class FakeNotifier:
    sent: list[tuple[Channel, Alert]] = field(default_factory=list)
    fail_urls: set[str] = field(default_factory=set)
    rejected_urls: set[str] = field(default_factory=set)

    async def validate(self, channel: Channel) -> None:
        if channel.url in self.rejected_urls:
            raise InvalidInput("destino rechazado")

    async def send(self, channel: Channel, alert: Alert) -> None:
        if channel.url in self.fail_urls:
            raise UpstreamError(channel.kind.value, "HTTP 500")
        self.sent.append((channel, alert))
