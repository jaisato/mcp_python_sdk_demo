"""Modelo de dominio: paquetes, manifiestos, vulnerabilidades, hallazgos y el agregado ``Audit``."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from urllib.parse import quote

from depsentinel.domain.errors import InvalidPackage, InvalidRepository
from depsentinel.domain.severity import Severity

# --------------------------------------------------------------------------- ecosistemas


class Ecosystem(StrEnum):
    """Ecosistemas soportados. El valor es el nombre que usa OSV."""

    PYPI = "PyPI"
    NPM = "npm"
    GO = "Go"

    @property
    def slug(self) -> str:
        """Nombre corto y estable (``pypi``, ``npm``, ``go``): URLs, claves y deps.dev."""
        return _SLUGS[self]

    @property
    def purl_type(self) -> str:
        return _PURL_TYPES[self]

    @classmethod
    def parse(cls, value: str) -> Ecosystem:
        key = value.strip().lower()
        try:
            return _ECOSYSTEM_ALIASES[key]
        except KeyError:
            supported = ", ".join(e.slug for e in cls)
            raise InvalidPackage(f"ecosistema no soportado: {value!r} (soportados: {supported})") from None


_SLUGS = {Ecosystem.PYPI: "pypi", Ecosystem.NPM: "npm", Ecosystem.GO: "go"}
_PURL_TYPES = {Ecosystem.PYPI: "pypi", Ecosystem.NPM: "npm", Ecosystem.GO: "golang"}
_ECOSYSTEM_ALIASES = {
    "pypi": Ecosystem.PYPI,
    "python": Ecosystem.PYPI,
    "pip": Ecosystem.PYPI,
    "npm": Ecosystem.NPM,
    "node": Ecosystem.NPM,
    "go": Ecosystem.GO,
    "golang": Ecosystem.GO,
}

_PEP503_SEPARATORS = re.compile(r"[-_.]+")
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_MAX_NAME = 214
_MAX_VERSION = 128


def normalize_package_name(ecosystem: Ecosystem, name: str) -> str:
    """Nombre canónico: PEP 503 en PyPI (``Foo_Bar`` -> ``foo-bar``); npm y Go se respetan tal cual."""
    clean = name.strip()
    if ecosystem is Ecosystem.PYPI:
        return _PEP503_SEPARATORS.sub("-", clean).lower()
    return clean


def _check_text(kind: str, value: str, max_len: int) -> None:
    if not value or len(value) > max_len or _CONTROL_CHARS.search(value) or value != value.strip():
        raise InvalidPackage(f"{kind} de paquete no válido: {value!r}")


# --------------------------------------------------------------------------- repositorios

# Un usuario u organización de GitHub tiene 1-39 caracteres alfanuméricos o guiones; un repositorio admite
# además punto y guion bajo, hasta 100.
_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_REF_RE = re.compile(r"^[A-Za-z0-9._/@+-]{1,255}$")


@dataclass(frozen=True, slots=True)
class RepositorySlug:
    """Repositorio ``owner/repo`` validado ANTES de interpolarlo en rutas de la API de GitHub.

    Heredado de la demo v1: owner/repo se interpolaban en la URL y, como las peticiones llevan el token del
    servidor, un ``owner='..'`` con ``repo='user'`` apuntaba a ``/user`` (el perfil privado del dueño del token).
    Validar con la gramática de GitHub es suficiente: sus caracteres legales no tienen significado en una URL.
    """

    owner: str
    name: str

    def __post_init__(self) -> None:
        if not _OWNER_RE.match(self.owner):
            raise InvalidRepository(f"owner no válido: {self.owner!r}")
        if not _REPO_RE.match(self.name) or self.name in {".", ".."}:
            raise InvalidRepository(f"repo no válido: {self.name!r}")

    @classmethod
    def parse(cls, value: str) -> RepositorySlug:
        text = value.strip()
        if text.startswith("https://github.com/"):
            text = text.removeprefix("https://github.com/").removesuffix(".git").strip("/")
        owner, sep, name = text.partition("/")
        if not sep or "/" in name:
            raise InvalidRepository(f"se esperaba 'owner/repo': {value!r}")
        return cls(owner, name)

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.name}"

    def __str__(self) -> str:
        return self.full_name


def validate_git_ref(ref: str) -> str:
    """Rama, tag o SHA. Se rechazan ``..``, rutas absolutas y caracteres con significado en una URL."""
    value = ref.strip()
    if (
        not _REF_RE.match(value)
        or ".." in value
        or "//" in value
        or value.startswith(("/", "-", "."))
        or value.endswith(("/", ".lock", "."))
    ):
        raise InvalidRepository(f"referencia git no válida: {ref!r}")
    return value


# --------------------------------------------------------------------------- paquetes


@dataclass(frozen=True, slots=True, order=True)
class PackageRef:
    """Versión concreta de un paquete: la unidad que se consulta en OSV y deps.dev."""

    ecosystem: Ecosystem
    name: str
    version: str

    def __post_init__(self) -> None:
        _check_text("nombre", self.name, _MAX_NAME)
        _check_text("versión", self.version, _MAX_VERSION)
        object.__setattr__(self, "name", normalize_package_name(self.ecosystem, self.name))

    @property
    def key(self) -> str:
        return f"{self.ecosystem.slug}:{self.name}@{self.version}"

    @property
    def coordinate(self) -> str:
        """Identidad sin versión (``pypi:requests``): se usa para comparar auditorías y en excepciones."""
        return f"{self.ecosystem.slug}:{self.name}"

    @property
    def purl(self) -> str:
        """Package URL (https://github.com/package-url/purl-spec)."""
        if self.ecosystem is Ecosystem.NPM and self.name.startswith("@") and "/" in self.name:
            scope, _, base = self.name.partition("/")
            path = f"{quote(scope, safe='')}/{quote(base, safe='')}"
        elif self.ecosystem is Ecosystem.GO:
            path = quote(self.name, safe="/")
        else:
            path = quote(self.name, safe="")
        return f"pkg:{self.ecosystem.purl_type}/{path}@{quote(self.version, safe='')}"

    @classmethod
    def parse(cls, text: str) -> PackageRef:
        """``pypi:requests@2.31.0``, ``npm:@babel/core@7.24.0`` o ``go:github.com/x/y@v1.2.3``."""
        eco, sep, rest = text.strip().partition(":")
        at = rest.rfind("@")
        if not sep or at <= 0:
            raise InvalidPackage(f"se esperaba 'ecosistema:nombre@versión': {text!r}")
        return cls(Ecosystem.parse(eco), rest[:at], rest[at + 1 :])

    def __str__(self) -> str:
        return self.key


@dataclass(frozen=True, slots=True)
class Dependency:
    """Dependencia declarada en un manifiesto. ``version`` es ``None`` si no está fijada (un rango)."""

    ecosystem: Ecosystem
    name: str
    version: str | None
    requirement: str
    manifest: str
    direct: bool = True
    dev: bool = False

    def __post_init__(self) -> None:
        _check_text("nombre", self.name, _MAX_NAME)
        if self.version is not None:
            # Aquí, y no solo en PackageRef: una versión vacía o con espacios en un lockfile pasaba el parser y
            # la auditoría entera fallaba después, al agregar los paquetes.
            _check_text("versión", self.version, _MAX_VERSION)
        object.__setattr__(self, "name", normalize_package_name(self.ecosystem, self.name))

    @property
    def pinned(self) -> bool:
        return self.version is not None

    @property
    def coordinate(self) -> str:
        return f"{self.ecosystem.slug}:{self.name}"

    def package(self) -> PackageRef | None:
        return PackageRef(self.ecosystem, self.name, self.version) if self.version is not None else None


class ManifestKind(StrEnum):
    LOCKFILE = "lockfile"
    MANIFEST = "manifest"


@dataclass(frozen=True, slots=True)
class Manifest:
    """Fichero de dependencias ya interpretado. Un lockfile fija el árbol completo; un manifiesto, no."""

    path: str
    ecosystem: Ecosystem
    kind: ManifestKind
    dependencies: tuple[Dependency, ...]
    # Líneas o entradas que el parser no pudo interpretar y se omitieron (se muestran en la auditoría).
    warnings: tuple[str, ...] = ()

    @property
    def directory(self) -> str:
        head, _, _ = self.path.rpartition("/")
        return head


# --------------------------------------------------------------------------- vulnerabilidades


@dataclass(frozen=True, slots=True)
class Vulnerability:
    """Aviso de seguridad tal como lo publica OSV (datos de terceros: no confiables)."""

    id: str
    summary: str = ""
    details: str = ""
    aliases: tuple[str, ...] = ()
    severity: Severity = Severity.UNKNOWN
    cvss_score: float | None = None
    cvss_vector: str | None = None
    fixed_versions: tuple[str, ...] = ()
    references: tuple[str, ...] = ()
    cwe_ids: tuple[str, ...] = ()
    published: datetime | None = None
    modified: datetime | None = None

    @property
    def identifiers(self) -> frozenset[str]:
        return frozenset(i.upper() for i in (self.id, *self.aliases))

    @property
    def cve_ids(self) -> tuple[str, ...]:
        return tuple(sorted(i for i in (self.id, *self.aliases) if i.upper().startswith("CVE-")))

    @property
    def url(self) -> str:
        return f"https://osv.dev/vulnerability/{quote(self.id, safe='')}"

    def matches(self, identifier: str) -> bool:
        return identifier.strip().upper() in self.identifiers


@dataclass(frozen=True, slots=True)
class PackageAssessment:
    """Resultado de cruzar una versión de paquete con OSV (vulnerabilidades) y deps.dev (licencia)."""

    package: PackageRef
    vulnerabilities: tuple[Vulnerability, ...] = ()
    license: str | None = None
    direct: bool = True
    dev: bool = False
    manifests: tuple[str, ...] = ()

    @property
    def max_severity(self) -> Severity:
        return max((v.severity for v in self.vulnerabilities), key=lambda s: s.rank, default=Severity.NONE)


# --------------------------------------------------------------------------- hallazgos y veredicto


class FindingKind(StrEnum):
    VULNERABILITY = "vulnerability"
    LICENSE_DENIED = "license_denied"
    LICENSE_NOT_ALLOWED = "license_not_allowed"
    LICENSE_UNKNOWN = "license_unknown"
    UNPINNED = "unpinned_dependency"
    MISSING_LOCKFILE = "missing_lockfile"


class Action(StrEnum):
    """Qué hace la política con un hallazgo: bloquear, avisar, informar o ignorarlo."""

    FAIL = "fail"
    WARN = "warn"
    INFO = "info"
    IGNORE = "ignore"

    @property
    def rank(self) -> int:
        return {Action.IGNORE: 0, Action.INFO: 1, Action.WARN: 2, Action.FAIL: 3}[self]

    @classmethod
    def parse(cls, value: str) -> Action:
        return cls(value.strip().lower())


@dataclass(frozen=True, slots=True)
class Finding:
    kind: FindingKind
    action: Action
    title: str
    severity: Severity = Severity.NONE
    package: PackageRef | None = None
    manifest: str | None = None
    vulnerability_id: str | None = None
    detail: str = ""
    fixed_versions: tuple[str, ...] = ()
    waived_reason: str | None = None
    # Identidad sin versión para hallazgos que no tienen un PackageRef (dependencia sin fijar, lockfile ausente).
    subject: str | None = None

    @property
    def waived(self) -> bool:
        return self.waived_reason is not None

    @property
    def key(self) -> str:
        """Huella estable SIN versión: subir de una versión vulnerable a otra con el mismo CVE no es "nuevo"."""
        target = self.package.coordinate if self.package else (self.subject or "")
        return f"{self.kind.value}|{target}|{self.vulnerability_id or ''}|{self.manifest or ''}"

    @property
    def blocking(self) -> bool:
        return self.action is Action.FAIL


class Verdict(StrEnum):
    PASS = "pass"  # noqa: S105 - veredicto, no una contraseña
    WARN = "warn"
    FAIL = "fail"

    @property
    def rank(self) -> int:
        return {Verdict.PASS: 0, Verdict.WARN: 1, Verdict.FAIL: 2}[self]


class AuditStatus(StrEnum):
    COMPLETED = "completed"
    # Alguna fuente externa falló: el resultado es parcial y nunca puede ser un "verde".
    DEGRADED = "degraded"


class TargetKind(StrEnum):
    REPOSITORY = "repository"
    MANIFEST = "manifest"
    DIRECTORY = "directory"


@dataclass(frozen=True, slots=True)
class AuditTarget:
    kind: TargetKind
    name: str
    ref: str | None = None
    commit_sha: str | None = None

    @property
    def label(self) -> str:
        if self.kind is TargetKind.REPOSITORY and self.ref:
            return f"{self.name}@{self.ref}"
        return self.name


@dataclass(frozen=True, slots=True)
class ManifestInfo:
    path: str
    ecosystem: Ecosystem
    kind: ManifestKind
    dependency_count: int


@dataclass(frozen=True, slots=True)
class RiskScore:
    score: int
    grade: str


@dataclass(frozen=True, slots=True)
class SeverityCounts:
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    unknown: int = 0

    @property
    def total(self) -> int:
        return self.critical + self.high + self.medium + self.low + self.unknown


@dataclass(frozen=True, slots=True)
class Audit:
    """Agregado raíz: el resultado inmutable de auditar un objetivo con una política."""

    id: str
    target: AuditTarget
    policy_name: str
    created_at: datetime
    status: AuditStatus
    verdict: Verdict
    risk: RiskScore
    manifests: tuple[ManifestInfo, ...] = ()
    packages: tuple[PackageAssessment, ...] = ()
    findings: tuple[Finding, ...] = ()
    warnings: tuple[str, ...] = ()
    duration_ms: int = 0
    include_dev: bool = False

    @property
    def vulnerability_counts(self) -> SeverityCounts:
        """Vulnerabilidades únicas (paquete + id) no exoneradas por severidad."""
        counter: Counter[Severity] = Counter(
            f.severity for f in self.findings if f.kind is FindingKind.VULNERABILITY and not f.waived
        )
        return SeverityCounts(
            critical=counter[Severity.CRITICAL],
            high=counter[Severity.HIGH],
            medium=counter[Severity.MEDIUM],
            low=counter[Severity.LOW] + counter[Severity.NONE],
            unknown=counter[Severity.UNKNOWN],
        )

    @property
    def vulnerable_package_count(self) -> int:
        return sum(1 for p in self.packages if p.vulnerabilities)

    def findings_by_priority(self) -> tuple[Finding, ...]:
        return tuple(
            sorted(
                self.findings,
                key=lambda f: (-f.action.rank, -f.severity.rank, f.package.key if f.package else "", f.title),
            )
        )


@dataclass(frozen=True, slots=True)
class AuditSummary:
    """Proyección ligera de ``Audit`` para listados (no carga paquetes ni hallazgos)."""

    id: str
    target: AuditTarget
    policy_name: str
    created_at: datetime
    status: AuditStatus
    verdict: Verdict
    risk: RiskScore
    counts: SeverityCounts = field(default_factory=SeverityCounts)
    package_count: int = 0

    @classmethod
    def of(cls, audit: Audit) -> AuditSummary:
        return cls(
            id=audit.id,
            target=audit.target,
            policy_name=audit.policy_name,
            created_at=audit.created_at,
            status=audit.status,
            verdict=audit.verdict,
            risk=audit.risk,
            counts=audit.vulnerability_counts,
            package_count=len(audit.packages),
        )
