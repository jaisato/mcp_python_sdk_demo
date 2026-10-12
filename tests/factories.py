"""Factorías de objetos de dominio y del contenedor de pruebas."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta

from depsentinel.adapters.parsers.catalog import default_registry
from depsentinel.adapters.persistence.memory import MemoryStore, memory_uow_factory
from depsentinel.adapters.policies.codec import YamlPolicyCodec, load_builtin_policies
from depsentinel.adapters.rendering.renderer import JinjaReportRenderer
from depsentinel.adapters.schedule import CronScheduleCalculator
from depsentinel.application.security import ALL_SCOPES, Principal, Scope
from depsentinel.bootstrap import Container, Infrastructure, assemble
from depsentinel.config import Settings
from depsentinel.domain.model import (
    Action,
    Audit,
    AuditStatus,
    AuditTarget,
    Ecosystem,
    Finding,
    FindingKind,
    PackageAssessment,
    PackageRef,
    RiskScore,
    TargetKind,
    Verdict,
    Vulnerability,
)
from depsentinel.domain.severity import Severity
from tests.stubs.fakes import (
    T0,
    FakeLicenseSource,
    FakeNotifier,
    FakeRepositorySource,
    FakeVulnerabilitySource,
    FixedClock,
    SequentialIds,
)

ADMIN = Principal("admin-id", "admin", ALL_SCOPES)
READER = Principal("reader-id", "reader", frozenset({Scope.AUDITS_READ}))
NOBODY = Principal("nobody-id", "nobody", frozenset())

WEBAPP_MAIN = {
    "requirements.txt": "jinja2==2.10\nrequests==2.32.4\nflask>=2.0\n",
    "service/go.mod": "module x\n\nrequire github.com/gin-gonic/gin v1.6.0\n",
    "README.md": "# hola\n",
}


def vuln(
    vuln_id: str = "GHSA-aaaa-bbbb-cccc",
    severity: Severity = Severity.HIGH,
    *,
    aliases: tuple[str, ...] = (),
    fixed: tuple[str, ...] = ("2.0.0",),
    summary: str = "Fallo de prueba",
    score: float | None = None,
) -> Vulnerability:
    return Vulnerability(
        id=vuln_id, summary=summary, aliases=aliases, severity=severity, fixed_versions=fixed, cvss_score=score
    )


def pkg(name: str = "requests", version: str = "2.19.0", ecosystem: Ecosystem = Ecosystem.PYPI) -> PackageRef:
    return PackageRef(ecosystem, name, version)


def assessment(
    package: PackageRef | None = None, *vulns: Vulnerability, license: str | None = "MIT", dev: bool = False
) -> PackageAssessment:
    return PackageAssessment(
        package or pkg(), tuple(vulns), license, direct=True, dev=dev, manifests=("requirements.txt",)
    )


def finding(
    kind: FindingKind = FindingKind.VULNERABILITY,
    action: Action = Action.FAIL,
    severity: Severity = Severity.HIGH,
    package: PackageRef | None = None,
    vulnerability_id: str | None = "GHSA-aaaa-bbbb-cccc",
    waived_reason: str | None = None,
) -> Finding:
    target = package or pkg()
    return Finding(
        kind=kind,
        action=action,
        title=f"{vulnerability_id} en {target.name}",
        severity=severity,
        package=target,
        vulnerability_id=vulnerability_id,
        waived_reason=waived_reason,
    )


def audit(
    audit_id: str = "00000000-0000-4000-8000-000000000001",
    *,
    findings: tuple[Finding, ...] = (),
    packages: tuple[PackageAssessment, ...] = (),
    verdict: Verdict = Verdict.PASS,
    created_at: datetime = T0,
    target: AuditTarget | None = None,
    status: AuditStatus = AuditStatus.COMPLETED,
) -> Audit:
    return Audit(
        id=audit_id,
        target=target or AuditTarget(TargetKind.REPOSITORY, "acme/webapp", "main", "a" * 40),
        policy_name="default",
        created_at=created_at,
        status=status,
        verdict=verdict,
        risk=RiskScore(0, "A"),
        packages=packages,
        findings=findings,
    )


def make_settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "app_env": "test",
        "database_url": "postgresql+asyncpg://test:test@localhost:1/test",
        "public_base_url": "https://depsentinel.test",
        "watch_min_interval_minutes": 0,
        "log_json": False,
    }
    values.update(overrides)
    return Settings(**values)  # type: ignore[arg-type]


@dataclass
class Harness:
    """Contenedor real (todos los casos de uso) con dobles en los puertos externos."""

    container: Container
    store: MemoryStore
    repos: FakeRepositorySource
    vulns: FakeVulnerabilitySource
    licenses: FakeLicenseSource
    notifier: FakeNotifier
    clock: FixedClock
    ids: SequentialIds = field(default_factory=SequentialIds)


def build_harness(settings: Settings | None = None) -> Harness:
    store = MemoryStore()
    repos = FakeRepositorySource()
    vulns = FakeVulnerabilitySource()
    licenses = FakeLicenseSource()
    notifier = FakeNotifier()
    clock = FixedClock()
    ids = SequentialIds()
    codec = YamlPolicyCodec()
    parsers = default_registry()
    infra = Infrastructure(
        uow=memory_uow_factory(store),
        repositories=repos,
        vulnerabilities=vulns,
        licenses=licenses,
        notifier=notifier,
        renderer=JinjaReportRenderer(product_version="2.0.0-test"),
        schedule=CronScheduleCalculator(min_interval=timedelta(0)),
        parsers=parsers,
        policy_codec=codec,
        builtin_policies=load_builtin_policies(codec),
        clock=clock,
        ids=ids,
    )
    return Harness(assemble(settings or make_settings(), infra), store, repos, vulns, licenses, notifier, clock, ids)
