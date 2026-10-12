"""Consulta de paquetes sueltos y explicación de vulnerabilidades."""

from __future__ import annotations

import asyncio
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from depsentinel.application.errors import InvalidInput, NotFound, UpstreamError
from depsentinel.application.ports import Clock, LicenseSource, VulnerabilitySource
from depsentinel.application.security import Principal, Scope
from depsentinel.application.use_cases.policies import PolicyService
from depsentinel.domain.errors import DomainError
from depsentinel.domain.model import (
    Ecosystem,
    Finding,
    PackageAssessment,
    PackageRef,
    Verdict,
    Vulnerability,
)
from depsentinel.domain.scoring import decide_verdict

VULN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,99}$")


@dataclass(frozen=True, slots=True)
class Lookup:
    vulnerabilities: Mapping[PackageRef, tuple[Vulnerability, ...]]
    licenses: Mapping[PackageRef, str | None]
    warnings: tuple[str, ...]
    vulnerabilities_ok: bool
    licenses_ok: bool

    @property
    def degraded(self) -> bool:
        return not (self.vulnerabilities_ok and self.licenses_ok)


class PackageIntelligence:
    """Consulta OSV y deps.dev en paralelo. Si una fuente cae, la otra sigue y el resultado queda degradado."""

    def __init__(self, vulnerabilities: VulnerabilitySource, licenses: LicenseSource) -> None:
        self._vulnerabilities = vulnerabilities
        self._licenses = licenses

    async def lookup(self, packages: Sequence[PackageRef]) -> Lookup:
        if not packages:
            return Lookup({}, {}, (), vulnerabilities_ok=True, licenses_ok=True)
        warnings: list[str] = []

        async def vulns() -> tuple[Mapping[PackageRef, tuple[Vulnerability, ...]], bool]:
            try:
                return await self._vulnerabilities.vulnerabilities_for(packages), True
            except UpstreamError as exc:
                warnings.append(f"Vulnerabilidades no disponibles ({exc.message}); el resultado es parcial.")
                return {}, False

        async def licenses() -> tuple[Mapping[PackageRef, str | None], bool]:
            try:
                return await self._licenses.licenses_for(packages), True
            except UpstreamError as exc:
                warnings.append(f"Licencias no disponibles ({exc.message}); no se han evaluado.")
                return {}, False

        async with asyncio.TaskGroup() as group:
            vuln_task = group.create_task(vulns())
            license_task = group.create_task(licenses())
        vuln_map, vulns_ok = vuln_task.result()
        license_map, licenses_ok = license_task.result()
        return Lookup(vuln_map, license_map, tuple(warnings), vulns_ok, licenses_ok)

    async def get_vulnerability(self, vulnerability_id: str) -> Vulnerability | None:
        return await self._vulnerabilities.get(vulnerability_id)


@dataclass(frozen=True, slots=True)
class PackageReport:
    assessment: PackageAssessment
    findings: tuple[Finding, ...]
    verdict: Verdict
    policy_name: str
    warnings: tuple[str, ...] = ()


class PackageService:
    def __init__(self, intelligence: PackageIntelligence, policies: PolicyService, clock: Clock) -> None:
        self._intelligence = intelligence
        self._policies = policies
        self._clock = clock

    async def check(
        self, principal: Principal, ecosystem: str, name: str, version: str, policy: str = "default"
    ) -> PackageReport:
        principal.require(Scope.AUDITS_READ)
        try:
            ref = PackageRef(Ecosystem.parse(ecosystem), name, version)
        except DomainError as exc:
            raise InvalidInput(str(exc)) from None
        rules = await self._policies.resolve(policy)
        lookup = await self._intelligence.lookup([ref])
        assessment = PackageAssessment(
            package=ref,
            vulnerabilities=lookup.vulnerabilities.get(ref, ()),
            license=lookup.licenses.get(ref),
        )
        findings = rules.evaluate([assessment], today=self._clock.now().date(), check_licenses=lookup.licenses_ok)
        return PackageReport(
            assessment=assessment,
            findings=findings,
            verdict=decide_verdict(findings, degraded=lookup.degraded),
            policy_name=rules.name,
            warnings=lookup.warnings,
        )

    async def explain(self, principal: Principal, vulnerability_id: str) -> Vulnerability:
        principal.require(Scope.AUDITS_READ)
        ident = vulnerability_id.strip()
        if not VULN_ID_RE.match(ident):
            raise InvalidInput(f"identificador de vulnerabilidad no válido: {vulnerability_id!r}")
        vulnerability = await self._intelligence.get_vulnerability(ident)
        if vulnerability is None:
            raise NotFound(f"no existe la vulnerabilidad {ident} en OSV")
        return vulnerability
