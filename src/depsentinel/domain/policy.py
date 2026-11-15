"""Políticas de auditoría: umbrales de severidad, licencias, higiene y excepciones con caducidad.

Una política se define como un mapeo (YAML o JSON en los adaptadores) y se valida aquí de forma estricta: una
clave desconocida es un error, porque un error tipográfico en una política de seguridad no debe ignorarse.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime

from depsentinel.domain import spdx
from depsentinel.domain.errors import DomainError, InvalidPolicy
from depsentinel.domain.model import (
    Action,
    Dependency,
    Ecosystem,
    Finding,
    FindingKind,
    PackageAssessment,
    Vulnerability,
    normalize_package_name,
)
from depsentinel.domain.severity import Severity

POLICY_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
_MAX_LIST = 500


@dataclass(frozen=True, slots=True)
class PolicyException:
    """Excepción documentada: acepta un riesgo concreto con un motivo y, opcionalmente, una caducidad."""

    reason: str
    vulnerability_id: str | None = None
    package: str | None = None
    expires: date | None = None

    def is_active(self, today: date) -> bool:
        return self.expires is None or today <= self.expires

    def covers(self, coordinate: str | None, vulnerability: Vulnerability | None) -> bool:
        if self.package and coordinate != self.package:
            return False
        if self.vulnerability_id:
            return vulnerability is not None and vulnerability.matches(self.vulnerability_id)
        return True


@dataclass(frozen=True, slots=True)
class VulnerabilityRules:
    fail_on: Severity | None = Severity.HIGH
    warn_on: Severity | None = Severity.MEDIUM
    unknown_severity_as: Severity = Severity.MEDIUM

    def effective(self, severity: Severity) -> Severity:
        return self.unknown_severity_as if severity is Severity.UNKNOWN else severity

    def action_for(self, severity: Severity) -> Action:
        effective = self.effective(severity)
        if self.fail_on is not None and effective.at_least(self.fail_on):
            return Action.FAIL
        if self.warn_on is not None and effective.at_least(self.warn_on):
            return Action.WARN
        return Action.INFO


@dataclass(frozen=True, slots=True)
class LicenseRules:
    allow: frozenset[str] = frozenset()
    deny: frozenset[str] = frozenset()
    on_denied: Action = Action.FAIL
    on_not_allowed: Action = Action.WARN
    on_unknown: Action = Action.WARN


@dataclass(frozen=True, slots=True)
class HygieneRules:
    unpinned: Action = Action.WARN
    missing_lockfile: Action = Action.WARN
    include_dev: bool = False


@dataclass(frozen=True, slots=True)
class Policy:
    name: str
    description: str = ""
    vulnerabilities: VulnerabilityRules = field(default_factory=VulnerabilityRules)
    licenses: LicenseRules = field(default_factory=LicenseRules)
    hygiene: HygieneRules = field(default_factory=HygieneRules)
    ignore_packages: frozenset[str] = frozenset()
    exceptions: tuple[PolicyException, ...] = ()

    def __post_init__(self) -> None:
        if not POLICY_NAME_RE.match(self.name):
            raise InvalidPolicy("name", "solo minúsculas, dígitos, '-' y '_' (máx. 63)")

    # ----------------------------------------------------------------- evaluación

    def is_ignored(self, coordinate: str) -> bool:
        return coordinate in self.ignore_packages

    def _exception_for(
        self, coordinate: str | None, vulnerability: Vulnerability | None, today: date
    ) -> PolicyException | None:
        """La primera excepción vigente que encaje; si solo encajan caducadas, la primera de ellas (para avisar).

        Una caducada no tapa a una vigente: renovar una excepción añadiendo otra con la nueva fecha es habitual, y
        una excepción por paquete caducada no debe anular la de un CVE concreto que sigue en vigor."""
        expired: PolicyException | None = None
        for exception in self.exceptions:
            if not exception.covers(coordinate, vulnerability):
                continue
            if exception.is_active(today):
                return exception
            expired = expired or exception
        return expired

    def _apply_exception(
        self, action: Action, coordinate: str | None, vulnerability: Vulnerability | None, today: date
    ) -> tuple[Action, str | None, str]:
        """Devuelve (acción, motivo de exoneración, nota) aplicando la excepción que encaje (ver ``_exception_for``)."""
        exception = self._exception_for(coordinate, vulnerability, today)
        if exception is None:
            return action, None, ""
        if exception.is_active(today):
            return Action.INFO, exception.reason, ""
        return action, None, f" La excepción ({exception.reason}) caducó el {exception.expires}."

    def evaluate(
        self,
        packages: Sequence[PackageAssessment],
        unpinned: Sequence[Dependency] = (),
        missing_lockfiles: Sequence[tuple[str, Ecosystem]] = (),
        *,
        today: date,
        check_licenses: bool = True,
    ) -> tuple[Finding, ...]:
        """Genera los hallazgos. ``check_licenses=False`` cuando la fuente de licencias falló: sin datos no se
        acusa a cada paquete de "licencia desconocida" (la auditoría ya queda degradada)."""
        findings: list[Finding] = []
        for assessment in packages:
            if self.is_ignored(assessment.package.coordinate):
                continue
            findings.extend(self._vulnerability_findings(assessment, today))
            license_finding = self._license_finding(assessment, today) if check_licenses else None
            if license_finding is not None:
                findings.append(license_finding)
        findings.extend(self._hygiene_findings(unpinned, missing_lockfiles))
        return tuple(findings)

    def _vulnerability_findings(self, assessment: PackageAssessment, today: date) -> Iterable[Finding]:
        pkg = assessment.package
        for vuln in assessment.vulnerabilities:
            base = self.vulnerabilities.action_for(vuln.severity)
            action, waived, note = self._apply_exception(base, pkg.coordinate, vuln, today)
            fixed = f" Corregida en: {', '.join(vuln.fixed_versions)}." if vuln.fixed_versions else ""
            yield Finding(
                kind=FindingKind.VULNERABILITY,
                action=action,
                title=f"{vuln.id} en {pkg.name} {pkg.version}",
                severity=vuln.severity,
                package=pkg,
                vulnerability_id=vuln.id,
                detail=(vuln.summary or "Sin resumen publicado.") + fixed + note,
                fixed_versions=vuln.fixed_versions,
                waived_reason=waived,
            )

    def _license_finding(self, assessment: PackageAssessment, today: date) -> Finding | None:
        rules = self.licenses
        result = spdx.evaluate(assessment.license, allow=rules.allow, deny=rules.deny)
        if result.status is spdx.LicenseStatus.ALLOWED:
            return None
        kind, base, label = {
            spdx.LicenseStatus.DENIED: (FindingKind.LICENSE_DENIED, rules.on_denied, "denegada"),
            spdx.LicenseStatus.NOT_ALLOWED: (
                FindingKind.LICENSE_NOT_ALLOWED,
                rules.on_not_allowed,
                "no permitida",
            ),
            spdx.LicenseStatus.UNKNOWN: (FindingKind.LICENSE_UNKNOWN, rules.on_unknown, "desconocida"),
        }[result.status]
        if base is Action.IGNORE:
            return None
        pkg = assessment.package
        action, waived, note = self._apply_exception(base, pkg.coordinate, None, today)
        shown = assessment.license or "sin licencia declarada"
        offending = f" Problema: {', '.join(result.offending)}." if result.offending else ""
        return Finding(
            kind=kind,
            action=action,
            title=f"Licencia {label} en {pkg.name} {pkg.version}: {shown}",
            package=pkg,
            detail=f"Licencia declarada: {shown}.{offending}{note}",
            waived_reason=waived,
        )

    def _hygiene_findings(
        self, unpinned: Sequence[Dependency], missing_lockfiles: Sequence[tuple[str, Ecosystem]]
    ) -> Iterable[Finding]:
        if self.hygiene.unpinned is not Action.IGNORE:
            for dep in unpinned:
                if self.is_ignored(dep.coordinate):
                    continue
                yield Finding(
                    kind=FindingKind.UNPINNED,
                    action=self.hygiene.unpinned,
                    title=f"Dependencia sin fijar: {dep.name} {dep.requirement or '(cualquier versión)'}",
                    manifest=dep.manifest,
                    subject=dep.coordinate,
                    detail="Sin versión exacta no se puede auditar: fíjala o usa un lockfile.",
                )
        if self.hygiene.missing_lockfile is not Action.IGNORE:
            for directory, ecosystem in missing_lockfiles:
                where = directory or "."
                yield Finding(
                    kind=FindingKind.MISSING_LOCKFILE,
                    action=self.hygiene.missing_lockfile,
                    title=f"Sin lockfile de {ecosystem.value} en {where}",
                    manifest=where,
                    subject=ecosystem.slug,
                    detail="Las dependencias transitivas no están fijadas y no se pueden auditar.",
                )

    # ----------------------------------------------------------------- (de)serialización

    @classmethod
    def from_mapping(cls, data: object) -> Policy:
        root = _mapping(data, "")
        _no_unknown(
            root,
            "",
            {
                "name",
                "description",
                "vulnerabilities",
                "licenses",
                "hygiene",
                "ignore_packages",
                "exceptions",
            },
        )
        name = _string(root.get("name"), "name")
        description = _string(root.get("description", ""), "description", allow_empty=True)

        vuln_map = _mapping(root.get("vulnerabilities", {}), "vulnerabilities")
        _no_unknown(vuln_map, "vulnerabilities", {"fail_on", "warn_on", "unknown_severity_as"})
        defaults = VulnerabilityRules()
        fail_on = _threshold(vuln_map.get("fail_on", defaults.fail_on), "vulnerabilities.fail_on")
        warn_on = _threshold(vuln_map.get("warn_on", defaults.warn_on), "vulnerabilities.warn_on")
        unknown_as = _threshold(
            vuln_map.get("unknown_severity_as", defaults.unknown_severity_as),
            "vulnerabilities.unknown_severity_as",
        )
        if unknown_as is None:
            raise InvalidPolicy("vulnerabilities.unknown_severity_as", "debe ser una severidad")
        if fail_on is not None and warn_on is not None and warn_on.rank > fail_on.rank:
            raise InvalidPolicy("vulnerabilities.warn_on", "no puede ser más alto que fail_on")

        lic_map = _mapping(root.get("licenses", {}), "licenses")
        _no_unknown(lic_map, "licenses", {"allow", "deny", "on_denied", "on_not_allowed", "on_unknown"})
        allow = frozenset(spdx.normalize_listed(x) for x in _strings(lic_map.get("allow", []), "licenses.allow"))
        deny = frozenset(spdx.normalize_listed(x) for x in _strings(lic_map.get("deny", []), "licenses.deny"))
        overlap = {a.upper() for a in allow} & {d.upper() for d in deny}
        if overlap:
            raise InvalidPolicy("licenses", f"licencias a la vez permitidas y denegadas: {', '.join(sorted(overlap))}")
        lic_defaults = LicenseRules()

        hyg_map = _mapping(root.get("hygiene", {}), "hygiene")
        _no_unknown(hyg_map, "hygiene", {"unpinned", "missing_lockfile", "include_dev"})
        include_dev = hyg_map.get("include_dev", False)
        if not isinstance(include_dev, bool):
            raise InvalidPolicy("hygiene.include_dev", "debe ser true o false")
        hyg_defaults = HygieneRules()

        return cls(
            name=name,
            description=description,
            vulnerabilities=VulnerabilityRules(fail_on, warn_on, unknown_as),
            licenses=LicenseRules(
                allow=allow,
                deny=deny,
                on_denied=_action(lic_map.get("on_denied", lic_defaults.on_denied), "licenses.on_denied"),
                on_not_allowed=_action(
                    lic_map.get("on_not_allowed", lic_defaults.on_not_allowed), "licenses.on_not_allowed"
                ),
                on_unknown=_action(lic_map.get("on_unknown", lic_defaults.on_unknown), "licenses.on_unknown"),
            ),
            hygiene=HygieneRules(
                unpinned=_action(hyg_map.get("unpinned", hyg_defaults.unpinned), "hygiene.unpinned"),
                missing_lockfile=_action(
                    hyg_map.get("missing_lockfile", hyg_defaults.missing_lockfile), "hygiene.missing_lockfile"
                ),
                include_dev=include_dev,
            ),
            ignore_packages=frozenset(
                _coordinate(x, f"ignore_packages[{i}]")
                for i, x in enumerate(_strings(root.get("ignore_packages", []), "ignore_packages"))
            ),
            exceptions=tuple(_exceptions(root.get("exceptions", []))),
        )

    def to_mapping(self) -> dict[str, object]:
        def sev(value: Severity | None) -> str:
            return value.value if value is not None else "never"

        return {
            "name": self.name,
            "description": self.description,
            "vulnerabilities": {
                "fail_on": sev(self.vulnerabilities.fail_on),
                "warn_on": sev(self.vulnerabilities.warn_on),
                "unknown_severity_as": self.vulnerabilities.unknown_severity_as.value,
            },
            "licenses": {
                "allow": sorted(self.licenses.allow),
                "deny": sorted(self.licenses.deny),
                "on_denied": self.licenses.on_denied.value,
                "on_not_allowed": self.licenses.on_not_allowed.value,
                "on_unknown": self.licenses.on_unknown.value,
            },
            "hygiene": {
                "unpinned": self.hygiene.unpinned.value,
                "missing_lockfile": self.hygiene.missing_lockfile.value,
                "include_dev": self.hygiene.include_dev,
            },
            "ignore_packages": sorted(self.ignore_packages),
            "exceptions": [
                {
                    k: v
                    for k, v in {
                        "id": e.vulnerability_id,
                        "package": e.package,
                        "reason": e.reason,
                        "expires": e.expires.isoformat() if e.expires else None,
                    }.items()
                    if v is not None
                }
                for e in self.exceptions
            ],
        }


# --------------------------------------------------------------------------- validación


def _mapping(value: object, path: str) -> Mapping[str, object]:
    if not isinstance(value, Mapping) or not all(isinstance(k, str) for k in value):
        raise InvalidPolicy(path, "se esperaba un objeto")
    return value


def _no_unknown(value: Mapping[str, object], path: str, allowed: set[str]) -> None:
    unknown = sorted(set(value) - allowed)
    if unknown:
        prefix = f"{path}." if path else ""
        raise InvalidPolicy(f"{prefix}{unknown[0]}", f"clave desconocida (permitidas: {', '.join(sorted(allowed))})")


def _string(value: object, path: str, *, allow_empty: bool = False, max_len: int = 1000) -> str:
    if not isinstance(value, str) or (not allow_empty and not value.strip()) or len(value) > max_len:
        raise InvalidPolicy(path, "se esperaba un texto no vacío" if not allow_empty else "se esperaba un texto")
    return value.strip()


def _strings(value: object, path: str) -> list[str]:
    if not isinstance(value, list) or len(value) > _MAX_LIST:
        raise InvalidPolicy(path, f"se esperaba una lista (máx. {_MAX_LIST})")
    return [_string(item, f"{path}[{i}]", max_len=200) for i, item in enumerate(value)]


def _threshold(value: object, path: str) -> Severity | None:
    if value is None or (isinstance(value, str) and value.strip().lower() in {"never", "none"}):
        return None
    if isinstance(value, Severity):
        return value
    severity = Severity.parse(value) if isinstance(value, str) else Severity.UNKNOWN
    if severity is Severity.UNKNOWN:
        raise InvalidPolicy(path, "usa critical, high, medium, low o never")
    return severity


def _action(value: object, path: str) -> Action:
    if isinstance(value, Action):
        return value
    try:
        if isinstance(value, str):
            return Action.parse(value)
    except ValueError:
        pass
    raise InvalidPolicy(path, "usa fail, warn, info o ignore")


def _coordinate(value: str, path: str) -> str:
    eco, sep, name = value.partition(":")
    if not sep or not name.strip():
        raise InvalidPolicy(path, "se esperaba 'ecosistema:nombre' (p. ej. pypi:requests)")
    try:
        ecosystem = Ecosystem.parse(eco)
    except DomainError as exc:
        raise InvalidPolicy(path, str(exc)) from None
    return f"{ecosystem.slug}:{normalize_package_name(ecosystem, name)}"


def _date(value: object, path: str) -> date | None:
    if value is None:
        return None
    # YAML convierte ``2026-12-31 10:00`` en datetime, que también es un date: compararlo con la fecha de hoy
    # lanzaba TypeError en cada auditoría. Cuenta el día.
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str):
        try:
            return date.fromisoformat(value.strip())
        except ValueError:
            pass
    raise InvalidPolicy(path, "se esperaba una fecha AAAA-MM-DD")


def _exceptions(value: object) -> Iterable[PolicyException]:
    if not isinstance(value, list) or len(value) > _MAX_LIST:
        raise InvalidPolicy("exceptions", f"se esperaba una lista (máx. {_MAX_LIST})")
    for i, item in enumerate(value):
        path = f"exceptions[{i}]"
        entry = _mapping(item, path)
        _no_unknown(entry, path, {"id", "package", "reason", "expires"})
        vuln_id = entry.get("id")
        package = entry.get("package")
        if vuln_id is None and package is None:
            raise InvalidPolicy(path, "indica 'id' (CVE/GHSA/...) y/o 'package'")
        yield PolicyException(
            reason=_string(entry.get("reason"), f"{path}.reason"),
            vulnerability_id=_string(vuln_id, f"{path}.id", max_len=100).upper() if vuln_id is not None else None,
            package=_coordinate(_string(package, f"{path}.package"), f"{path}.package")
            if package is not None
            else None,
            expires=_date(entry.get("expires"), f"{path}.expires"),
        )
