"""Comparación de auditorías: qué cambia en la cadena de suministro entre dos refs o dos ejecuciones."""

from __future__ import annotations

from dataclasses import dataclass

from depsentinel.domain.model import Action, Audit, Finding, Verdict


@dataclass(frozen=True, slots=True)
class PackageChange:
    coordinate: str
    before: str | None
    after: str | None


@dataclass(frozen=True, slots=True)
class LicenseChange:
    coordinate: str
    before: str | None
    after: str | None


@dataclass(frozen=True, slots=True)
class AuditDiff:
    base_id: str | None
    head_id: str
    base_verdict: Verdict | None
    head_verdict: Verdict
    new_findings: tuple[Finding, ...] = ()
    resolved_findings: tuple[Finding, ...] = ()
    added: tuple[PackageChange, ...] = ()
    removed: tuple[PackageChange, ...] = ()
    updated: tuple[PackageChange, ...] = ()
    license_changes: tuple[LicenseChange, ...] = ()

    @property
    def relevant_new_findings(self) -> tuple[Finding, ...]:
        return tuple(f for f in self.new_findings if f.action in (Action.FAIL, Action.WARN))

    @property
    def worsened(self) -> bool:
        """Criterio de alerta de la watchlist: veredicto peor o algún hallazgo nuevo que bloquea o avisa."""
        if self.base_verdict is not None and self.head_verdict.rank > self.base_verdict.rank:
            return True
        return bool(self.relevant_new_findings)

    @property
    def improved(self) -> bool:
        return (
            self.base_verdict is not None
            and self.head_verdict.rank < self.base_verdict.rank
            and not self.relevant_new_findings
        )


def _versions(audit: Audit) -> dict[str, str]:
    versions: dict[str, set[str]] = {}
    for assessment in audit.packages:
        versions.setdefault(assessment.package.coordinate, set()).add(assessment.package.version)
    return {coord: ", ".join(sorted(v)) for coord, v in versions.items()}


def _licenses(audit: Audit) -> dict[str, str | None]:
    return {a.package.coordinate: a.license for a in audit.packages}


def compare(base: Audit | None, head: Audit) -> AuditDiff:
    """Diferencia ``head`` respecto a ``base``. Sin base (primera ejecución) todo lo de ``head`` es nuevo."""
    base_findings = {f.key: f for f in (base.findings if base else ()) if not f.waived}
    head_findings = {f.key: f for f in head.findings if not f.waived}
    base_versions = _versions(base) if base else {}
    head_versions = _versions(head)
    base_licenses = _licenses(base) if base else {}
    head_licenses = _licenses(head)

    common = sorted(set(base_versions) & set(head_versions))
    return AuditDiff(
        base_id=base.id if base else None,
        head_id=head.id,
        base_verdict=base.verdict if base else None,
        head_verdict=head.verdict,
        new_findings=tuple(head_findings[k] for k in sorted(set(head_findings) - set(base_findings))),
        resolved_findings=tuple(base_findings[k] for k in sorted(set(base_findings) - set(head_findings))),
        added=tuple(PackageChange(c, None, head_versions[c]) for c in sorted(set(head_versions) - set(base_versions))),
        removed=tuple(
            PackageChange(c, base_versions[c], None) for c in sorted(set(base_versions) - set(head_versions))
        ),
        updated=tuple(
            PackageChange(c, base_versions[c], head_versions[c]) for c in common if base_versions[c] != head_versions[c]
        ),
        license_changes=tuple(
            LicenseChange(c, base_licenses.get(c), head_licenses.get(c))
            for c in common
            if base_licenses.get(c) != head_licenses.get(c)
        ),
    )
