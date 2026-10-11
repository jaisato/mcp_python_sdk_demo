"""Informes de auditoría en Markdown, HTML, PDF, DOCX, JSON y SBOM CycloneDX."""

from __future__ import annotations

from depsentinel.application.errors import InvalidInput
from depsentinel.application.ports import RenderedReport, ReportFormat, ReportRenderer
from depsentinel.application.security import Principal
from depsentinel.application.use_cases.audit import AuditService


def parse_format(value: str | ReportFormat) -> ReportFormat:
    if isinstance(value, ReportFormat):
        return value
    key = value.strip().lower()
    aliases = {"markdown": "md", "sbom": "cyclonedx", "cdx": "cyclonedx"}
    try:
        return ReportFormat(aliases.get(key, key))
    except ValueError:
        valid = ", ".join(f.value for f in ReportFormat)
        raise InvalidInput(f"formato de informe no soportado: {value!r} (válidos: {valid})") from None


class ReportService:
    """Los informes se generan bajo demanda desde el documento de la auditoría: son deterministas y no hace falta
    almacenarlos (ver ADR 0005)."""

    def __init__(self, audits: AuditService, renderer: ReportRenderer) -> None:
        self._audits = audits
        self._renderer = renderer

    async def render(self, principal: Principal, audit_id: str, fmt: str | ReportFormat) -> RenderedReport:
        report_format = parse_format(fmt)
        audit = await self._audits.get(principal, audit_id)
        return await self._renderer.render(audit, report_format)
