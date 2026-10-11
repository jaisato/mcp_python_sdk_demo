"""Recursos MCP: informe Markdown y SBOM de cada auditoría, y definición YAML de cada política."""

from __future__ import annotations

import re

from mcp.shared.exceptions import MCPError
from mcp.types import (
    INVALID_PARAMS,
    ListResourcesResult,
    ListResourceTemplatesResult,
    ReadResourceResult,
    Resource,
    ResourceTemplate,
    TextResourceContents,
)

from depsentinel.application.errors import ApplicationError, NotFound
from depsentinel.application.ports import AuditQuery, ReportFormat
from depsentinel.application.security import Principal
from depsentinel.entrypoints.container_ref import ContainerRef

_AUDIT_RE = re.compile(r"^depsentinel://audits/(?P<id>[0-9a-fA-F-]{36})(?P<sbom>/sbom)?$")
_POLICY_RE = re.compile(r"^depsentinel://policies/(?P<name>[a-z0-9][a-z0-9_-]{0,62})$")
_RECENT_AUDITS = 20

TEMPLATES = [
    ResourceTemplate(
        name="audit-report",
        title="Informe de auditoría (Markdown)",
        uri_template="depsentinel://audits/{audit_id}",
        description="Informe completo de una auditoría: veredicto, hallazgos, manifiestos y paquetes vulnerables.",
        mime_type="text/markdown",
    ),
    ResourceTemplate(
        name="audit-sbom",
        title="SBOM CycloneDX de una auditoría",
        uri_template="depsentinel://audits/{audit_id}/sbom",
        description="SBOM CycloneDX 1.6 (JSON) con componentes, licencias y vulnerabilidades.",
        mime_type="application/vnd.cyclonedx+json",
    ),
    ResourceTemplate(
        name="policy",
        title="Política de auditoría (YAML)",
        uri_template="depsentinel://policies/{name}",
        description="Definición YAML de una política.",
        mime_type="application/yaml",
    ),
]


class ResourceCatalog:
    def __init__(self, ref: ContainerRef) -> None:
        self._ref = ref

    def templates(self) -> ListResourceTemplatesResult:
        return ListResourceTemplatesResult(resource_templates=TEMPLATES)

    async def list(self, principal: Principal) -> ListResourcesResult:
        container = self._ref.get()
        resources = [
            Resource(
                name=f"policy-{stored.policy.name}",
                title=f"Política {stored.policy.name}",
                uri=f"depsentinel://policies/{stored.policy.name}",
                description=stored.policy.description[:200] or None,
                mime_type="application/yaml",
            )
            for stored in await container.policies.list_policies(principal)
        ]
        audits = await container.audits.search(principal, AuditQuery(limit=_RECENT_AUDITS))
        resources.extend(
            Resource(
                name=f"audit-{a.id}",
                title=f"Auditoría {a.target.label} ({a.verdict.value.upper()})",
                uri=f"depsentinel://audits/{a.id}",
                description=f"{a.created_at:%Y-%m-%d %H:%M} · riesgo {a.risk.score}/100",
                mime_type="text/markdown",
            )
            for a in audits
        )
        return ListResourcesResult(resources=resources)

    async def read(self, principal: Principal, uri: str) -> ReadResourceResult:
        container = self._ref.get()
        try:
            if match := _AUDIT_RE.match(uri):
                fmt = ReportFormat.CYCLONEDX if match.group("sbom") else ReportFormat.MARKDOWN
                report = await container.reports.render(principal, match.group("id"), fmt)
                mime = "application/vnd.cyclonedx+json" if match.group("sbom") else "text/markdown"
                text = report.content.decode()
            elif match := _POLICY_RE.match(uri):
                text = await container.policies.export(principal, match.group("name"))
                mime = "application/yaml"
            else:
                raise NotFound(f"recurso desconocido: {uri}")
        except ApplicationError as exc:
            # En el protocolo 2026-07-28 un recurso inexistente es un error de parámetros (-32602).
            raise MCPError(INVALID_PARAMS, exc.message, {"uri": uri, "code": exc.code}) from None
        return ReadResourceResult(contents=[TextResourceContents(uri=uri, text=text, mime_type=mime)])
