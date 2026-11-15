"""Auditorías: crear (repositorio o manifiesto), listar, consultar, comparar, informes y SBOM."""

from __future__ import annotations

from typing import Annotated, Literal

from fastapi import APIRouter, Query, Response, status
from pydantic import AwareDatetime

from depsentinel.application.ports import AuditQuery, ReportFormat
from depsentinel.domain.model import AuditSummary, Verdict
from depsentinel.entrypoints.http.deps import ContainerDep, PrincipalDep
from depsentinel.entrypoints.presenters import audit_out, diff_out, summary_out
from depsentinel.entrypoints.schemas import (
    UUID_PATTERN,
    AuditListOut,
    AuditManifestInput,
    AuditOut,
    AuditRepositoryInput,
    CompareRefsInput,
    CompareRefsOut,
    DiffOut,
    VerdictName,
)

router = APIRouter(prefix="/api/v1/audits", tags=["auditorías"])
AuditId = Annotated[str, Query(pattern=UUID_PATTERN)]


def _report_response(content: bytes, media_type: str, filename: str, *, inline: bool) -> Response:
    disposition = "inline" if inline else "attachment"
    return Response(
        content,
        media_type=media_type,
        headers={
            "Content-Disposition": f'{disposition}; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
            # El HTML del informe no necesita scripts ni recursos externos.
            "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
        },
    )


@router.post(
    "/repository",
    status_code=status.HTTP_201_CREATED,
    summary="Auditar un repositorio de GitHub",
    response_model=AuditOut,
    response_model_exclude_none=True,
)
async def audit_repository(body: AuditRepositoryInput, principal: PrincipalDep, container: ContainerDep) -> AuditOut:
    audit = await container.audits.audit_repository(principal, body.repository, body.ref, body.policy, body.include_dev)
    return audit_out(audit)


@router.post(
    "/manifest",
    status_code=status.HTTP_201_CREATED,
    summary="Auditar un manifiesto o lockfile",
    response_model=AuditOut,
    response_model_exclude_none=True,
)
async def audit_manifest(body: AuditManifestInput, principal: PrincipalDep, container: ContainerDep) -> AuditOut:
    audit = await container.audits.audit_manifest(principal, body.filename, body.content, body.policy, body.include_dev)
    return audit_out(audit)


@router.get("", summary="Listar auditorías", response_model=AuditListOut)
async def list_audits(
    principal: PrincipalDep,
    container: ContainerDep,
    repository: Annotated[str | None, Query(max_length=300)] = None,
    verdict: VerdictName | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    before: AwareDatetime | None = None,
) -> AuditListOut:
    query = AuditQuery(target=repository, verdict=Verdict(verdict) if verdict else None, limit=limit, before=before)
    items: list[AuditSummary] = await container.audits.search(principal, query)
    return AuditListOut(
        items=[summary_out(i) for i in items], next_before=items[-1].created_at if len(items) == limit else None
    )


@router.get("/compare", summary="Comparar dos auditorías", response_model=DiffOut)
async def compare_audits(principal: PrincipalDep, container: ContainerDep, base: AuditId, head: AuditId) -> DiffOut:
    return diff_out(await container.audits.compare(principal, base, head))


@router.post("/compare-refs", summary="Auditar y comparar dos refs (revisión de PR)", response_model=CompareRefsOut)
async def compare_refs(body: CompareRefsInput, principal: PrincipalDep, container: ContainerDep) -> CompareRefsOut:
    base, head, diff = await container.audits.compare_refs(
        principal, body.repository, body.base_ref, body.head_ref, body.policy
    )
    return CompareRefsOut(
        base=summary_out(AuditSummary.of(base)), head=summary_out(AuditSummary.of(head)), diff=diff_out(diff)
    )


@router.get("/{audit_id}", summary="Detalle completo de una auditoría", response_model=AuditOut)
async def get_audit(audit_id: str, principal: PrincipalDep, container: ContainerDep) -> AuditOut:
    return audit_out(await container.audits.get(principal, audit_id), with_packages=True)


@router.get(
    "/{audit_id}/report.{fmt}",
    summary="Informe en md, html, pdf, docx o json",
    response_class=Response,
    responses={200: {"content": {"text/markdown": {}, "text/html": {}, "application/pdf": {}}}},
)
async def get_report(
    audit_id: str, fmt: Literal["md", "html", "pdf", "docx", "json"], principal: PrincipalDep, container: ContainerDep
) -> Response:
    report = await container.reports.render(principal, audit_id, ReportFormat(fmt))
    return _report_response(report.content, report.media_type, report.filename, inline=fmt in ("html", "json", "md"))


@router.get("/{audit_id}/sbom", summary="SBOM CycloneDX 1.6", response_class=Response)
async def get_sbom(audit_id: str, principal: PrincipalDep, container: ContainerDep) -> Response:
    report = await container.reports.render(principal, audit_id, ReportFormat.CYCLONEDX)
    return _report_response(report.content, report.media_type, report.filename, inline=False)
