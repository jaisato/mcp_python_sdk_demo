"""Renderizado de informes (puerto ``ReportRenderer``).

Markdown y HTML salen de plantillas Jinja2; el PDF se genera con WeasyPrint desde ese mismo HTML (sin recursos
externos: el *url fetcher* lo bloquea todo) y el DOCX con python-docx. El HTML se sanea con nh3 como defensa en
profundidad, además del autoescape de Jinja2: los textos de OSV son datos de terceros.
"""

from __future__ import annotations

import asyncio
import io
import json
import re
from dataclasses import dataclass
from typing import Any

import nh3
from jinja2 import Environment, PackageLoader, StrictUndefined, select_autoescape

from depsentinel.adapters.rendering.sbom import build_cyclonedx
from depsentinel.application.codec import audit_to_dict
from depsentinel.application.ports import RenderedReport, ReportFormat
from depsentinel.domain.model import Audit, AuditStatus

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_MD_SPECIAL = re.compile(r"([\\`*_\[\]<>|#])")
_SLUG = re.compile(r"[^A-Za-z0-9._-]+")
_MAX_FINDINGS = 500

_ALLOWED_TAGS = {
    "header", "footer", "section", "h1", "h2", "p", "strong", "em", "code", "br", "ul", "li",
    "table", "thead", "tbody", "tr", "th", "td",
}  # fmt: skip

_CSS = """
@page { size: A4; margin: 16mm 14mm; }
body { font-family: "DejaVu Sans", Arial, sans-serif; font-size: 10pt; color: #1f2933; line-height: 1.4; }
h1 { font-size: 18pt; margin: 0 0 4pt; } h2 { font-size: 13pt; margin-top: 18pt; border-bottom: 1px solid #d9e2ec; }
.eyebrow { text-transform: uppercase; letter-spacing: .08em; color: #627d98; margin: 0; font-size: 8pt; }
.verdict { font-size: 12pt; padding: 6pt 8pt; border-radius: 4pt; }
.verdict-pass { background: #e3f9e5; } .verdict-warn { background: #fffbea; } .verdict-fail { background: #ffe3e3; }
table { width: 100%; border-collapse: collapse; margin: 6pt 0; }
th, td { border: 1px solid #d9e2ec; padding: 3pt 5pt; text-align: left; vertical-align: top; word-break: break-word; }
th { background: #f0f4f8; } .facts th { width: 30%; }
.sev-critical { color: #a61b1b; font-weight: bold; } .sev-high { color: #c63d0f; font-weight: bold; }
.sev-medium { color: #8d6b00; } .note { color: #627d98; font-size: 8.5pt; }
footer { margin-top: 18pt; color: #829ab1; font-size: 8pt; }
"""


def md_escape(value: object, limit: int = 500) -> str:
    """Texto seguro para una celda Markdown: una línea, sin HTML ni enlaces inyectados y con longitud acotada."""
    text = _CONTROL.sub("", "" if value is None else str(value))
    text = " ".join(text.split())
    if len(text) > limit:
        text = text[: limit - 1] + "…"
    return _MD_SPECIAL.sub(r"\\\1", text)


def _slug(value: str) -> str:
    return _SLUG.sub("-", value).strip("-")[:60] or "auditoria"


@dataclass(frozen=True, slots=True)
class _Formats:
    media_type: str
    extension: str


_FORMATS = {
    ReportFormat.MARKDOWN: _Formats("text/markdown; charset=utf-8", "md"),
    ReportFormat.HTML: _Formats("text/html; charset=utf-8", "html"),
    ReportFormat.PDF: _Formats("application/pdf", "pdf"),
    ReportFormat.DOCX: _Formats("application/vnd.openxmlformats-officedocument.wordprocessingml.document", "docx"),
    ReportFormat.JSON: _Formats("application/json", "json"),
    ReportFormat.CYCLONEDX: _Formats("application/vnd.cyclonedx+json; version=1.6", "cdx.json"),
}


def _block_fetch(url: str, *args: Any, **kwargs: Any) -> Any:
    raise ValueError(f"recurso externo bloqueado en el PDF: {url[:80]}")


class JinjaReportRenderer:
    def __init__(self, *, product_version: str) -> None:
        self._version = product_version
        self._md = Environment(
            loader=PackageLoader("depsentinel.adapters.rendering", "templates"),
            autoescape=False,  # noqa: S701 - Markdown: el escape lo hace el filtro `md`
            undefined=StrictUndefined,
            trim_blocks=False,
            keep_trailing_newline=True,
        )
        self._md.filters["md"] = md_escape
        self._html = Environment(
            loader=PackageLoader("depsentinel.adapters.rendering", "templates"),
            autoescape=select_autoescape(["html", "j2"], default=True),
            undefined=StrictUndefined,
        )

    # ----------------------------------------------------------------- modelo de vista

    def _view(self, audit: Audit) -> dict[str, Any]:
        counts = audit.vulnerability_counts
        findings = audit.findings_by_priority()[:_MAX_FINDINGS]
        vulnerable = [p for p in audit.packages if p.vulnerabilities]
        return {
            "id": audit.id,
            "target_label": audit.target.label,
            "verdict": audit.verdict.value,
            "risk_score": audit.risk.score,
            "risk_grade": audit.risk.grade,
            "policy": audit.policy_name,
            "status_label": "completa" if audit.status is AuditStatus.COMPLETED else "parcial (fuentes caídas)",
            "created_at": audit.created_at.strftime("%Y-%m-%d %H:%M UTC"),
            "commit": audit.target.commit_sha,
            "package_count": len(audit.packages),
            "vulnerable_count": len(vulnerable),
            "counts": counts,
            "include_dev": audit.include_dev,
            "warnings": list(audit.warnings),
            "product_version": self._version,
            "findings": [
                {
                    "action": f.action.value,
                    "severity": f.severity.value,
                    "title": f.title,
                    "detail": f.detail,
                    "fixed": ", ".join(f.fixed_versions) or "-",
                    "waived": f.waived,
                    "waived_reason": f.waived_reason or "",
                }
                for f in findings
            ],
            "manifests": [
                {
                    "path": m.path,
                    "ecosystem": m.ecosystem.value,
                    "kind": m.kind.value,
                    "dependency_count": m.dependency_count,
                }
                for m in audit.manifests
            ],
            "vulnerable_packages": [
                {
                    "name": p.package.name,
                    "ecosystem": p.package.ecosystem.value,
                    "version": p.package.version,
                    "direct": p.direct,
                    "vulnerabilities": ", ".join(v.id for v in p.vulnerabilities),
                    "license": p.license or "desconocida",
                }
                for p in vulnerable
            ],
        }

    # ----------------------------------------------------------------- formatos

    def markdown(self, audit: Audit) -> str:
        return self._md.get_template("report.md.j2").render(r=self._view(audit))

    def html(self, audit: Audit) -> str:
        body = self._html.get_template("report_body.html.j2").render(r=self._view(audit))
        clean = nh3.clean(body, tags=_ALLOWED_TAGS, attributes={"*": {"class"}}, link_rel=None)
        title = nh3.clean_text(f"DepSentinel · {audit.target.label}")
        return (
            '<!doctype html>\n<html lang="es"><head><meta charset="utf-8">'
            '<meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>{title}</title><style>{_CSS}</style></head><body>{clean}</body></html>\n"
        )

    def pdf(self, audit: Audit) -> bytes:
        from weasyprint import HTML

        document = HTML(string=self.html(audit), url_fetcher=_block_fetch)
        result: bytes = document.write_pdf()
        return result

    def docx(self, audit: Audit) -> bytes:
        from docx import Document
        from docx.shared import Pt

        view = self._view(audit)
        document = Document()
        style = document.styles["Normal"]
        style.font.name = "DejaVu Sans"
        style.font.size = Pt(9)
        document.add_heading(f"Informe DepSentinel: {view['target_label']}", level=1)
        facts = [
            ("Veredicto", view["verdict"].upper()),
            ("Riesgo", f"{view['risk_score']}/100 (nota {view['risk_grade']})"),
            ("Política", view["policy"]),
            ("Estado", view["status_label"]),
            ("Fecha", view["created_at"]),
            ("Paquetes", f"{view['package_count']} ({view['vulnerable_count']} con vulnerabilidades)"),
        ]
        if view["commit"]:
            facts.append(("Commit", view["commit"]))
        table = document.add_table(rows=0, cols=2)
        table.style = "Table Grid"
        for label, value in facts:
            cells = table.add_row().cells
            cells[0].text, cells[1].text = label, str(value)
        if view["warnings"]:
            document.add_heading("Avisos", level=2)
            for warning in view["warnings"]:
                document.add_paragraph(warning, style="List Bullet")
        document.add_heading(f"Hallazgos ({len(view['findings'])})", level=2)
        if view["findings"]:
            findings = document.add_table(rows=1, cols=4)
            findings.style = "Table Grid"
            for cell, label in zip(
                findings.rows[0].cells, ("Acción", "Severidad", "Hallazgo", "Corregida en"), strict=True
            ):
                cell.text = label
            for f in view["findings"]:
                cells = findings.add_row().cells
                action = f["action"].upper() + (" (exonerado)" if f["waived"] else "")
                cells[0].text, cells[1].text, cells[2].text, cells[3].text = (
                    action,
                    f["severity"],
                    f["title"],
                    f["fixed"],
                )
        else:
            document.add_paragraph("No hay hallazgos.")
        document.add_heading("Manifiestos analizados", level=2)
        for m in view["manifests"]:
            document.add_paragraph(
                f"{m['path']} · {m['ecosystem']} · {m['kind']} · {m['dependency_count']} dependencias"
            )
        document.add_paragraph(f"Generado por DepSentinel {self._version} · auditoría {audit.id}")
        buffer = io.BytesIO()
        document.save(buffer)
        return buffer.getvalue()

    async def render(self, audit: Audit, fmt: ReportFormat) -> RenderedReport:
        spec = _FORMATS[fmt]
        if fmt is ReportFormat.MARKDOWN:
            content = self.markdown(audit).encode()
        elif fmt is ReportFormat.HTML:
            content = self.html(audit).encode()
        elif fmt is ReportFormat.PDF:
            content = await asyncio.to_thread(self.pdf, audit)
        elif fmt is ReportFormat.DOCX:
            content = await asyncio.to_thread(self.docx, audit)
        elif fmt is ReportFormat.JSON:
            content = json.dumps(audit_to_dict(audit), ensure_ascii=False, indent=2).encode()
        else:
            sbom = build_cyclonedx(audit, product_version=self._version)
            content = json.dumps(sbom, ensure_ascii=False, indent=2).encode()
        filename = f"depsentinel-{_slug(audit.target.name)}-{audit.id[:8]}.{spec.extension}"
        return RenderedReport(content=content, media_type=spec.media_type, filename=filename)
