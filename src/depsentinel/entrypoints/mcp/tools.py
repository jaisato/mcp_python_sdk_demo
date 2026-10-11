"""Herramientas MCP de DepSentinel. Cada una es una fina capa sobre un caso de uso."""

from __future__ import annotations

from depsentinel.application.ports import AuditQuery
from depsentinel.domain.model import AuditSummary, Verdict
from depsentinel.entrypoints.container_ref import ContainerRef
from depsentinel.entrypoints.mcp.registry import ToolContext, ToolRegistry
from depsentinel.entrypoints.presenters import (
    audit_out,
    audit_text,
    diff_out,
    package_report_out,
    policy_summary_out,
    summary_out,
    untrusted,
    vulnerability_out,
    watch_out,
)
from depsentinel.entrypoints.schemas import (
    AuditIdInput,
    AuditListOut,
    AuditManifestInput,
    AuditOut,
    AuditRepositoryInput,
    CheckPackageInput,
    CompareAuditsInput,
    CompareRefsInput,
    CompareRefsOut,
    DiffOut,
    EmptyInput,
    ExplainVulnerabilityInput,
    ListAuditsInput,
    PackageReportOut,
    PolicyListOut,
    UnwatchOut,
    VulnerabilityOut,
    WatchIdInput,
    WatchListOut,
    WatchOut,
    WatchRepositoryInput,
)

MCP_MAX_FINDINGS = 50


def _diff_text(diff: DiffOut) -> str:
    lines = [
        f"Comparación {diff.base_audit_id or '(sin base)'} → {diff.head_audit_id}: "
        f"{(diff.base_verdict or '-').upper()} → {diff.head_verdict.upper()}"
        + (" (EMPEORA)" if diff.worsened else " (mejora)" if diff.improved else ""),
        f"Hallazgos nuevos: {len(diff.new_findings)} · resueltos: {len(diff.resolved_findings)} · paquetes añadidos: "
        f"{len(diff.added)}, eliminados: {len(diff.removed)}, actualizados: {len(diff.updated)} · cambios de licencia: "
        f"{len(diff.license_changes)}.",
    ]
    if diff.new_findings:
        body = "\n".join(f"- [{f.action.upper()}] {f.title}" for f in diff.new_findings[:15])
        lines.append("Nuevos:\n" + untrusted("OSV/deps.dev", body))
    return "\n".join(lines)


def build_tools(ref: ContainerRef) -> ToolRegistry:
    registry = ToolRegistry()

    @registry.tool(
        name="audit_repository",
        title="Auditar repositorio de GitHub",
        description=(
            "Audita las dependencias de un repositorio de GitHub en una ref (rama, tag o SHA): descubre los "
            "manifiestos (PyPI, npm, Go), consulta vulnerabilidades en OSV.dev y licencias en deps.dev, aplica la "
            "política y devuelve veredicto (pass/warn/fail), riesgo 0-100 y hallazgos priorizados. Requiere el "
            "scope audits:write. Informa del progreso."
        ),
        input_model=AuditRepositoryInput,
        output_model=AuditOut,
        summarize=audit_text,
        read_only=False,
        idempotent=False,
    )
    async def audit_repository(ctx: ToolContext, args: AuditRepositoryInput) -> AuditOut:
        audit = await ref.get().audits.audit_repository(
            ctx.principal, args.repository, args.ref, args.policy, args.include_dev, ctx.progress
        )
        return audit_out(audit, max_findings=MCP_MAX_FINDINGS)

    @registry.tool(
        name="audit_manifest",
        title="Auditar un manifiesto",
        description=(
            "Audita un manifiesto o lockfile pegado como texto (requirements.txt, pyproject.toml, uv.lock, "
            "poetry.lock, package.json, package-lock.json o go.mod) con la política indicada. Requiere audits:write."
        ),
        input_model=AuditManifestInput,
        output_model=AuditOut,
        summarize=audit_text,
        read_only=False,
        idempotent=False,
    )
    async def audit_manifest(ctx: ToolContext, args: AuditManifestInput) -> AuditOut:
        audit = await ref.get().audits.audit_manifest(
            ctx.principal, args.filename, args.content, args.policy, args.include_dev, ctx.progress
        )
        return audit_out(audit, max_findings=MCP_MAX_FINDINGS)

    @registry.tool(
        name="check_package",
        title="Consultar un paquete",
        description=(
            "Consulta una versión concreta de un paquete (pypi, npm o go): vulnerabilidades conocidas, versiones "
            "que las corrigen, licencia y veredicto según la política. Requiere audits:read."
        ),
        input_model=CheckPackageInput,
        output_model=PackageReportOut,
        summarize=lambda out: (
            f"{out.package.ecosystem}:{out.package.name}@{out.package.version} · veredicto {out.verdict.upper()} "
            f"· licencia {out.license or 'desconocida'} · {len(out.vulnerabilities)} vulnerabilidades.\n"
            + untrusted(
                "OSV",
                "\n".join(
                    f"- {v.id} [{v.severity}] {v.summary} (corregida en {', '.join(v.fixed_versions) or '-'})"
                    for v in out.vulnerabilities[:20]
                )
                or "Sin vulnerabilidades conocidas.",
            )
        ),
    )
    async def check_package(ctx: ToolContext, args: CheckPackageInput) -> PackageReportOut:
        report = await ref.get().packages.check(ctx.principal, args.ecosystem, args.name, args.version, args.policy)
        return package_report_out(report)

    @registry.tool(
        name="get_audit",
        title="Obtener auditoría",
        description="Devuelve una auditoría ya realizada (resumen y hallazgos priorizados). Requiere audits:read.",
        input_model=AuditIdInput,
        output_model=AuditOut,
        summarize=audit_text,
        open_world=False,
    )
    async def get_audit(ctx: ToolContext, args: AuditIdInput) -> AuditOut:
        audit = await ref.get().audits.get(ctx.principal, args.audit_id)
        return audit_out(audit, max_findings=MCP_MAX_FINDINGS)

    @registry.tool(
        name="list_audits",
        title="Listar auditorías",
        description="Lista auditorías recientes, opcionalmente por repositorio o veredicto. Requiere audits:read.",
        input_model=ListAuditsInput,
        output_model=AuditListOut,
        summarize=lambda out: "\n".join(
            [f"{len(out.items)} auditorías:"]
            + [
                f"- {a.id} · {a.target.name}@{a.target.ref or '-'} · {a.verdict.upper()} · riesgo {a.risk.score}"
                f" · {a.created_at:%Y-%m-%d %H:%M}"
                for a in out.items
            ]
        ),
        open_world=False,
    )
    async def list_audits(ctx: ToolContext, args: ListAuditsInput) -> AuditListOut:
        query = AuditQuery(
            target=args.repository,
            verdict=Verdict(args.verdict) if args.verdict else None,
            limit=args.limit,
            before=args.before,
        )
        items: list[AuditSummary] = await ref.get().audits.search(ctx.principal, query)
        next_before = items[-1].created_at if len(items) == args.limit else None
        return AuditListOut(items=[summary_out(i) for i in items], next_before=next_before)

    @registry.tool(
        name="compare_audits",
        title="Comparar auditorías",
        description=(
            "Compara dos auditorías existentes: hallazgos nuevos y resueltos, paquetes añadidos, eliminados o "
            "actualizados y cambios de licencia. Requiere audits:read."
        ),
        input_model=CompareAuditsInput,
        output_model=DiffOut,
        summarize=_diff_text,
        open_world=False,
    )
    async def compare_audits(ctx: ToolContext, args: CompareAuditsInput) -> DiffOut:
        diff = await ref.get().audits.compare(ctx.principal, args.base_audit_id, args.head_audit_id)
        return diff_out(diff)

    @registry.tool(
        name="compare_refs",
        title="Revisar la cadena de suministro de un PR",
        description=(
            "Audita dos refs de un repositorio (p. ej. main y la rama de un PR) con la misma política y devuelve qué "
            "dependencias y riesgos introduce el cambio. Requiere audits:write."
        ),
        input_model=CompareRefsInput,
        output_model=CompareRefsOut,
        summarize=lambda out: _diff_text(out.diff),
        read_only=False,
        idempotent=False,
    )
    async def compare_refs(ctx: ToolContext, args: CompareRefsInput) -> CompareRefsOut:
        base, head, diff = await ref.get().audits.compare_refs(
            ctx.principal, args.repository, args.base_ref, args.head_ref, args.policy, ctx.progress
        )
        return CompareRefsOut(
            base=summary_out(AuditSummary.of(base)), head=summary_out(AuditSummary.of(head)), diff=diff_out(diff)
        )

    @registry.tool(
        name="explain_vulnerability",
        title="Explicar vulnerabilidad",
        description=(
            "Detalle de una vulnerabilidad por su identificador (CVE, GHSA, PYSEC, GO...): resumen, severidad, CVSS, "
            "versiones corregidas y referencias. Requiere audits:read."
        ),
        input_model=ExplainVulnerabilityInput,
        output_model=VulnerabilityOut,
        summarize=lambda out: (
            f"{out.id} · severidad {out.severity}"
            + (f" (CVSS {out.cvss_score})" if out.cvss_score is not None else "")
            + f" · alias: {', '.join(out.aliases) or '-'} · corregida en: {', '.join(out.fixed_versions) or '-'}\n"
            + untrusted("OSV", f"{out.summary}\n\n{out.details[:2500]}")
            + f"\nMás información: {out.url}"
        ),
    )
    async def explain_vulnerability(ctx: ToolContext, args: ExplainVulnerabilityInput) -> VulnerabilityOut:
        vulnerability = await ref.get().packages.explain(ctx.principal, args.vulnerability_id)
        return vulnerability_out(vulnerability)

    @registry.tool(
        name="list_policies",
        title="Listar políticas",
        description="Políticas disponibles (integradas y personalizadas). Requiere audits:read.",
        input_model=EmptyInput,
        output_model=PolicyListOut,
        summarize=lambda out: "\n".join(
            f"- {p.name}{' (integrada)' if p.builtin else ''}: {p.description}" for p in out.items
        ),
        open_world=False,
    )
    async def list_policies(ctx: ToolContext, args: EmptyInput) -> PolicyListOut:
        stored = await ref.get().policies.list_policies(ctx.principal)
        return PolicyListOut(items=[policy_summary_out(s) for s in stored])

    @registry.tool(
        name="watch_repository",
        title="Vigilar repositorio",
        description=(
            "Registra un repositorio en la watchlist: se re-audita según el cron (zona horaria IANA) y se alerta por "
            "webhook firmado o Slack solo cuando empeora (CVE nuevo o veredicto peor). La primera ejecución fija la "
            "línea base. Requiere watches:write."
        ),
        input_model=WatchRepositoryInput,
        output_model=WatchOut,
        summarize=lambda out: (
            f"Vigilancia {out.id} creada para {out.repository}@{out.ref or 'rama por defecto'} con cron "
            f"'{out.cron}' ({out.timezone}) y {len(out.channels)} canales. Próxima ejecución: {out.next_run_at}."
        ),
        read_only=False,
        idempotent=False,
    )
    async def watch_repository(ctx: ToolContext, args: WatchRepositoryInput) -> WatchOut:
        watch = await ref.get().watches.create(
            ctx.principal,
            args.repository,
            ref=args.ref,
            policy=args.policy,
            cron=args.cron,
            timezone=args.timezone,
            channels=[(c.type, c.url) for c in args.channels],
        )
        return watch_out(watch)

    @registry.tool(
        name="unwatch_repository",
        title="Dejar de vigilar",
        description="Elimina una vigilancia de la watchlist. Requiere watches:write.",
        input_model=WatchIdInput,
        output_model=UnwatchOut,
        summarize=lambda out: f"Vigilancia {out.watch_id} eliminada.",
        read_only=False,
        destructive=True,
        open_world=False,
    )
    async def unwatch_repository(ctx: ToolContext, args: WatchIdInput) -> UnwatchOut:
        await ref.get().watches.delete(ctx.principal, args.watch_id)
        return UnwatchOut(watch_id=args.watch_id, deleted=True)

    @registry.tool(
        name="list_watches",
        title="Listar vigilancias",
        description="Repositorios vigilados con su último veredicto y la próxima ejecución. Requiere audits:read.",
        input_model=EmptyInput,
        output_model=WatchListOut,
        summarize=lambda out: "\n".join(
            [f"{len(out.items)} vigilancias:"]
            + [
                f"- {w.id} · {w.repository}@{w.ref or '-'} · {w.cron} ({w.timezone}) · último veredicto "
                f"{(w.last_verdict or '-').upper()} · próxima {w.next_run_at}"
                for w in out.items
            ]
        ),
        open_world=False,
    )
    async def list_watches(ctx: ToolContext, args: EmptyInput) -> WatchListOut:
        watches = await ref.get().watches.list_watches(ctx.principal)
        return WatchListOut(items=[watch_out(w) for w in watches])

    return registry
