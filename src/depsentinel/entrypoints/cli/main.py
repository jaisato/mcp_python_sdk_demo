"""CLI ``depsentinel``: auditorías locales para CI (sin servidor ni base de datos) y tareas de operación.

Códigos de salida de ``audit``/``check`` (pensados para pipelines):

- 0: sin incumplimientos según ``--fail-on``.
- 1: la política (o el umbral de ``--fail-on``) falla.
- 2: uso incorrecto o entrada no válida.
- 3: error de ejecución (GitHub/OSV/deps.dev no disponibles, red...).
- 4: auditoría incompleta (alguna fuente falló); se puede tolerar con ``--allow-degraded``.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
from collections.abc import Callable, Coroutine
from contextlib import AbstractAsyncContextManager
from enum import IntEnum, StrEnum
from pathlib import Path
from typing import Annotated, Any

import typer

from depsentinel import __version__
from depsentinel.application.errors import ApplicationError, InvalidInput, UpstreamError
from depsentinel.application.ports import ReportFormat
from depsentinel.application.security import SYSTEM, Principal
from depsentinel.bootstrap import Container, local_container, server_container
from depsentinel.config import Settings, get_settings
from depsentinel.domain.errors import DomainError
from depsentinel.domain.model import Audit, AuditStatus, FindingKind, Verdict
from depsentinel.domain.severity import Severity
from depsentinel.observability import configure_logging

ContainerFactory = Callable[[Settings], AbstractAsyncContextManager[Container]]

# Puntos de inyección para los tests (contenedores con dobles en lugar de red y Postgres).
local_factory: ContainerFactory = local_container
server_factory: ContainerFactory = server_container


class Exit(IntEnum):
    OK = 0
    POLICY = 1
    USAGE = 2
    ERROR = 3
    DEGRADED = 4


class OutputFormat(StrEnum):
    TABLE = "table"
    JSON = "json"
    MD = "md"
    HTML = "html"
    PDF = "pdf"
    DOCX = "docx"
    SBOM = "sbom"


class FailOn(StrEnum):
    POLICY = "policy"
    WARN = "warn"
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NEVER = "never"


app = typer.Typer(
    name="depsentinel",
    help="DepSentinel: auditor de la cadena de suministro (CVEs, licencias y políticas).",
    no_args_is_help=True,
    add_completion=False,
    pretty_exceptions_enable=False,
)
apikey_app = typer.Typer(help="API keys (requiere la base de datos de DATABASE_URL).", no_args_is_help=True)
db_app = typer.Typer(help="Migraciones de la base de datos.", no_args_is_help=True)
policy_app = typer.Typer(help="Políticas integradas y ficheros de política.", no_args_is_help=True)
app.add_typer(apikey_app, name="apikey")
app.add_typer(db_app, name="db")
app.add_typer(policy_app, name="policy")


def _settings() -> Settings:
    settings = get_settings()
    configure_logging(os.environ.get("LOG_LEVEL", "WARNING"), json_format=settings.log_json)
    return settings


def _run[R](coroutine: Coroutine[Any, Any, R]) -> R:
    return asyncio.run(coroutine)


def _err(message: str) -> None:
    typer.echo(message, err=True)


def _principal(container: Container) -> Principal:
    return container.local_principal


# --------------------------------------------------------------------------- salida


def _table(audit: Audit) -> str:
    counts = audit.vulnerability_counts
    lines = [
        f"DepSentinel {__version__} · {audit.target.label} · política '{audit.policy_name}'",
        f"Veredicto: {audit.verdict.value.upper()} · riesgo {audit.risk.score}/100 (nota {audit.risk.grade})"
        f" · {len(audit.packages)} paquetes · vulnerabilidades: {counts.critical} críticas, {counts.high} altas,"
        f" {counts.medium} medias, {counts.low} bajas, {counts.unknown} sin severidad",
    ]
    findings = audit.findings_by_priority()
    if findings:
        lines.append("")
        lines.append(f"{'ACCIÓN':<8} {'SEVERIDAD':<9} HALLAZGO")
        for finding in findings:
            suffix = f" → {', '.join(finding.fixed_versions)}" if finding.fixed_versions else ""
            waived = f" [exonerado: {finding.waived_reason}]" if finding.waived else ""
            lines.append(
                f"{finding.action.value.upper():<8} {finding.severity.value:<9} {finding.title}{suffix}{waived}"
            )
    else:
        lines.append("Sin hallazgos.")
    for warning in audit.warnings:
        lines.append(f"aviso: {warning}")
    return "\n".join(lines)


async def _emit(container: Container, audit: Audit, fmt: OutputFormat, output: Path | None) -> None:
    if fmt is OutputFormat.TABLE:
        content = (_table(audit) + "\n").encode()
    else:
        report_format = ReportFormat.CYCLONEDX if fmt is OutputFormat.SBOM else ReportFormat(fmt.value)
        report = await container.reports.render(_principal(container), audit.id, report_format)
        content = report.content
    if output is not None:
        await asyncio.to_thread(output.write_bytes, content)
        _err(f"Informe escrito en {output}")
    elif fmt in (OutputFormat.PDF, OutputFormat.DOCX):
        raise InvalidInput(f"el formato {fmt.value} es binario: indica --output")
    else:
        sys.stdout.buffer.write(content)
        sys.stdout.flush()


def exit_code(audit: Audit, fail_on: FailOn, *, allow_degraded: bool) -> Exit:
    if audit.status is AuditStatus.DEGRADED and not allow_degraded:
        return Exit.DEGRADED
    if fail_on is FailOn.NEVER:
        return Exit.OK
    if fail_on is FailOn.POLICY:
        return Exit.POLICY if audit.verdict is Verdict.FAIL else Exit.OK
    if fail_on is FailOn.WARN:
        return Exit.POLICY if audit.verdict is not Verdict.PASS else Exit.OK
    threshold = Severity(fail_on.value)
    breached = any(
        f.kind is FindingKind.VULNERABILITY and not f.waived and f.severity.at_least(threshold) for f in audit.findings
    )
    return Exit.POLICY if breached else Exit.OK


def _guard(action: Callable[[], Exit]) -> None:
    try:
        code = action()
    except (InvalidInput, DomainError) as exc:
        _err(f"error: {exc}")
        raise typer.Exit(Exit.USAGE) from None
    except UpstreamError as exc:
        _err(f"error: {exc.message}")
        raise typer.Exit(Exit.ERROR) from None
    except ApplicationError as exc:
        _err(f"error: {exc.message}")
        raise typer.Exit(Exit.USAGE if exc.code in ("not_found", "forbidden") else Exit.ERROR) from None
    raise typer.Exit(code)


# --------------------------------------------------------------------------- comandos


@app.command()
def audit(
    target: Annotated[str, typer.Argument(help="Ruta local (fichero o directorio) u 'owner/repo' de GitHub.")],
    ref: Annotated[str | None, typer.Option(help="Rama, tag o SHA (solo repositorios de GitHub).")] = None,
    policy: Annotated[str, typer.Option(help="Política integrada o guardada.")] = "default",
    policy_file: Annotated[Path | None, typer.Option(help="Fichero YAML de política (sustituye a --policy).")] = None,
    include_dev: Annotated[
        bool | None, typer.Option("--include-dev/--exclude-dev", help="Dependencias de desarrollo.")
    ] = None,
    output_format: Annotated[
        OutputFormat, typer.Option("--format", "-f", help="Formato de salida.")
    ] = OutputFormat.TABLE,
    output: Annotated[Path | None, typer.Option("--output", "-o", help="Fichero de salida.")] = None,
    fail_on: Annotated[FailOn, typer.Option(help="Cuándo devolver código 1.")] = FailOn.POLICY,
    allow_degraded: Annotated[bool, typer.Option(help="No fallar (código 4) si una fuente externa cae.")] = False,
) -> None:
    """Audita un manifiesto, un directorio o un repositorio de GitHub y devuelve un código de salida para CI."""
    settings = _settings()
    path = Path(target)
    is_dir, is_file = path.is_dir(), path.is_file()
    content = path.read_bytes() if is_file else b""
    policy_text = policy_file.read_text(encoding="utf-8") if policy_file else None

    async def run() -> Exit:
        async with local_factory(settings) as container:
            principal = _principal(container)
            custom = container.policies.parse(policy_text) if policy_text is not None else None
            if is_dir:
                result = await container.audits.audit_directory(
                    principal, str(path), policy, include_dev, policy_override=custom
                )
            elif is_file:
                if custom is not None:
                    result = await container.audits.audit_manifest_with(
                        principal, path.name, content, custom, include_dev
                    )
                else:
                    result = await container.audits.audit_manifest(principal, path.name, content, policy, include_dev)
            elif "/" in target and not target.startswith((".", "/")):
                if custom is not None:
                    raise InvalidInput(
                        "--policy-file solo se admite con rutas locales; guarda la política en el servidor"
                    )
                result = await container.audits.audit_repository(principal, target, ref, policy, include_dev)
            else:
                raise InvalidInput(f"no existe la ruta ni parece 'owner/repo': {target!r}")
            await _emit(container, result, output_format, output)
            if result.status is AuditStatus.DEGRADED:
                _err("aviso: auditoría incompleta (alguna fuente externa falló)")
            return exit_code(result, fail_on, allow_degraded=allow_degraded)

    _guard(lambda: _run(run()))


@app.command()
def check(
    ecosystem: Annotated[str, typer.Argument(help="pypi, npm o go.")],
    name: Annotated[str, typer.Argument(help="Nombre del paquete.")],
    version: Annotated[str, typer.Argument(help="Versión exacta.")],
    policy: Annotated[str, typer.Option(help="Política a aplicar.")] = "default",
    as_json: Annotated[bool, typer.Option("--json", help="Salida JSON.")] = False,
) -> None:
    """Vulnerabilidades y licencia de una versión concreta de un paquete."""
    settings = _settings()

    async def run() -> Exit:
        async with local_factory(settings) as container:
            report = await container.packages.check(_principal(container), ecosystem, name, version, policy)
        assessment = report.assessment
        if as_json:
            from depsentinel.entrypoints.presenters import package_report_out

            typer.echo(package_report_out(report).model_dump_json(indent=2))
        else:
            typer.echo(
                f"{assessment.package.key} · veredicto {report.verdict.value.upper()} · licencia "
                f"{assessment.license or 'desconocida'} · {len(assessment.vulnerabilities)} vulnerabilidades"
            )
            for vuln in assessment.vulnerabilities:
                fixed = ", ".join(vuln.fixed_versions) or "-"
                typer.echo(f"  {vuln.id:<22} {vuln.severity.value:<9} corregida en {fixed}: {vuln.summary[:90]}")
            for warning in report.warnings:
                _err(f"aviso: {warning}")
        return Exit.POLICY if report.verdict is Verdict.FAIL else Exit.OK

    _guard(lambda: _run(run()))


@app.command()
def serve(
    host: Annotated[str, typer.Option(help="Interfaz de escucha.")] = "0.0.0.0",  # noqa: S104 - contenedor
    port: Annotated[int, typer.Option(help="Puerto.")] = 8090,
    reload: Annotated[bool, typer.Option(help="Recarga en caliente (desarrollo).")] = False,
) -> None:
    """Arranca la API REST y el servidor MCP (Streamable HTTP en /mcp/)."""
    import uvicorn

    uvicorn.run(
        "depsentinel.entrypoints.http.app:create_app",
        factory=True,
        host=host,
        port=port,
        reload=reload,
        proxy_headers=True,
        forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS", "127.0.0.1"),
        server_header=False,
        log_config=None,
    )


@app.command()
def scheduler(
    once: Annotated[bool, typer.Option(help="Ejecuta un único ciclo y termina.")] = False,
) -> None:
    """Proceso de la watchlist: re-audita los repositorios vigilados y envía alertas."""
    from depsentinel.entrypoints.scheduler.runner import run_scheduler

    settings = get_settings()
    configure_logging(settings.log_level, json_format=settings.log_json)

    async def run() -> int:
        async with server_factory(settings) as container:
            return await run_scheduler(container, interval=settings.scheduler_interval_seconds, once=once)

    _run(run())


@app.command("mcp-stdio")
def mcp_stdio(
    memory: Annotated[bool, typer.Option(help="Sin base de datos: auditorías en memoria del proceso.")] = False,
) -> None:
    """Servidor MCP por stdio (para Claude Desktop, VS Code, Copilot CLI...). Los logs van a stderr."""
    from depsentinel.entrypoints.container_ref import ContainerRef
    from depsentinel.entrypoints.mcp.server import build_mcp_server, run_stdio

    settings = get_settings()
    configure_logging(settings.log_level, json_format=settings.log_json)

    async def run() -> None:
        factory = local_factory if memory else server_factory
        async with factory(settings) as container:
            await run_stdio(build_mcp_server(ContainerRef(container)))

    _run(run())


@app.command()
def version() -> None:
    """Versión de DepSentinel."""
    typer.echo(__version__)


# --------------------------------------------------------------------------- API keys


@apikey_app.command("create")
def apikey_create(
    name: Annotated[str, typer.Option(help="Nombre descriptivo.")],
    scope: Annotated[list[str], typer.Option(help="Scope (repetible): audits:read, audits:write, ..., admin.")],
    expires_days: Annotated[int | None, typer.Option(help="Caducidad en días.")] = None,
) -> None:
    """Crea una API key. El secreto se imprime UNA vez por stdout."""
    from datetime import UTC, datetime, timedelta

    settings = _settings()

    async def run() -> Exit:
        async with server_factory(settings) as container:
            expires = datetime.now(UTC) + timedelta(days=expires_days) if expires_days else None
            key, token = await container.api_keys.create(SYSTEM, name, scope, expires)
        _err(f"API key '{key.name}' ({key.id}) con scopes {', '.join(sorted(s.value for s in key.scopes))}")
        typer.echo(token)
        return Exit.OK

    _guard(lambda: _run(run()))


@apikey_app.command("list")
def apikey_list() -> None:
    """Lista las API keys (sin secretos)."""
    settings = _settings()

    async def run() -> Exit:
        async with server_factory(settings) as container:
            keys = await container.api_keys.list_keys(SYSTEM)
        for key in keys:
            state = "revocada" if key.revoked_at else "activa"
            typer.echo(
                f"{key.id}  {key.prefix}…  {key.name:<24} {state:<9} {','.join(sorted(s.value for s in key.scopes))}"
            )
        return Exit.OK

    _guard(lambda: _run(run()))


@apikey_app.command("revoke")
def apikey_revoke(key_id: Annotated[str, typer.Argument(help="Id de la API key.")]) -> None:
    """Revoca una API key."""
    settings = _settings()

    async def run() -> Exit:
        async with server_factory(settings) as container:
            key = await container.api_keys.revoke(SYSTEM, key_id)
        typer.echo(f"Revocada {key.id} ({key.name})")
        return Exit.OK

    _guard(lambda: _run(run()))


# --------------------------------------------------------------------------- base de datos y políticas


def alembic_config_path() -> Path:
    candidates = [
        os.environ.get("DEPSENTINEL_ALEMBIC_INI", ""),
        "alembic.ini",
        str(Path(__file__).resolve().parents[4] / "alembic.ini"),
    ]
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    raise InvalidInput("no se encuentra alembic.ini (define DEPSENTINEL_ALEMBIC_INI)")


@db_app.command("upgrade")
def db_upgrade(revision: Annotated[str, typer.Argument(help="Revisión destino.")] = "head") -> None:
    """Aplica las migraciones pendientes."""
    from alembic import command
    from alembic.config import Config

    def run() -> Exit:
        ini = alembic_config_path()
        config = Config(str(ini))
        config.set_main_option("script_location", str(ini.parent / "migrations"))
        command.upgrade(config, revision)
        return Exit.OK

    _guard(run)


@policy_app.command("show")
def policy_show(name: Annotated[str, typer.Argument(help="Nombre de la política integrada.")] = "default") -> None:
    """Muestra una política integrada en YAML."""
    settings = _settings()

    async def run() -> Exit:
        async with local_factory(settings) as container:
            typer.echo(await container.policies.export(_principal(container), name), nl=False)
        return Exit.OK

    _guard(lambda: _run(run()))


@policy_app.command("validate")
def policy_validate(path: Annotated[Path, typer.Argument(help="Fichero YAML.", exists=True, dir_okay=False)]) -> None:
    """Valida un fichero de política (código 2 si no es válida)."""
    settings = _settings()

    async def run() -> Exit:
        async with local_factory(settings) as container:
            policy = container.policies.parse(path.read_text(encoding="utf-8"))
        typer.echo(json.dumps({"valid": True, "name": policy.name}, ensure_ascii=False))
        return Exit.OK

    _guard(lambda: _run(run()))


def main() -> None:
    app()
