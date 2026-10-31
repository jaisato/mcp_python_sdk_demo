from __future__ import annotations

import asyncio
import json
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from depsentinel import __version__
from depsentinel.adapters.local_files import LocalDirectoryFiles
from depsentinel.adapters.parsers.catalog import default_registry
from depsentinel.application.errors import UpstreamError
from depsentinel.bootstrap import Container
from depsentinel.config import Settings
from depsentinel.domain.model import AuditStatus, Verdict
from depsentinel.domain.severity import Severity
from depsentinel.entrypoints.cli import main as cli
from depsentinel.entrypoints.scheduler import runner
from tests.factories import ADMIN, WEBAPP_MAIN, Harness, audit, finding, vuln

RUNNER = CliRunner()


@pytest.fixture
def wired(harness: Harness, monkeypatch: pytest.MonkeyPatch) -> Harness:
    harness.repos.add("acme/webapp", "main", WEBAPP_MAIN)
    harness.vulns.add("pypi:jinja2@2.10", vuln("GHSA-462w-v97r-4m45", Severity.HIGH))
    object.__setattr__(harness.container.audits, "_local_files", LocalDirectoryFiles(default_registry()))

    @asynccontextmanager
    async def factory(settings: Settings) -> AsyncIterator[Container]:
        yield harness.container

    monkeypatch.setattr(cli, "local_factory", factory)
    monkeypatch.setattr(cli, "server_factory", factory)
    return harness


def run(*args: str) -> Any:
    return RUNNER.invoke(cli.app, list(args))


@pytest.fixture
def manifest(tmp_path: Path) -> Path:
    path = tmp_path / "requirements.txt"
    path.write_text("jinja2==2.10\n")
    return path


def test_audit_file_table_and_exit_codes(wired: Harness, manifest: Path) -> None:
    result = run("audit", str(manifest))
    assert result.exit_code == 1, result.output
    assert "Veredicto: FAIL" in result.stdout and "GHSA-462w-v97r-4m45" in result.stdout
    assert run("audit", str(manifest), "--fail-on", "never").exit_code == 0
    assert run("audit", str(manifest), "--fail-on", "critical").exit_code == 0
    assert run("audit", str(manifest), "--fail-on", "high").exit_code == 1


def test_audit_outputs(wired: Harness, manifest: Path, tmp_path: Path) -> None:
    as_json = run("audit", str(manifest), "-f", "json", "--fail-on", "never")
    assert json.loads(as_json.stdout)["verdict"] == "fail"
    sbom = run("audit", str(manifest), "-f", "sbom", "--fail-on", "never")
    assert json.loads(sbom.stdout)["bomFormat"] == "CycloneDX"
    out = tmp_path / "informe.pdf"
    assert run("audit", str(manifest), "-f", "pdf", "-o", str(out), "--fail-on", "never").exit_code == 0
    assert out.read_bytes().startswith(b"%PDF")
    binary = run("audit", str(manifest), "-f", "docx")
    assert binary.exit_code == 2 and "--output" in binary.stderr


def test_audit_directory_repository_and_policy_file(wired: Harness, manifest: Path, tmp_path: Path) -> None:
    assert run("audit", str(manifest.parent)).exit_code == 1
    repo = run("audit", "acme/webapp", "--ref", "main", "--fail-on", "warn")
    assert repo.exit_code == 1 and "acme/webapp@main" in repo.stdout
    policy = tmp_path / "lenient.yaml"
    policy.write_text("name: lenient\nvulnerabilities:\n  fail_on: never\n")
    assert run("audit", str(manifest), "--policy-file", str(policy)).exit_code == 0
    assert run("audit", str(manifest.parent), "--policy-file", str(policy)).exit_code == 0
    assert run("audit", "acme/webapp", "--policy-file", str(policy)).exit_code == 2
    assert run("audit", "no-such-thing").exit_code == 2
    assert run("audit", str(manifest), "--policy", "ghost").exit_code == 2


def test_audit_degraded_and_upstream_errors(wired: Harness, manifest: Path) -> None:
    wired.licenses.fail = True
    degraded = run("audit", str(manifest), "--fail-on", "never")
    assert degraded.exit_code == 4 and "incompleta" in degraded.stderr
    assert run("audit", str(manifest), "--fail-on", "never", "--allow-degraded").exit_code == 0
    wired.repos.fail_with = UpstreamError("github", "caído")
    assert run("audit", "acme/webapp").exit_code == 3


def test_exit_code_rules() -> None:
    failing = audit(findings=(finding(severity=Severity.MEDIUM),), verdict=Verdict.WARN)
    assert cli.exit_code(failing, cli.FailOn.POLICY, allow_degraded=False) is cli.Exit.OK
    assert cli.exit_code(failing, cli.FailOn.WARN, allow_degraded=False) is cli.Exit.POLICY
    assert cli.exit_code(failing, cli.FailOn.MEDIUM, allow_degraded=False) is cli.Exit.POLICY
    assert cli.exit_code(failing, cli.FailOn.HIGH, allow_degraded=False) is cli.Exit.OK
    degraded = audit(status=AuditStatus.DEGRADED)
    assert cli.exit_code(degraded, cli.FailOn.NEVER, allow_degraded=False) is cli.Exit.DEGRADED


def test_check_command(wired: Harness) -> None:
    result = run("check", "pypi", "jinja2", "2.10")
    assert result.exit_code == 1 and "GHSA-462w-v97r-4m45" in result.stdout
    as_json = run("check", "pypi", "click", "8.1.7", "--json")
    assert as_json.exit_code == 0 and json.loads(as_json.stdout)["verdict"] == "pass"
    wired.licenses.fail = True
    assert "aviso" in run("check", "pypi", "click", "8.1.7").stderr
    assert run("check", "cobol", "x", "1").exit_code == 2


def test_api_key_commands(wired: Harness) -> None:
    created = run("apikey", "create", "--name", "ci", "--scope", "audits:read", "--expires-days", "30")
    assert created.exit_code == 0 and created.stdout.strip().startswith("dsk_")
    listed = run("apikey", "list")
    assert "ci" in listed.stdout and "activa" in listed.stdout
    key_id = next(iter(wired.store.api_keys))
    assert run("apikey", "revoke", key_id).exit_code == 0
    assert "revocada" in run("apikey", "list").stdout
    assert run("apikey", "revoke", "missing").exit_code == 2
    assert run("apikey", "create", "--name", "x", "--scope", "root").exit_code == 2


def test_policy_and_version_commands(wired: Harness, tmp_path: Path) -> None:
    assert "name: strict" in run("policy", "show", "strict").stdout
    assert run("policy", "show", "ghost").exit_code == 2
    good = tmp_path / "p.yaml"
    good.write_text("name: ok\n")
    assert json.loads(run("policy", "validate", str(good)).stdout) == {"valid": True, "name": "ok"}
    bad = tmp_path / "bad.yaml"
    bad.write_text("name: ok\nunknown: 1\n")
    assert run("policy", "validate", str(bad)).exit_code == 2
    # La version la fija release-please en cada release: se compara con la del paquete,
    # no con un literal que se queda viejo en cuanto se publica la siguiente.
    assert run("version").stdout.strip() == __version__


def test_db_serve_scheduler_and_stdio(wired: Harness, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    calls: dict[str, Any] = {}

    import alembic.command
    import uvicorn

    monkeypatch.setattr(alembic.command, "upgrade", lambda config, rev: calls.setdefault("upgrade", rev))
    assert run("db", "upgrade").exit_code == 0 and calls["upgrade"] == "head"
    monkeypatch.setenv("DEPSENTINEL_ALEMBIC_INI", str(tmp_path / "nope.ini"))
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(cli, "__file__", str(tmp_path / "a" / "b" / "c" / "d" / "main.py"))
    assert run("db", "upgrade").exit_code == 2

    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: calls.setdefault("serve", k))
    assert run("serve", "--port", "9999").exit_code == 0 and calls["serve"]["port"] == 9999

    assert run("scheduler", "--once").exit_code == 0

    async def fake_stdio(server: object) -> None:
        calls["stdio"] = server

    import depsentinel.entrypoints.mcp.server as mcp_server

    monkeypatch.setattr(mcp_server, "run_stdio", fake_stdio)
    assert run("mcp-stdio", "--memory").exit_code == 0 and "stdio" in calls


# --------------------------------------------------------------------------- scheduler


async def test_scheduler_runner_runs_and_stops(wired: Harness, monkeypatch: pytest.MonkeyPatch) -> None:
    await wired.container.watches.create(ADMIN, "acme/webapp", channels=[("webhook", "https://h.example/x")])
    beats: list[str] = []

    async def heartbeat(url: str) -> None:
        beats.append(url)

    monkeypatch.setattr(runner, "_heartbeat", heartbeat)
    wired.container.settings = wired.container.settings.model_copy(update={"scheduler_heartbeat_url": "https://hc/x"})
    assert await runner.run_scheduler(wired.container, interval=0.01, once=True, install_signals=False) == 1
    assert len(wired.notifier.sent) == 1 and beats == ["https://hc/x"]

    stop = asyncio.Event()

    async def stop_soon() -> None:
        await asyncio.sleep(0.05)
        stop.set()

    task = asyncio.create_task(stop_soon())
    ticks = await runner.run_scheduler(wired.container, interval=0.01, stop=stop, install_signals=False)
    await task
    assert ticks >= 1


async def test_scheduler_runner_survives_failures(wired: Harness, caplog: pytest.LogCaptureFixture) -> None:
    async def broken() -> Any:
        raise RuntimeError("db caída")

    object.__setattr__(wired.container.scheduler, "tick", broken)
    wired.container.maintenance = broken
    with caplog.at_level(logging.ERROR):
        assert await runner.run_scheduler(wired.container, interval=0, once=True, install_signals=False) == 1
    assert "ciclo del scheduler fallido" in caplog.text and "mantenimiento fallido" in caplog.text


async def test_heartbeat_failures_are_logged(caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.WARNING):
        await runner._heartbeat("http://127.0.0.1:9/nada")
    assert "heartbeat fallido" in caplog.text
