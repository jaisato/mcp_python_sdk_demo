"""Servidor MCP con el ``Client`` del SDK en memoria (sin red), en modo moderno y legacy."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import replace

import pytest
from mcp import Client
from mcp.shared.exceptions import MCPError

from depsentinel.application.security import Principal, Scope
from depsentinel.domain.severity import Severity
from depsentinel.entrypoints.container_ref import ContainerRef
from depsentinel.entrypoints.mcp.server import build_mcp_server
from depsentinel.entrypoints.mcp.tools import build_tools
from tests.factories import WEBAPP_MAIN, Harness, vuln

TOOLS = {
    "audit_repository", "audit_manifest", "check_package", "get_audit", "list_audits", "compare_audits",
    "compare_refs", "explain_vulnerability", "list_policies", "watch_repository", "unwatch_repository",
    "list_watches",
}  # fmt: skip


@pytest.fixture
def seeded(harness: Harness) -> Harness:
    harness.repos.add("acme/webapp", "main", WEBAPP_MAIN)
    harness.repos.add("acme/webapp", "feature", {"requirements.txt": "jinja2==3.1.6\n"})
    harness.vulns.add("pypi:jinja2@2.10", vuln("GHSA-462w-v97r-4m45", Severity.HIGH, aliases=("CVE-2019-10906",)))
    return harness


@pytest.fixture
async def client(seeded: Harness) -> AsyncIterator[Client]:
    async with Client(build_mcp_server(ContainerRef(seeded.container)), raise_exceptions=True) as c:
        yield c


async def test_lists_tools_with_schemas_and_annotations(client: Client) -> None:
    tools = {t.name: t for t in (await client.list_tools()).tools}
    assert set(tools) == TOOLS
    check = tools["check_package"]
    assert check.annotations is not None and check.annotations.read_only_hint is True
    assert check.input_schema["properties"]["ecosystem"]["enum"] == ["pypi", "npm", "go"]
    assert check.output_schema is not None
    assert tools["unwatch_repository"].annotations.destructive_hint is True  # type: ignore[union-attr]


async def test_audit_tools_return_structured_content_and_progress(client: Client) -> None:
    events: list[str] = []

    async def on_progress(progress: float, total: float | None, message: str | None) -> None:
        events.append(message or "")

    result = await client.call_tool("audit_repository", {"repository": "acme/webapp"}, progress_callback=on_progress)
    assert not result.is_error
    data = result.structured_content
    assert data is not None and data["verdict"] == "fail" and data["report_uri"].startswith("depsentinel://audits/")
    assert any("Consultando OSV" in e for e in events)
    text = result.content[0].text  # type: ignore[union-attr]
    assert "<datos-externos" in text and "Veredicto: FAIL" in text

    manifest = await client.call_tool("audit_manifest", {"filename": "requirements.txt", "content": "jinja2==3.1.6\n"})
    assert manifest.structured_content and manifest.structured_content["verdict"] == "pass"

    audit_id = data["id"]
    got = await client.call_tool("get_audit", {"audit_id": audit_id})
    assert got.structured_content and got.structured_content["id"] == audit_id
    listed = await client.call_tool("list_audits", {"limit": 1})
    assert listed.structured_content and len(listed.structured_content["items"]) == 1
    assert listed.structured_content["next_before"] is not None
    page = await client.call_tool("list_audits", {"before": listed.structured_content["next_before"]})
    assert not page.is_error
    # Sin zona horaria no se puede comparar con created_at (en memoria era un TypeError).
    naive = await client.call_tool("list_audits", {"before": "2030-01-01T00:00:00"})
    assert naive.is_error and "Argumentos no válidos" in naive.content[0].text  # type: ignore[union-attr]
    filtered = await client.call_tool("list_audits", {"verdict": "fail"})
    assert filtered.structured_content and len(filtered.structured_content["items"]) == 1
    diff = await client.call_tool(
        "compare_audits", {"base_audit_id": audit_id, "head_audit_id": manifest.structured_content["id"]}
    )
    assert diff.structured_content and diff.structured_content["resolved_findings"]
    refs = await client.call_tool(
        "compare_refs", {"repository": "acme/webapp", "base_ref": "main", "head_ref": "feature"}
    )
    assert refs.structured_content and refs.structured_content["diff"]["updated"]


async def test_package_policy_and_watch_tools(client: Client) -> None:
    check = await client.call_tool("check_package", {"ecosystem": "pypi", "name": "jinja2", "version": "2.10"})
    assert check.structured_content and check.structured_content["verdict"] == "fail"
    explain = await client.call_tool("explain_vulnerability", {"vulnerability_id": "CVE-2019-10906"})
    assert explain.structured_content and explain.structured_content["id"] == "GHSA-462w-v97r-4m45"
    policies = await client.call_tool("list_policies", {})
    assert policies.structured_content and [p["name"] for p in policies.structured_content["items"]] == [
        "default",
        "strict",
    ]

    created = await client.call_tool(
        "watch_repository",
        {
            "repository": "acme/webapp",
            "cron": "0 7 * * *",
            "channels": [{"type": "webhook", "url": "https://h.example/x"}],
        },
    )
    assert (
        created.structured_content and created.structured_content["channels"][0]["destination"] == "https://h.example/…"
    )
    watch_id = created.structured_content["id"]
    watches = await client.call_tool("list_watches", {})
    assert watches.structured_content and watches.structured_content["items"][0]["id"] == watch_id
    removed = await client.call_tool("unwatch_repository", {"watch_id": watch_id})
    assert removed.structured_content == {"watch_id": watch_id, "deleted": True}


@pytest.mark.parametrize(
    ("tool", "arguments", "message"),
    [
        ("check_package", {"ecosystem": "cargo", "name": "x", "version": "1"}, "Argumentos no válidos"),
        ("audit_repository", {"repository": "../../user"}, "Argumentos no válidos"),
        ("get_audit", {"audit_id": "00000000-0000-4000-8000-000000000999"}, "not_found"),
        ("audit_manifest", {"filename": "Gemfile", "content": "x"}, "invalid_input"),
        ("explain_vulnerability", {"vulnerability_id": "GHSA-none-none-none"}, "no existe"),
        ("nonexistent", {}, "Herramienta desconocida"),
        ("list_policies", {"unexpected": 1}, "Argumentos no válidos"),
    ],
)
async def test_errors_are_readable_tool_results(
    client: Client, tool: str, arguments: dict[str, object], message: str
) -> None:
    result = await client.call_tool(tool, arguments)
    assert result.is_error
    assert message in result.content[0].text  # type: ignore[union-attr]


async def test_scopes_apply_to_local_identity(seeded: Harness) -> None:
    reader = Principal("local", "local", frozenset({Scope.AUDITS_READ}))
    seeded.container = replace(seeded.container, local_principal=reader)
    async with Client(build_mcp_server(ContainerRef(seeded.container))) as c:
        result = await c.call_tool("audit_repository", {"repository": "acme/webapp"})
        assert result.is_error and "audits:write" in result.content[0].text  # type: ignore[union-attr]
        ok = await c.call_tool("list_policies", {})
        assert not ok.is_error


async def test_unexpected_errors_are_hidden(seeded: Harness) -> None:
    async def boom(*args: object, **kwargs: object) -> None:
        raise RuntimeError("detalle interno secreto")

    object.__setattr__(seeded.container.policies, "list_policies", boom)
    async with Client(build_mcp_server(ContainerRef(seeded.container))) as c:
        result = await c.call_tool("list_policies", {})
    assert result.is_error
    text = result.content[0].text  # type: ignore[union-attr]
    assert "Error interno inesperado" in text and "secreto" not in text


async def test_resources(client: Client, seeded: Harness) -> None:
    audit = await seeded.container.audits.audit_manifest(
        seeded.container.local_principal, "requirements.txt", "jinja2==2.10\n"
    )
    resources = (await client.list_resources()).resources
    uris = {r.uri for r in resources}
    assert "depsentinel://policies/default" in uris and f"depsentinel://audits/{audit.id}" in uris
    templates = (await client.list_resource_templates()).resource_templates
    assert {t.uri_template for t in templates} == {
        "depsentinel://audits/{audit_id}", "depsentinel://audits/{audit_id}/sbom", "depsentinel://policies/{name}"
    }  # fmt: skip

    report = await client.read_resource(f"depsentinel://audits/{audit.id}")
    assert report.contents[0].text.startswith("# Informe DepSentinel")  # type: ignore[union-attr]
    sbom = await client.read_resource(f"depsentinel://audits/{audit.id}/sbom")
    assert '"bomFormat": "CycloneDX"' in sbom.contents[0].text  # type: ignore[union-attr]
    policy = await client.read_resource("depsentinel://policies/strict")
    assert policy.contents[0].mime_type == "application/yaml"

    for uri in ("depsentinel://nope", "depsentinel://audits/00000000-0000-4000-8000-000000000999"):
        with pytest.raises(MCPError):
            await client.read_resource(uri)


async def test_prompts(client: Client) -> None:
    prompts = {p.name for p in (await client.list_prompts()).prompts}
    assert prompts == {"triage_vulnerabilities", "pr_supply_chain_review", "remediation_plan"}
    audit_id = "00000000-0000-4000-8000-000000000001"
    triage = await client.get_prompt("triage_vulnerabilities", {"audit_id": audit_id})
    assert audit_id in triage.messages[0].content.text  # type: ignore[union-attr]
    review = await client.get_prompt(
        "pr_supply_chain_review", {"repository": "acme/webapp", "base_ref": "main", "head_ref": "feat/x"}
    )
    assert "compare_refs" in review.messages[0].content.text  # type: ignore[union-attr]
    plan = await client.get_prompt("remediation_plan", {"audit_id": audit_id})
    assert "get_audit" in plan.messages[0].content.text  # type: ignore[union-attr]
    for name, args in [
        ("triage_vulnerabilities", {}),
        ("triage_vulnerabilities", {"audit_id": "x; rm -rf /"}),
        ("missing", {}),
    ]:
        with pytest.raises(MCPError):
            await client.get_prompt(name, args)


async def test_legacy_clients_are_supported(seeded: Harness) -> None:
    async with Client(build_mcp_server(ContainerRef(seeded.container)), mode="legacy") as c:
        result = await c.call_tool("check_package", {"ecosystem": "pypi", "name": "jinja2", "version": "2.10"})
    assert result.structured_content and result.structured_content["verdict"] == "fail"


def test_registry_rejects_duplicates() -> None:
    registry = build_tools(ContainerRef())
    with pytest.raises(ValueError, match="duplicada"):
        registry.tool(
            name="get_audit",
            title="x",
            description="x",
            input_model=object,
            output_model=object,
            summarize=str,  # type: ignore[arg-type]
        )(lambda ctx, args: None)  # type: ignore[arg-type,return-value]
    assert registry.input_schema("nope") is None
    with pytest.raises(RuntimeError):
        ContainerRef().get()
