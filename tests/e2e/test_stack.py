"""E2E contra el stack levantado (``make test-e2e``): API real + scheduler real + Postgres, con GitHub, OSV y
deps.dev simulados y un receptor de webhooks que verifica la firma HMAC."""

from __future__ import annotations

import asyncio
import os
import time
from collections.abc import AsyncIterator
from typing import Any

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client

from depsentinel.application.security import SYSTEM
from depsentinel.bootstrap import server_container
from depsentinel.config import Settings

pytestmark = pytest.mark.e2e

BASE = os.environ.get("E2E_BASE_URL", "http://localhost:8090")
STUB = os.environ.get("E2E_STUB_URL", "http://localhost:8081")
SINK = os.environ.get("E2E_SINK_URL", "http://localhost:8082")
HOOK = f"{SINK}/hooks/e2e"


@pytest.fixture(scope="module")
def admin_token() -> str:
    """API key creada directamente en la base de datos del stack (mismo DATABASE_URL que la API)."""

    async def create() -> str:
        async with server_container(Settings()) as container:
            _, token = await container.api_keys.create(SYSTEM, "e2e", ["admin"])
            return token

    return asyncio.run(create())


@pytest.fixture
async def http(admin_token: str) -> AsyncIterator[httpx2.AsyncClient]:
    async with httpx2.AsyncClient(
        base_url=BASE, headers={"Authorization": f"Bearer {admin_token}"}, timeout=60.0
    ) as client:
        await client.post(f"{STUB}/_control/reset")
        await client.delete(f"{SINK}/received")
        yield client


async def _wait_for_alerts(
    http: httpx2.AsyncClient, watch_id: str, count: int, timeout: float = 60
) -> list[dict[str, Any]]:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        received = (await http.get(f"{SINK}/received")).json()
        alerts = [r for r in received if r["payload"].get("watch_id") == watch_id]
        if len(alerts) >= count:
            return alerts
        await asyncio.sleep(1)
    raise AssertionError(f"no llegaron {count} alertas de {watch_id} en {timeout}s")


async def test_stack_is_healthy(http: httpx2.AsyncClient) -> None:
    assert (await http.get("/healthz")).json()["status"] == "ok"
    assert (await http.get("/readyz")).json()["status"] == "ready"


async def test_rest_audit_reports_and_sbom(http: httpx2.AsyncClient) -> None:
    created = await http.post("/api/v1/audits/repository", json={"repository": "acme/webapp"})
    assert created.status_code == 201, created.text
    audit = created.json()
    assert audit["verdict"] == "fail"
    vulnerabilities = {f["vulnerability_id"] for f in audit["findings"] if f["kind"] == "vulnerability"}
    assert {"GHSA-462w-v97r-4m45", "GHSA-29mw-wpgm-hmr9", "GO-2021-0052"} <= vulnerabilities
    assert {m["path"] for m in audit["manifests"]} == {
        "requirements.txt",
        "frontend/package-lock.json",
        "service/go.mod",
    }

    pdf = await http.get(f"/api/v1/audits/{audit['id']}/report.pdf")
    assert pdf.status_code == 200 and pdf.content.startswith(b"%PDF")
    sbom = (await http.get(f"/api/v1/audits/{audit['id']}/sbom")).json()
    assert sbom["specVersion"] == "1.6" and sbom["vulnerabilities"]


async def test_mcp_over_http_reviews_a_pull_request(admin_token: str) -> None:
    async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {admin_token}"}, timeout=60.0) as http:
        async with Client(streamable_http_client(f"{BASE}/mcp", http_client=http)) as client:
            tools = {t.name for t in (await client.list_tools()).tools}
            assert "compare_refs" in tools
            result = await client.call_tool(
                "compare_refs", {"repository": "acme/webapp", "base_ref": "main", "head_ref": "feature/upgrade"}
            )
    assert not result.is_error
    diff = result.structured_content["diff"]  # type: ignore[index]
    new_ids = {f["vulnerability_id"] for f in diff["new_findings"]}
    resolved_ids = {f["vulnerability_id"] for f in diff["resolved_findings"]}
    assert "GHSA-test-pyya-ml01" in new_ids
    assert "GHSA-462w-v97r-4m45" in resolved_ids
    assert diff["worsened"] is True


async def test_scheduler_sends_signed_alerts_only_when_worse(http: httpx2.AsyncClient) -> None:
    created = await http.post(
        "/api/v1/watches",
        json={"repository": "acme/clean", "cron": "* * * * *", "channels": [{"type": "webhook", "url": HOOK}]},
    )
    assert created.status_code == 201, created.text
    watch_id = created.json()["id"]
    try:
        # Línea base: repositorio limpio -> el scheduler la ejecuta pero no alerta.
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            watch = (await http.get(f"/api/v1/watches/{watch_id}")).json()
            if watch["last_audit_id"]:
                break
            await asyncio.sleep(1)
        assert watch["last_verdict"] == "pass"
        assert (await http.get(f"{SINK}/received")).json() == []
        # Se pausa para que el scheduler no compita con la ejecución manual de abajo.
        assert (await http.patch(f"/api/v1/watches/{watch_id}", json={"enabled": False})).status_code == 200

        # Aparece un CVE nuevo en una dependencia del repositorio: la siguiente ejecución alerta.
        await http.post(
            f"{STUB}/_control/vulns",
            json={
                "id": "GHSA-e2e0-new0-cve0",
                "ecosystem": "PyPI",
                "name": "click",
                "version": "8.1.7",
                "fixed": "8.1.8",
            },
        )
        run = (await http.post(f"/api/v1/watches/{watch_id}/run")).json()
        assert run["alerted"] and run["worsened"] and run["new_findings"] == 1
        [alert] = await _wait_for_alerts(http, watch_id, 1)
        assert alert["signature_valid"] is True and alert["event"] == "watch.alert"
        assert alert["payload"]["new_findings"][0]["vulnerability_id"] == "GHSA-e2e0-new0-cve0"
        assert alert["payload"]["previous_verdict"] == "pass" and alert["payload"]["verdict"] == "fail"

        deliveries = (await http.get(f"/api/v1/watches/{watch_id}/deliveries")).json()
        assert deliveries[0]["status"] == "sent"
    finally:
        await http.delete(f"/api/v1/watches/{watch_id}")
