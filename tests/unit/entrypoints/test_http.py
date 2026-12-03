"""API REST y MCP sobre HTTP (ASGI en proceso) con autenticación por API key."""

from __future__ import annotations

import json
from collections.abc import AsyncIterator
from dataclasses import dataclass, replace

import httpx2
import pytest
from fastapi import FastAPI
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from pydantic import SecretStr

from depsentinel.application.errors import RateLimited
from depsentinel.domain.severity import Severity
from depsentinel.entrypoints.http.app import create_app
from depsentinel.entrypoints.mcp.server import transport_security
from tests.factories import ADMIN, WEBAPP_MAIN, Harness, make_settings, vuln

BASE = "http://localhost:8090"


@dataclass
class Api:
    http: httpx2.AsyncClient
    app: FastAPI
    harness: Harness
    admin: dict[str, str]
    reader: dict[str, str]
    writer: dict[str, str]


async def _keys(harness: Harness) -> tuple[str, str, str]:
    keys = harness.container.api_keys
    admin = (await keys.create(ADMIN, "admin", ["admin"]))[1]
    reader = (await keys.create(ADMIN, "reader", ["audits:read"]))[1]
    writer = (await keys.create(ADMIN, "writer", ["audits:read", "audits:write"]))[1]
    return admin, reader, writer


@pytest.fixture
async def api(harness: Harness) -> AsyncIterator[Api]:
    harness.repos.add("acme/webapp", "main", WEBAPP_MAIN)
    harness.repos.add("acme/webapp", "feature", {"requirements.txt": "jinja2==3.1.6\n"})
    harness.vulns.add("pypi:jinja2@2.10", vuln("GHSA-462w-v97r-4m45", Severity.HIGH, aliases=("CVE-2019-10906",)))
    app = create_app(container=harness.container)
    admin, reader, writer = await _keys(harness)
    async with app.router.lifespan_context(app):
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=BASE) as http:
            yield Api(
                http,
                app,
                harness,
                {"Authorization": f"Bearer {admin}"},
                {"Authorization": f"Bearer {reader}"},
                {"Authorization": f"Bearer {writer}"},
            )


def is_problem(response: httpx2.Response, status: int, code: str | None = None) -> dict[str, object]:
    assert response.status_code == status, response.text
    assert response.headers["content-type"].startswith("application/problem+json")
    body: dict[str, object] = response.json()
    assert body["status"] == status
    if code:
        assert body["code"] == code
    return body


# --------------------------------------------------------------------------- salud y auth


async def test_health_ready_metrics_and_root(api: Api) -> None:
    assert (await api.http.get("/healthz")).json()["status"] == "ok"
    assert (await api.http.get("/readyz")).json()["status"] == "ready"
    assert (await api.http.get("/")).json()["mcp"] == "/mcp/"
    metrics = await api.http.get("/metrics")
    assert metrics.status_code == 200 and "depsentinel_http_requests_total" in metrics.text
    response = await api.http.get("/healthz", headers={"x-request-id": "abcdefgh-1234"})
    assert response.headers["x-request-id"] == "abcdefgh-1234"

    async def down() -> None:
        raise ConnectionError("db")

    api.harness.container.readiness = down
    is_problem(await api.http.get("/readyz"), 503, "not_ready")


async def test_metrics_token(harness: Harness) -> None:
    harness.container.settings = make_settings(metrics_token=SecretStr("m3tr1cs"))
    app = create_app(container=harness.container)
    async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=BASE) as http:
        is_problem(await http.get("/metrics"), 401)
        assert (await http.get("/metrics", headers={"Authorization": "Bearer m3tr1cs"})).status_code == 200


async def test_authentication_and_authorization(api: Api) -> None:
    missing = await api.http.get("/api/v1/audits")
    is_problem(missing, 401, "unauthorized")
    assert missing.headers["www-authenticate"].startswith("Bearer")
    is_problem(await api.http.get("/api/v1/audits", headers={"Authorization": "Bearer dsk_nope"}), 401)
    is_problem(await api.http.get("/api/v1/audits", headers={"Authorization": "Basic abc"}), 401)
    forbidden = await api.http.post(
        "/api/v1/audits/manifest", headers=api.reader, json={"filename": "requirements.txt", "content": "a==1"}
    )
    is_problem(forbidden, 403, "forbidden")
    is_problem(await api.http.get("/api/v1/api-keys", headers=api.writer), 403)


# --------------------------------------------------------------------------- auditorías


async def test_audit_lifecycle(api: Api) -> None:
    created = await api.http.post("/api/v1/audits/repository", headers=api.writer, json={"repository": "acme/webapp"})
    assert created.status_code == 201, created.text
    audit = created.json()
    assert audit["verdict"] == "fail" and "packages" not in audit
    audit_id = audit["id"]

    manifest = await api.http.post(
        "/api/v1/audits/manifest",
        headers=api.writer,
        json={"filename": "requirements.txt", "content": "jinja2==3.1.6\n", "policy": "strict"},
    )
    assert manifest.status_code == 201 and manifest.json()["policy"] == "strict"

    detail = (await api.http.get(f"/api/v1/audits/{audit_id}", headers=api.reader)).json()
    assert detail["packages"] and detail["findings_total"] == len(detail["findings"])

    listing = (await api.http.get("/api/v1/audits", params={"limit": 1}, headers=api.reader)).json()
    assert len(listing["items"]) == 1 and listing["next_before"]
    by_repo = (await api.http.get("/api/v1/audits", params={"repository": "acme/webapp", "verdict": "fail"},
                                  headers=api.reader)).json()  # fmt: skip
    assert [i["id"] for i in by_repo["items"]] == [audit_id]

    diff = await api.http.get(
        "/api/v1/audits/compare", params={"base": audit_id, "head": manifest.json()["id"]}, headers=api.reader
    )
    assert diff.status_code == 200 and diff.json()["resolved_findings"]

    refs = await api.http.post(
        "/api/v1/audits/compare-refs",
        headers=api.writer,
        json={"repository": "acme/webapp", "base_ref": "main", "head_ref": "feature"},
    )
    assert refs.status_code == 200 and refs.json()["diff"]["updated"][0]["package"] == "pypi:jinja2"


@pytest.mark.parametrize(
    ("fmt", "media", "disposition"),
    [("md", "text/markdown", "inline"), ("html", "text/html", "inline"), ("json", "application/json", "inline"),
     ("pdf", "application/pdf", "attachment"), ("docx", "application/vnd.openxmlformats", "attachment")],
)  # fmt: skip
async def test_reports(api: Api, fmt: str, media: str, disposition: str) -> None:
    audit = await api.http.post(
        "/api/v1/audits/manifest",
        headers=api.writer,
        json={"filename": "requirements.txt", "content": "jinja2==2.10\n"},
    )
    response = await api.http.get(f"/api/v1/audits/{audit.json()['id']}/report.{fmt}", headers=api.reader)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith(media)
    assert response.headers["content-disposition"].startswith(disposition)
    assert "default-src 'none'" in response.headers["content-security-policy"]


async def test_sbom_and_errors(api: Api) -> None:
    audit = await api.http.post(
        "/api/v1/audits/manifest",
        headers=api.writer,
        json={"filename": "requirements.txt", "content": "jinja2==2.10\n"},
    )
    audit_id = audit.json()["id"]
    sbom = await api.http.get(f"/api/v1/audits/{audit_id}/sbom", headers=api.reader)
    assert sbom.json()["bomFormat"] == "CycloneDX"
    is_problem(await api.http.get(f"/api/v1/audits/{audit_id}/report.xls", headers=api.reader), 422)
    is_problem(await api.http.get("/api/v1/audits/not-an-id", headers=api.reader), 404, "not_found")
    invalid = is_problem(
        await api.http.post("/api/v1/audits/repository", headers=api.writer, json={"repository": "../user"}),
        422,
        "validation_error",
    )
    assert invalid["errors"]
    is_problem(
        await api.http.post(
            "/api/v1/audits/manifest", headers=api.writer, json={"filename": "Gemfile", "content": "x"}
        ),
        422,
        "invalid_input",
    )


async def test_upstream_errors_map_to_5xx(api: Api) -> None:
    api.harness.repos.fail_with = RateLimited("github", "límite agotado", retry_after=30)
    response = await api.http.post("/api/v1/audits/repository", headers=api.writer, json={"repository": "acme/webapp"})
    is_problem(response, 503, "rate_limited")
    assert response.headers["retry-after"] == "31"


async def test_unexpected_errors_are_500_problems(api: Api) -> None:
    async def boom(*args: object) -> None:
        raise RuntimeError("secreto")

    object.__setattr__(api.harness.container.policies, "list_policies", boom)
    async with httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=api.app, raise_app_exceptions=False), base_url=BASE
    ) as http:
        body = is_problem(await http.get("/api/v1/policies", headers=api.reader), 500, "internal_error")
    assert "secreto" not in json.dumps(body)


# --------------------------------------------------------------------------- paquetes, políticas, vigilancias, keys


async def test_packages_and_vulnerabilities(api: Api) -> None:
    report = await api.http.get("/api/v1/packages/pypi/jinja2/versions/2.10", headers=api.reader)
    assert report.json()["verdict"] == "fail"
    scoped = await api.http.get("/api/v1/packages/npm/@babel/core/versions/7.24.0", headers=api.reader)
    assert scoped.json()["package"]["name"] == "@babel/core"
    go = await api.http.get("/api/v1/packages/go/github.com/gin-gonic/gin/versions/v1.6.0", headers=api.reader)
    assert go.json()["package"]["purl"] == "pkg:golang/github.com/gin-gonic/gin@v1.6.0"
    is_problem(await api.http.get("/api/v1/packages/cargo/serde/versions/1.0", headers=api.reader), 422)
    explained = await api.http.get("/api/v1/vulnerabilities/CVE-2019-10906", headers=api.reader)
    assert explained.json()["id"] == "GHSA-462w-v97r-4m45"
    is_problem(await api.http.get("/api/v1/vulnerabilities/GHSA-zzzz", headers=api.reader), 404)


async def test_policies_api(api: Api) -> None:
    listing = (await api.http.get("/api/v1/policies", headers=api.reader)).json()
    assert [p["name"] for p in listing["items"]] == ["default", "strict"]
    assert (await api.http.get("/api/v1/policies/default", headers=api.reader)).json()["builtin"] is True
    yaml_text = await api.http.get("/api/v1/policies/strict", params={"format": "yaml"}, headers=api.reader)
    assert yaml_text.headers["content-type"].startswith("application/yaml") and "name: strict" in yaml_text.text

    put = await api.http.put(
        "/api/v1/policies/acme", headers=api.admin, json={"vulnerabilities": {"fail_on": "critical"}}
    )
    assert put.status_code == 200 and put.json()["definition"]["vulnerabilities"]["fail_on"] == "critical"
    put_yaml = await api.http.put(
        "/api/v1/policies/acme",
        headers={**api.admin, "Content-Type": "application/yaml"},
        content="name: acme\nhygiene:\n  include_dev: true\n",
    )
    assert put_yaml.json()["definition"]["hygiene"]["include_dev"] is True
    is_problem(await api.http.put("/api/v1/policies/acme", headers=api.admin, json={"name": "other"}), 422)
    is_problem(await api.http.put("/api/v1/policies/acme", headers=api.admin, content=b"{nope"), 422)
    is_problem(await api.http.put("/api/v1/policies/acme", headers=api.admin, json=[1, 2]), 422)
    is_problem(await api.http.put("/api/v1/policies/acme", headers=api.admin, content=b"x" * 300_000), 422)
    is_problem(await api.http.put("/api/v1/policies/default", headers=api.admin, json={}), 409, "conflict")
    is_problem(await api.http.put("/api/v1/policies/acme", headers=api.reader, json={}), 403)
    assert (await api.http.delete("/api/v1/policies/acme", headers=api.admin)).status_code == 204
    is_problem(await api.http.delete("/api/v1/policies/acme", headers=api.admin), 404)


async def test_watches_api(api: Api) -> None:
    created = await api.http.post(
        "/api/v1/watches",
        headers=api.admin,
        json={
            "repository": "acme/webapp",
            "timezone": "Europe/Madrid",
            "channels": [{"type": "webhook", "url": "https://h.example/x"}],
        },
    )
    assert created.status_code == 201, created.text
    watch_id = created.json()["id"]
    assert [w["id"] for w in (await api.http.get("/api/v1/watches", headers=api.reader)).json()["items"]] == [watch_id]
    assert (await api.http.get(f"/api/v1/watches/{watch_id}", headers=api.reader)).json()["timezone"] == "Europe/Madrid"
    paused = await api.http.patch(f"/api/v1/watches/{watch_id}", headers=api.admin, json={"enabled": False})
    assert paused.json()["enabled"] is False
    run = (await api.http.post(f"/api/v1/watches/{watch_id}/run", headers=api.admin)).json()
    assert run["alerted"] and run["worsened"] and run["audit"]["verdict"] == "fail"
    deliveries = (await api.http.get(f"/api/v1/watches/{watch_id}/deliveries", headers=api.reader)).json()
    assert deliveries[0]["status"] == "sent"
    assert len(api.harness.notifier.sent) == 1
    is_problem(
        await api.http.post("/api/v1/watches", headers=api.admin, json={"repository": "acme/webapp", "cron": "nope"}),
        422,
        "invalid_input",
    )
    assert (await api.http.delete(f"/api/v1/watches/{watch_id}", headers=api.admin)).status_code == 204
    is_problem(await api.http.get(f"/api/v1/watches/{watch_id}", headers=api.reader), 404)


async def test_enabling_an_unschedulable_watch_is_a_client_error(api: Api) -> None:
    """Activar una vigilancia cuyo cron guardado ya no se puede planificar daba 500: es un 422 y no la modifica."""
    created = await api.http.post("/api/v1/watches", headers=api.admin, json={"repository": "acme/webapp"})
    url = f"/api/v1/watches/{created.json()['id']}"
    assert (await api.http.patch(url, headers=api.admin, json={"enabled": False})).status_code == 200
    stored = api.harness.store.watches
    [key] = stored
    # Se guardó con croniter 6.2.4, que la aceptaba; la 7.0.0 no encuentra ninguna fecha (31/5 en febrero).
    stored[key] = before = replace(stored[key], cron="0 0 31/5 2 *")

    body = is_problem(await api.http.patch(url, headers=api.admin, json={"enabled": True}), 422, "invalid_input")
    assert "no se puede planificar el cron '0 0 31/5 2 *' (UTC)" in str(body["detail"])
    assert stored[key] == before
    assert (await api.http.patch(url, headers=api.admin, json={"enabled": False})).status_code == 200  # pausar, sí


async def test_api_keys_api(api: Api) -> None:
    created = await api.http.post("/api/v1/api-keys", headers=api.admin, json={"name": "ci", "scopes": ["audits:read"]})
    assert created.status_code == 201
    token = created.json()["token"]
    assert (await api.http.get("/api/v1/audits", headers={"Authorization": f"Bearer {token}"})).status_code == 200
    keys = (await api.http.get("/api/v1/api-keys", headers=api.admin)).json()
    assert "token" not in keys[0] and len(keys) == 4
    revoked = await api.http.delete(f"/api/v1/api-keys/{created.json()['id']}", headers=api.admin)
    assert revoked.json()["revoked_at"]
    is_problem(await api.http.get("/api/v1/audits", headers={"Authorization": f"Bearer {token}"}), 401)
    is_problem(await api.http.post("/api/v1/api-keys", headers=api.admin, json={"name": "x", "scopes": ["root"]}), 422)
    # Una caducidad sin zona horaria era un 500 (TypeError al compararla con el reloj).
    naive = {"name": "x", "scopes": ["audits:read"], "expires_at": "2030-01-01T00:00:00"}
    is_problem(await api.http.post("/api/v1/api-keys", headers=api.admin, json=naive), 422)
    aware = await api.http.post(
        "/api/v1/api-keys", headers=api.admin, json={**naive, "expires_at": "2030-01-01T00:00:00Z"}
    )
    assert aware.status_code == 201 and aware.json()["expires_at"].startswith("2030-01-01T00:00:00")


async def test_listing_audits_requires_an_aware_before(api: Api) -> None:
    listing = await api.http.get("/api/v1/audits", params={"before": "2030-01-01T00:00:00+02:00"}, headers=api.reader)
    assert listing.status_code == 200
    is_problem(await api.http.get("/api/v1/audits", params={"before": "2030-01-01T00:00:00"}, headers=api.reader), 422)


async def test_openapi_documents_the_api(api: Api) -> None:
    spec = (await api.http.get("/openapi.json")).json()
    assert "/api/v1/audits/repository" in spec["paths"]
    assert spec["info"]["title"] == "DepSentinel API"


# --------------------------------------------------------------------------- MCP sobre HTTP


async def test_mcp_over_http_requires_api_key(api: Api) -> None:
    unauthenticated = await api.http.post("/mcp/", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    assert unauthenticated.status_code == 401
    assert "Bearer" in unauthenticated.headers["www-authenticate"]
    bad_host = await api.http.post(
        "/mcp", headers={**api.admin, "Host": "evil.example:8090", "Accept": "application/json, text/event-stream"},
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
    )  # fmt: skip
    assert bad_host.status_code == 421


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_mcp_client_over_http(api: Api, mode: str) -> None:
    for headers, can_write in ((api.writer, True), (api.reader, False)):
        async with httpx2.AsyncClient(transport=httpx2.ASGITransport(app=api.app), headers=headers) as http:
            async with Client(streamable_http_client(f"{BASE}/mcp", http_client=http), mode=mode) as client:  # type: ignore[arg-type]
                tools = await client.list_tools()
                assert len(tools.tools) == 12
                result = await client.call_tool(
                    "audit_manifest", {"filename": "requirements.txt", "content": "jinja2==2.10\n"}
                )
                assert result.is_error is (not can_write)
                if can_write:
                    assert result.structured_content and result.structured_content["verdict"] == "fail"
                resources = await client.list_resources()
                assert resources.resources


def test_transport_security_settings() -> None:
    assert transport_security(make_settings(mcp_allowed_hosts=["*"])).enable_dns_rebinding_protection is False
    strict = transport_security(make_settings(mcp_allowed_hosts="depsentinel.example,depsentinel.example:*"))
    assert strict.allowed_hosts == ["depsentinel.example", "depsentinel.example:*"]
