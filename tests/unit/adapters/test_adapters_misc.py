from __future__ import annotations

import asyncio
import io
import json
import socket
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import httpx2
import pytest
from docx import Document
from pypdf import PdfReader
from syrupy.assertion import SnapshotAssertion

from depsentinel.adapters.cache import CachedLicenseSource, CachedVulnerabilitySource, MemoryCache
from depsentinel.adapters.http import Retrier, build_client
from depsentinel.adapters.notify.channels import ChannelNotifier, alert_payload, pinned_request, sign, slack_payload
from depsentinel.adapters.notify.ssrf import UrlGuard, system_resolver
from depsentinel.adapters.policies.codec import YamlPolicyCodec, load_builtin_policies
from depsentinel.adapters.rendering.renderer import JinjaReportRenderer, md_escape
from depsentinel.adapters.schedule import CronScheduleCalculator
from depsentinel.adapters.telemetry import PrometheusTelemetry
from depsentinel.application.errors import InvalidInput, UpstreamError
from depsentinel.application.ports import ReportFormat
from depsentinel.domain.errors import InvalidPolicy, InvalidSchedule
from depsentinel.domain.model import (
    Action,
    Audit,
    AuditStatus,
    Ecosystem,
    FindingKind,
    ManifestInfo,
    ManifestKind,
    PackageRef,
    RiskScore,
    Verdict,
)
from depsentinel.domain.severity import Severity
from depsentinel.domain.watch import Alert, Channel, ChannelKind
from depsentinel.observability import ALERT_DELIVERIES, AUDITS, WATCH_RUNS
from tests.factories import assessment, audit, finding, pkg, vuln
from tests.stubs.fakes import FakeLicenseSource, FakeVulnerabilitySource

NOW = datetime(2026, 10, 1, 8, 0, tzinfo=UTC)
RENDERER = JinjaReportRenderer(product_version="2.0.0")


def sample_audit() -> Audit:
    jinja = pkg("jinja2", "2.10")
    evil = vuln(
        "GHSA-462w-v97r-4m45",
        Severity.HIGH,
        aliases=("CVE-2019-10906",),
        fixed=("2.10.1",),
        summary="Escape | <script>alert(1)</script> [link](http://evil) `code`",
    )
    base = audit(
        "11111111-2222-4333-8444-555555555555",
        findings=(
            replace(finding(package=jinja, vulnerability_id=evil.id), detail=evil.summary),
            finding(FindingKind.LICENSE_UNKNOWN, Action.WARN, Severity.NONE, jinja, None),
            finding(package=pkg("six", "1.0"), vulnerability_id="X-1", action=Action.INFO, waived_reason="aceptado"),
        ),
        packages=(assessment(jinja, evil, license=None), assessment(pkg("six", "1.0"))),
        verdict=Verdict.FAIL,
        status=AuditStatus.DEGRADED,
    )
    return replace(
        base,
        risk=RiskScore(62, "D"),
        manifests=(ManifestInfo("requirements.txt", Ecosystem.PYPI, ManifestKind.LOCKFILE, 2),),
        warnings=("Licencias no disponibles (deps.dev: caído); no se han evaluado.",),
    )


# --------------------------------------------------------------------------- informes


def test_markdown_report_snapshot(snapshot: SnapshotAssertion) -> None:
    assert RENDERER.markdown(sample_audit()) == snapshot


def test_markdown_escapes_third_party_text() -> None:
    text = RENDERER.markdown(sample_audit())
    assert "<script>" not in text and "\\<script\\>" in text
    assert "\\[link\\]" in text and "\\|" in text
    assert md_escape("a" * 600).endswith("…")
    assert md_escape(None) == ""


def test_html_report_is_sanitized() -> None:
    html = RENDERER.html(sample_audit())
    assert html.startswith("<!doctype html>")
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert 'class="verdict verdict-fail"' in html
    assert "exonerado" in html and "parcial" in html


async def test_binary_and_structured_formats() -> None:
    report = sample_audit()
    pdf = await RENDERER.render(report, ReportFormat.PDF)
    assert pdf.content.startswith(b"%PDF") and pdf.media_type == "application/pdf"
    text = "".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf.content)).pages)
    assert "acme/webapp" in text and "GHSA-462w-v97r-4m45" in text

    docx = await RENDERER.render(report, ReportFormat.DOCX)
    document = Document(io.BytesIO(docx.content))
    assert document.paragraphs[0].text.startswith("Informe DepSentinel")
    assert docx.filename == "depsentinel-acme-webapp-11111111.docx"

    data = json.loads((await RENDERER.render(report, ReportFormat.JSON)).content)
    assert data["verdict"] == "fail" and data["vulnerabilities"]["high"] == 1

    md = await RENDERER.render(report, ReportFormat.MARKDOWN)
    html = await RENDERER.render(report, ReportFormat.HTML)
    assert md.filename.endswith(".md") and html.media_type.startswith("text/html")


async def test_cyclonedx_sbom() -> None:
    report = sample_audit()
    lodash = PackageRef(Ecosystem.NPM, "@scope/lodash", "4.17.15")
    v4 = replace(
        vuln("V4-1", Severity.CRITICAL), cvss_vector="CVSS:4.0/AV:N", cwe_ids=("CWE-79", "NVD-CWE-Other", "CWE-\u00b2")
    )
    v3 = replace(vuln("V3-1"), cvss_vector="CVSS:3.0/AV:N", cvss_score=7.5, published=NOW)
    report = replace(report, packages=(*report.packages, assessment(lodash, v4, v3, dev=True)))
    sbom = json.loads((await RENDERER.render(report, ReportFormat.CYCLONEDX)).content)
    assert sbom["bomFormat"] == "CycloneDX" and sbom["specVersion"] == "1.6"
    refs = {c["purl"]: c for c in sbom["components"]}
    assert refs["pkg:npm/%40scope/lodash@4.17.15"]["scope"] == "optional"
    assert "licenses" not in refs["pkg:pypi/jinja2@2.10"]
    vulns = {v["id"]: v for v in sbom["vulnerabilities"]}
    assert vulns["V4-1"]["ratings"][0]["method"] == "CVSSv4" and vulns["V4-1"]["cwes"] == [79]
    assert vulns["V3-1"]["ratings"][0] == {
        "severity": "high",
        "score": 7.5,
        "vector": "CVSS:3.0/AV:N",
        "method": "CVSSv3",
    }
    assert vulns["GHSA-462w-v97r-4m45"]["recommendation"].endswith("2.10.1")
    assert sbom["metadata"]["component"]["version"] == "a" * 40


# --------------------------------------------------------------------------- caché


async def test_memory_cache_expiry_and_eviction() -> None:
    now = [0.0]
    cache = MemoryCache(max_items=2, clock=lambda: now[0])
    await cache.set_many({"a": 1, "b": 2}, ttl_seconds=10)
    await cache.set_many({"c": 3}, ttl_seconds=10)
    assert await cache.get_many(["a", "b", "c"]) == {"b": 2, "c": 3}
    now[0] = 11
    assert await cache.get_many(["b", "zz"]) == {}


async def test_cached_sources_hit_inner_once() -> None:
    inner = FakeVulnerabilitySource()
    inner.add("pypi:x@1", vuln("A-1"))
    cached = CachedVulnerabilitySource(inner, MemoryCache(), 60)
    refs = [PackageRef(Ecosystem.PYPI, "x", "1"), PackageRef(Ecosystem.PYPI, "y", "1")]
    first = await cached.vulnerabilities_for(refs)
    second = await cached.vulnerabilities_for(refs)
    assert first == second and len(inner.calls) == 1 and cached.name == "osv"
    assert (await cached.get("a-1")) is not None
    assert (await cached.get("A-1")) is not None
    assert await cached.get("missing") is None

    licenses = FakeLicenseSource(licenses={"pypi:x@1": "MIT"}, default=None)
    cached_licenses = CachedLicenseSource(licenses, MemoryCache(), 60)
    assert await cached_licenses.licenses_for(refs) == {refs[0]: "MIT", refs[1]: None}
    licenses.fail = True
    assert await cached_licenses.licenses_for(refs) == {refs[0]: "MIT", refs[1]: None}


# --------------------------------------------------------------------------- notificaciones


def resolver(mapping: dict[str, list[str]]):  # type: ignore[no-untyped-def]
    async def resolve(host: str, port: int) -> list[str]:
        if host not in mapping:
            raise OSError("NXDOMAIN")
        return mapping[host]

    return resolve


@pytest.mark.parametrize(
    ("url", "message"),
    [
        ("http://hooks.example.com/x", "https"),
        ("https:///nohost", "host"),
        ("https://internal.example.com/x", "no pública"),
        ("https://metadata.example.com/x", "no pública"),
        ("https://unknown.example.com/x", "resolver"),
        ("https://empty.example.com/x", "ninguna IP"),
        ("https://nat64.example.com/x", "no pública"),
        ("https://mapped.example.com/x", "no pública"),
        ("https://compat.example.com/x", "no pública"),
    ],
)
async def test_url_guard_blocks_ssrf(url: str, message: str) -> None:
    guard = UrlGuard(
        resolver=resolver(
            {
                "internal.example.com": ["10.0.0.5"],
                "metadata.example.com": ["169.254.169.254"],
                "empty.example.com": [],
                "nat64.example.com": ["64:ff9b::a9fe:a9fe"],
                "mapped.example.com": ["::ffff:127.0.0.1"],
                "compat.example.com": ["::a9fe:a9fe"],
            }
        )
    )
    with pytest.raises(InvalidInput, match=message):
        await guard.check(url)


async def test_url_guard_allows_public_and_private_in_dev() -> None:
    await UrlGuard(resolver=resolver({"hooks.example.com": ["93.184.216.34", "2606:2800:220:1::248"]})).check(
        "https://hooks.example.com/x"
    )
    # NAT64 o IPv4-compatible hacia una IPv4 pública siguen permitidos.
    await UrlGuard(resolver=resolver({"hooks.example.com": ["64:ff9b::5db8:d822"]})).check(
        "https://hooks.example.com/x"
    )
    await UrlGuard(resolver=resolver({"hooks.example.com": ["::5db8:d822"]})).check("https://hooks.example.com/x")
    await UrlGuard(allow_private=True).check("http://webhook-sink:8082/hooks/x")
    assert await system_resolver("localhost", 80)


def make_alert() -> Alert:
    return Alert(
        watch_id="w1",
        repository="acme/webapp",
        ref="main",
        audit_id="a1",
        verdict=Verdict.FAIL,
        previous_verdict=Verdict.PASS,
        risk=RiskScore(80, "F"),
        new_findings=(finding(),),
        resolved_count=0,
        created_at=NOW,
        report_url="https://ds/report",
    )


async def test_webhook_is_signed_and_slack_is_formatted() -> None:
    requests: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return httpx2.Response(500 if "fail" in str(request.url) else 204)

    guard = UrlGuard(allow_private=True)
    async with build_client(transport=httpx2.MockTransport(handler)) as client:
        notifier = ChannelNotifier(client, Retrier(attempts=1), guard, signing_secret="s3cr3t")
        await notifier.validate(Channel(ChannelKind.WEBHOOK, "https://ok.example/hook"))
        await notifier.send(Channel(ChannelKind.WEBHOOK, "https://ok.example/hook"), make_alert())
        await notifier.send(Channel(ChannelKind.SLACK, "https://hooks.slack.com/services/ok"), make_alert())
        with pytest.raises(UpstreamError, match="HTTP 500"):
            await notifier.send(Channel(ChannelKind.WEBHOOK, "https://fail.example/hook"), make_alert())

    webhook = requests[0]
    timestamp = webhook.headers["x-depsentinel-timestamp"]
    assert webhook.headers["x-depsentinel-signature"] == sign("s3cr3t", timestamp, webhook.content)
    payload = json.loads(webhook.content)
    assert payload["event"] == "watch.alert" and payload["previous_verdict"] == "pass"
    slack = json.loads(requests[1].content)
    assert slack["text"].startswith("DepSentinel") and "Informe" in slack["blocks"][0]["text"]["text"]
    assert alert_payload(make_alert())["new_findings_total"] == 1
    assert slack_payload(make_alert())["text"]


async def test_send_connects_to_the_validated_ip() -> None:
    # DNS rebinding: con TTL 0, la comprobación recibía una IP pública y la conexión (el cliente HTTP volvía a
    # resolver) 127.0.0.1. Ahora se resuelve una vez por envío y se conecta a esa IP.
    answers = iter([["93.184.216.34"], ["127.0.0.1"]])
    lookups: list[str] = []

    async def rebinding(host: str, port: int) -> list[str]:
        lookups.append(host)
        return next(answers)

    requests: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return httpx2.Response(204)

    async with build_client(transport=httpx2.MockTransport(handler)) as client:
        notifier = ChannelNotifier(client, Retrier(attempts=1), UrlGuard(resolver=rebinding), signing_secret="s")
        await notifier.send(Channel(ChannelKind.WEBHOOK, "https://hooks.example.com:8443/h?x=1"), make_alert())

    assert lookups == ["hooks.example.com"]
    sent = requests[0]
    assert (sent.url.host, sent.url.port, sent.url.path, sent.url.query) == ("93.184.216.34", 8443, "/h", b"x=1")
    assert sent.headers["host"] == "hooks.example.com:8443"
    assert sent.extensions["sni_hostname"] == "hooks.example.com"


def test_pinned_request_keeps_the_name_for_host_and_sni() -> None:
    url, headers, extensions = pinned_request("https://Bücher.example/x", "2606:2800:220:1::248")
    assert url == "https://[2606:2800:220:1::248]/x"
    assert headers == {"Host": "xn--bcher-kva.example", "Connection": "close"}
    assert extensions == {"sni_hostname": "xn--bcher-kva.example"}
    # Un literal IPv6 va entre corchetes en Host (con su puerto), como lo pondría el cliente.
    _, headers, extensions = pinned_request("https://[2606:2800:220:1::248]:8443/x", "2606:2800:220:1::248")
    assert headers["Host"] == "[2606:2800:220:1::248]:8443"
    assert extensions == {"sni_hostname": "2606:2800:220:1::248"}
    # allow_private (desarrollo): sin IP fijada, la URL tal cual.
    assert pinned_request("http://webhook-sink:8082/hooks/x", None) == ("http://webhook-sink:8082/hooks/x", {}, {})


async def test_url_guard_resolve_returns_the_checked_address() -> None:
    guard = UrlGuard(resolver=resolver({"hooks.example.com": ["93.184.216.34", "2606:2800:220:1::248"]}))
    assert await guard.resolve("https://hooks.example.com/x") == ["93.184.216.34", "2606:2800:220:1::248"]
    assert await UrlGuard(allow_private=True).resolve("http://webhook-sink:8082/hooks/x") is None


async def test_pinned_connections_are_not_shared_between_hostnames() -> None:
    # El pool del cliente agrupa las conexiones por el origen de la URL (la IP fijada) y no mira sni_hostname:
    # sin ``Connection: close``, la conexión TLS verificada para a.example servía después la alerta de b.example
    # sin comprobar su certificado. Servidor real: MockTransport no tiene pool.
    served: list[tuple[int, str]] = []  # (número de conexión, Host)
    connections = 0

    async def serve(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        nonlocal connections
        connections += 1
        number = connections
        try:
            while True:
                head = await reader.readuntil(b"\r\n\r\n")
                host = next(line[5:].strip() for line in head.split(b"\r\n") if line.lower().startswith(b"host:"))
                served.append((number, host.decode()))
                writer.write(b"HTTP/1.1 204 No Content\r\n\r\n")
                await writer.drain()
        except asyncio.IncompleteReadError:  # el cliente ha cerrado la conexión
            pass
        finally:
            writer.close()
            await writer.wait_closed()

    server = await asyncio.start_server(serve, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    async with server, build_client() as client:
        for name in ("a.example", "b.example"):
            url, headers, extensions = pinned_request(f"http://{name}:{port}/hook", "127.0.0.1")
            assert (await client.get(url, headers=headers, extensions=extensions)).status_code == 204

    assert served == [(1, f"a.example:{port}"), (2, f"b.example:{port}")]


async def test_system_resolver_keeps_the_order_of_getaddrinfo(monkeypatch: pytest.MonkeyPatch) -> None:
    # El sistema devuelve primero las IP que puede alcanzar (RFC 6724) y el envío se conecta a la primera.
    # Ordenadas como texto, "2606:..." iba delante de "93...": sin salida IPv6 la alerta no llegaba nunca.
    async def getaddrinfo(host: str, port: int, **_: object) -> list[tuple[object, ...]]:
        v4 = (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))
        v6 = (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2606:2800:220:1::248", port, 0, 0))
        return [v4, v6, v4]

    monkeypatch.setattr(asyncio.get_running_loop(), "getaddrinfo", getaddrinfo)
    assert await system_resolver("hooks.example.com", 443) == ["93.184.216.34", "2606:2800:220:1::248"]
    assert await UrlGuard().resolve("https://hooks.example.com/x") == ["93.184.216.34", "2606:2800:220:1::248"]


TWO_ADDRESSES = ["93.184.216.34", "93.184.216.35"]


async def no_sleep(_: float) -> None:
    return None


async def test_send_falls_back_to_the_next_validated_address() -> None:
    # El envío va a una URL con la IP, así que todos los reintentos iban a la primera aunque no aceptara
    # conexiones. Ahora pasa a la siguiente IP validada, sin volver a resolver el nombre (sería reabrir el DNS
    # rebinding) y con el mismo Host, SNI y Connection.
    lookups: list[str] = []

    async def lookup(host: str, port: int) -> list[str]:
        lookups.append(host)
        return TWO_ADDRESSES

    requests: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        if request.url.host == TWO_ADDRESSES[0]:
            raise httpx2.ConnectError("connection refused", request=request)
        return httpx2.Response(204)

    async with build_client(transport=httpx2.MockTransport(handler)) as client:
        notifier = ChannelNotifier(client, Retrier(attempts=1), UrlGuard(resolver=lookup), signing_secret="s")
        await notifier.send(Channel(ChannelKind.WEBHOOK, "https://hooks.example.com/h"), make_alert())

    assert lookups == ["hooks.example.com"]
    assert [request.url.host for request in requests] == TWO_ADDRESSES
    delivered = requests[1]
    assert (delivered.headers["host"], delivered.headers["connection"]) == ("hooks.example.com", "close")
    assert delivered.extensions["sni_hostname"] == "hooks.example.com"
    assert delivered.content == requests[0].content


async def test_send_fails_when_no_validated_address_accepts_connections() -> None:
    requests: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        raise httpx2.ConnectTimeout("timed out", request=request)

    guard = UrlGuard(resolver=resolver({"hooks.example.com": TWO_ADDRESSES}))
    async with build_client(transport=httpx2.MockTransport(handler)) as client:
        notifier = ChannelNotifier(client, Retrier(attempts=2, sleep=no_sleep), guard, signing_secret="s")
        with pytest.raises(UpstreamError, match=r"sin respuesta tras 2 intentos \(ConnectTimeout\)"):
            await notifier.send(Channel(ChannelKind.WEBHOOK, "https://hooks.example.com/h"), make_alert())

    # Cada intento prueba todas las IP validadas, en su orden.
    assert [request.url.host for request in requests] == TWO_ADDRESSES * 2


@pytest.mark.parametrize("failure", ["http 500", "read timeout"])
async def test_send_stays_on_the_address_it_connected_to(failure: str) -> None:
    # Solo cambia de IP no llegar a conectar. Una respuesta de error del destino (un 500 se reintenta) o un
    # fallo con la petición ya enviada se quedan en la misma: otra IP podría recibir la alerta por duplicado.
    requests: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        if failure == "read timeout":
            raise httpx2.ReadTimeout("no response", request=request)
        return httpx2.Response(500)

    guard = UrlGuard(resolver=resolver({"hooks.example.com": TWO_ADDRESSES}))
    async with build_client(transport=httpx2.MockTransport(handler)) as client:
        notifier = ChannelNotifier(client, Retrier(attempts=2, sleep=no_sleep), guard, signing_secret="s")
        with pytest.raises(UpstreamError, match="HTTP 500" if failure == "http 500" else "ReadTimeout"):
            await notifier.send(Channel(ChannelKind.WEBHOOK, "https://hooks.example.com/h"), make_alert())

    assert [request.url.host for request in requests] == [TWO_ADDRESSES[0]] * 2


async def test_send_tries_a_bounded_number_of_addresses() -> None:
    # Cuántas IP devuelve el DNS lo decide quien controla el dominio, y cada una que no contesta gasta el plazo
    # de conexión entero: se validan todas, pero solo se prueban las primeras.
    many = [f"93.184.216.{last}" for last in range(1, 21)]
    requests: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        raise httpx2.ConnectError("connection refused", request=request)

    guard = UrlGuard(resolver=resolver({"hooks.example.com": many}))
    async with build_client(transport=httpx2.MockTransport(handler)) as client:
        notifier = ChannelNotifier(client, Retrier(attempts=1), guard, signing_secret="s")
        with pytest.raises(UpstreamError, match="sin respuesta"):
            await notifier.send(Channel(ChannelKind.WEBHOOK, "https://hooks.example.com/h"), make_alert())

    assert [request.url.host for request in requests] == many[:4]


async def test_send_reports_an_unreadable_response_as_a_failed_delivery() -> None:
    # Antes salía DecodingError (no UpstreamError): WatchRunner no registraba la ejecución y, al caducar el lease,
    # volvía a auditar y a avisar por los canales anteriores cada 15 minutos.
    requests: list[httpx2.Request] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        requests.append(request)
        return httpx2.Response(200, headers={"content-encoding": "gzip"}, content=b"esto no es gzip")

    guard = UrlGuard(resolver=resolver({"hooks.example.com": TWO_ADDRESSES}))
    async with build_client(transport=httpx2.MockTransport(handler)) as client:
        notifier = ChannelNotifier(client, Retrier(attempts=2, sleep=no_sleep), guard, signing_secret="s")
        with pytest.raises(UpstreamError, match="DecodingError"):
            await notifier.send(Channel(ChannelKind.WEBHOOK, "https://hooks.example.com/h"), make_alert())

    assert [request.url.host for request in requests] == TWO_ADDRESSES[:1]


async def test_send_rechecks_destination() -> None:
    guard = UrlGuard(resolver=resolver({"evil.example": ["127.0.0.1"]}))
    async with build_client(transport=httpx2.MockTransport(lambda r: httpx2.Response(200))) as client:
        notifier = ChannelNotifier(client, Retrier(attempts=1), guard, signing_secret="x")
        with pytest.raises(UpstreamError, match="no pública"):
            await notifier.send(Channel(ChannelKind.WEBHOOK, "https://evil.example/h"), make_alert())


# --------------------------------------------------------------------------- planificación, políticas, métricas


def test_cron_calculator() -> None:
    calc = CronScheduleCalculator(min_interval=timedelta(minutes=15))
    calc.validate("0 6 * * *", "Europe/Madrid")
    with pytest.raises(InvalidSchedule, match="más de una vez"):
        calc.validate("* * * * *", "UTC")
    with pytest.raises(InvalidSchedule, match="cron"):
        calc.validate("0 6 * * * *", "UTC")
    with pytest.raises(InvalidSchedule, match="zona"):
        calc.validate("0 6 * * *", "Nowhere/Land")
    # 06:00 en Madrid (CEST, UTC+2) son las 04:00 UTC.
    assert calc.next_after("0 6 * * *", "Europe/Madrid", NOW) == datetime(2026, 10, 2, 4, 0, tzinfo=UTC)


# Lo que cambió croniter 7.0.0 respecto a la 6.2.4 (ver docs/runbook.md). Si otra subida lo mueve, que se vea aquí.
@pytest.mark.parametrize(
    ("cron", "expected"),
    [
        # Un paso que empieza en el máximo del campo es solo ese valor; la 6.2.4 lo leía como «*/n».
        ("59/15 * * * *", ["2026-10-01 08:59", "2026-10-01 09:59", "2026-10-01 10:59"]),
        ("0 23/6 * * *", ["2026-10-01 23:00", "2026-10-02 23:00", "2026-10-03 23:00"]),
        ("0 6 * * 6/1", ["2026-10-03 06:00", "2026-10-10 06:00", "2026-10-17 06:00"]),  # solo sábados
        ("0 0 1 12/3 *", ["2026-12-01 00:00", "2027-12-01 00:00", "2028-12-01 00:00"]),
        # Día 31 o domingo, en febrero: los domingos. La 6.2.4 la rechazaba.
        ("0 0 31 2 0", ["2027-02-07 00:00", "2027-02-14 00:00", "2027-02-21 00:00"]),
    ],
)
def test_cron_schedules_pinned_to_croniter_7(cron: str, expected: list[str]) -> None:
    calc = CronScheduleCalculator(min_interval=timedelta(minutes=15))
    calc.validate(cron, "UTC")
    runs = [NOW]
    for _ in expected:
        runs.append(calc.next_after(cron, "UTC", runs[-1]))
    assert [f"{run:%Y-%m-%d %H:%M}" for run in runs[1:]] == expected


@pytest.mark.parametrize(
    "cron",
    ["0 0 31/5 2 *", "٥ * * * *", "5 * * * *"],
    ids=["day-31-step-in-february", "arabic-indic-digit", "no-break-space"],
)
def test_cron_rejected_by_croniter_7(cron: str) -> None:
    """La 6.2.4 las aceptaba. Las dos llamadas lanzan ``ValueError``: el alta responde 422 y, si ya estaba guardada,
    el scheduler la deja sin próxima ejecución y activarla responde 422."""
    calc = CronScheduleCalculator(min_interval=timedelta(minutes=15))
    with pytest.raises(ValueError):
        calc.validate(cron, "UTC")
    with pytest.raises(ValueError):
        calc.next_after(cron, "UTC", NOW)


def test_policy_codec() -> None:
    builtin = load_builtin_policies()
    assert set(builtin) == {"default", "strict"}
    codec = YamlPolicyCodec()
    assert codec.loads(codec.dumps(builtin["strict"])) == builtin["strict"]
    with pytest.raises(InvalidPolicy, match="YAML"):
        codec.loads("name: [x")
    with pytest.raises(InvalidPolicy, match="grande"):
        codec.loads("#" * 300_000)


def test_prometheus_telemetry() -> None:
    telemetry = PrometheusTelemetry()
    before = AUDITS.labels(verdict="pass", status="completed")._value.get()
    telemetry.audit_finished(verdict="pass", status="completed", duration_seconds=1.5, packages=3)
    telemetry.watch_run(outcome="ok")
    telemetry.alert_delivery(channel="webhook", outcome="sent")
    assert AUDITS.labels(verdict="pass", status="completed")._value.get() == before + 1
    assert WATCH_RUNS.labels(outcome="ok")._value.get() >= 1
    assert ALERT_DELIVERIES.labels(channel="webhook", outcome="sent")._value.get() >= 1
