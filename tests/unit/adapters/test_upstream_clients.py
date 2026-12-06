"""Adaptadores HTTP contra el simulador de upstreams (ASGI, en proceso) y respuestas de error forzadas."""

from __future__ import annotations

import json
import math
from collections.abc import Callable
from pathlib import Path

import httpx2
import pytest

from depsentinel.adapters.depsdev.client import DepsDevLicenseSource, license_expression
from depsentinel.adapters.github.client import MAX_RETRY_AFTER_SECONDS, GitHubRepositorySource, github_headers
from depsentinel.adapters.http import Retrier, build_client, json_body, retry_after_seconds
from depsentinel.adapters.osv.client import OsvVulnerabilitySource, merge_aliases, parse_osv
from depsentinel.application.errors import NotFound, RateLimited, UpstreamError
from depsentinel.application.ports import SourceFile
from depsentinel.domain.model import Ecosystem, PackageRef, RepositorySlug
from depsentinel.domain.severity import Severity
from tests.stubs import upstreams

FIXTURES = Path(__file__).resolve().parents[2] / "fixtures"
WEBAPP = RepositorySlug("acme", "webapp")


def osv_fixture(name: str) -> dict[str, object]:
    return json.loads((FIXTURES / "osv" / f"{name}.json").read_text())  # type: ignore[no-any-return]


async def no_sleep(_: float) -> None:
    return None


def stub_client() -> httpx2.AsyncClient:
    upstreams.state.reset()
    return build_client(base_url="http://stub", transport=httpx2.ASGITransport(app=upstreams.app))


def mock_client(handler: Callable[[httpx2.Request], httpx2.Response]) -> httpx2.AsyncClient:
    return build_client(base_url="http://mock", transport=httpx2.MockTransport(handler))


RETRIER = Retrier(attempts=3, base_delay=0.01, sleep=no_sleep)

# --------------------------------------------------------------------------- reintentos


async def test_retrier_retries_and_respects_retry_after() -> None:
    calls: list[int] = []
    delays: list[float] = []

    async def record(delay: float) -> None:
        delays.append(delay)

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        if len(calls) == 1:
            return httpx2.Response(429, headers={"retry-after": "2"})
        if len(calls) == 2:
            raise httpx2.ConnectError("caído")
        return httpx2.Response(200, json={"ok": True})

    retrier = Retrier(attempts=3, base_delay=0.1, sleep=record)
    async with mock_client(handler) as client:
        response = await retrier.send(client, "GET", "/x", source="test")
    assert response.status_code == 200
    assert delays[0] == 2.0 and len(delays) == 2


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("7", 7.0),
        (" 3 ", 3.0),
        ("", None),
        ("\u00b2", None),  # dígito no ASCII: antes reventaba float() con ValueError
        ("-1", None),
        ("pronto", None),
        ("Sun, 01 Nov 2026 12:00:30 GMT", 30.0),
        ("Sun, 01 Nov 2026 11:59:00 GMT", 0.0),
    ],
)
def test_retry_after_seconds(value: str, expected: float | None) -> None:
    from datetime import UTC, datetime

    now = datetime(2026, 11, 1, 12, 0, 0, tzinfo=UTC)
    assert retry_after_seconds(value, now=now) == expected


HUGE = "9" * 25


@pytest.mark.parametrize(
    "value",
    [
        # OverflowError en datetime(): el número no cabe en el entero de C.
        f"Sun, 01 Nov {HUGE} 12:00:00 GMT",
        f"Sun, {HUGE} Nov 2026 12:00:00 GMT",
        f"Sun, 01 Nov 2026 {HUGE}:00:00 GMT",
        f"Sun, 01 Nov 2026 12:{HUGE}:00 GMT",
        f"Sun, 01 Nov 2026 12:00:{HUGE} GMT",
        f"Sunday, 01-Nov-{HUGE} 12:00:00 GMT",
        f"Sun Nov  1 12:00:00 {HUGE}",
        # OverflowError en timedelta(): desfase horario enorme.
        f"Sun, 01 Nov 2026 12:00:00 +{HUGE}",
        f"Sun, 01 Nov 2026 12:00:00 -{HUGE}",
        # ValueError, ya ignorados: año fuera de rango, desfase de más de 24 h, más de 4300 dígitos.
        "Sun, 01 Nov 10000 12:00:00 GMT",
        "Sun, 01 Nov 2026 12:00:00 +9999",
        "Sun, 01 Nov " + "9" * 5000 + " 12:00:00 GMT",
    ],
)
def test_retry_after_seconds_ignores_absurd_dates(value: str) -> None:
    from datetime import UTC, datetime

    assert retry_after_seconds(value, now=datetime(2026, 11, 1, 12, 0, 0, tzinfo=UTC)) is None


async def test_retrier_survives_non_ascii_retry_after() -> None:
    calls: list[int] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        if len(calls) == 1:
            return httpx2.Response(429, headers=[(b"retry-after", b"\xb2")])
        return httpx2.Response(200, json={"ok": True})

    async with mock_client(handler) as client:
        response = await RETRIER.send(client, "GET", "/x", source="test")
    assert response.status_code == 200 and len(calls) == 2


async def test_retrier_survives_absurd_retry_after_date() -> None:
    calls: list[int] = []
    delays: list[float] = []

    async def record(delay: float) -> None:
        delays.append(delay)

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        if len(calls) == 1:
            return httpx2.Response(429, headers={"retry-after": f"Sun, 01 Nov {HUGE} 12:00:00 GMT"})
        return httpx2.Response(200, json={"ok": True})

    retrier = Retrier(attempts=3, base_delay=0.1, sleep=record)
    async with mock_client(handler) as client:
        response = await retrier.send(client, "GET", "/x", source="test")
    # Sin Retry-After utilizable se usa el backoff propio (0.1 s + jitter) en vez de salir con OverflowError.
    assert response.status_code == 200 and len(calls) == 2
    assert len(delays) == 1 and 0.1 <= delays[0] <= 0.2


async def test_retrier_gives_up() -> None:
    def down(request: httpx2.Request) -> httpx2.Response:
        raise httpx2.ReadTimeout("lento")

    async with mock_client(down) as client:
        with pytest.raises(UpstreamError, match="sin respuesta tras 3 intentos"):
            await RETRIER.send(client, "GET", "/x", source="test")

    async with mock_client(lambda r: httpx2.Response(503)) as client:
        response = await RETRIER.send(client, "GET", "/x", source="test")
    assert response.status_code == 503
    with pytest.raises(ValueError):
        Retrier(attempts=0)


async def test_retrier_maps_unreadable_responses_without_retrying() -> None:
    # Un Content-Encoding que no corresponde al cuerpo da DecodingError, que no es un TransportError: salía del
    # puerto como excepción de httpx2. El destino ya contestó, así que no se repite (un POST duplicaría la alerta).
    calls: list[int] = []

    def broken_gzip(request: httpx2.Request) -> httpx2.Response:
        calls.append(1)
        return httpx2.Response(200, headers={"content-encoding": "gzip"}, content=b"esto no es gzip")

    async with mock_client(broken_gzip) as client:
        with pytest.raises(UpstreamError, match=r"respuesta ilegible \(DecodingError\)"):
            await RETRIER.send(client, "POST", "/x", source="test", content=b"{}")
    assert len(calls) == 1


def test_json_body_rejects_html() -> None:
    with pytest.raises(UpstreamError, match="no JSON"):
        json_body(httpx2.Response(200, text="<html>"), "x")


def test_github_headers() -> None:
    assert "Authorization" not in github_headers(None)
    assert github_headers("t")["Authorization"] == "Bearer t"


# --------------------------------------------------------------------------- GitHub


async def test_github_happy_path_against_stub() -> None:
    async with stub_client() as client:
        source = GitHubRepositorySource(client, RETRIER)
        resolved = await source.resolve_ref(WEBAPP, None)
        assert resolved.ref == "main" and len(resolved.commit_sha) == 40
        feature = await source.resolve_ref(WEBAPP, "feature/upgrade")
        listing = await source.list_files(WEBAPP, resolved.commit_sha)
        paths = [f.path for f in listing.files]
        assert "requirements.txt" in paths and "frontend" not in paths
        requirements = next(f for f in listing.files if f.path == "requirements.txt")
        assert (await source.read_file(WEBAPP, requirements)).startswith(b"jinja2==2.10")
        assert feature.commit_sha != resolved.commit_sha
        with pytest.raises(NotFound):
            await source.resolve_ref(WEBAPP, "nope")
        with pytest.raises(NotFound):
            await source.resolve_ref(RepositorySlug("acme", "ghost"), None)


@pytest.mark.parametrize(
    ("response", "error", "match"),
    [
        (httpx2.Response(401), UpstreamError, "token rechazado"),
        (
            httpx2.Response(403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "9999999999"}),
            RateLimited,
            "límite",
        ),
        (httpx2.Response(429), RateLimited, "límite"),
        (httpx2.Response(403), UpstreamError, "acceso denegado"),
        (httpx2.Response(500), UpstreamError, "HTTP 500"),
        (httpx2.Response(200, text="not-a-sha"), UpstreamError, "SHA de commit inesperado"),
    ],
)
async def test_github_error_mapping(response: httpx2.Response, error: type[Exception], match: str) -> None:
    async with mock_client(lambda r: response) as client:
        with pytest.raises(error, match=match):
            await GitHubRepositorySource(client, Retrier(attempts=1)).resolve_ref(WEBAPP, "main")


async def test_github_rate_limit_has_retry_after() -> None:
    response = httpx2.Response(403, headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "9999999999"})
    async with mock_client(lambda r: response) as client:
        with pytest.raises(RateLimited) as info:
            await GitHubRepositorySource(client, Retrier(attempts=1)).resolve_ref(WEBAPP, "main")
    assert info.value.retry_after is not None and info.value.retry_after > 0


async def test_github_rate_limit_ignores_non_ascii_reset() -> None:
    headers = [(b"x-ratelimit-remaining", b"0"), (b"x-ratelimit-reset", b"\xb2")]
    async with mock_client(lambda r: httpx2.Response(403, headers=headers)) as client:
        with pytest.raises(RateLimited) as info:
            await GitHubRepositorySource(client, Retrier(attempts=1)).resolve_ref(WEBAPP, "main")
    assert info.value.retry_after is None


async def test_github_rate_limit_caps_absurd_reset() -> None:
    # float() de 309 dígitos o más devuelve inf y entrypoints/http/errors.py hace int() al emitir Retry-After.
    headers = [(b"x-ratelimit-remaining", b"0"), (b"x-ratelimit-reset", b"9" * 400)]
    async with mock_client(lambda r: httpx2.Response(403, headers=headers)) as client:
        with pytest.raises(RateLimited) as info:
            await GitHubRepositorySource(client, Retrier(attempts=1)).resolve_ref(WEBAPP, "main")
    assert info.value.retry_after == MAX_RETRY_AFTER_SECONDS
    assert info.value.retry_after is not None and math.isfinite(info.value.retry_after)


@pytest.mark.parametrize("payload", [{"default_branch": None}, {"default_branch": "../evil"}, ["no", "es", "objeto"]])
async def test_github_rejects_bad_default_branch(payload: object) -> None:
    async with mock_client(lambda r: httpx2.Response(200, json=payload)) as client:
        with pytest.raises(UpstreamError):
            await GitHubRepositorySource(client, RETRIER).resolve_ref(WEBAPP, None)


SHA = "a" * 40
MOVED = {"message": "Moved Permanently", "url": "http://mock/repositories/42"}


def renamed_repo(request: httpx2.Request) -> httpx2.Response:
    """GitHub con acme/webapp renombrado: las rutas viejas redirigen a /repositories/42/..."""
    path = request.url.path
    if path.startswith("/repos/acme/webapp"):
        rest = path.removeprefix("/repos/acme/webapp")
        query = f"?{request.url.query.decode()}" if request.url.query else ""
        return httpx2.Response(301, json=MOVED, headers={"location": f"http://mock/repositories/42{rest}{query}"})
    if path == "/repositories/42":
        return httpx2.Response(200, json={"default_branch": "main"})
    if path == "/repositories/42/commits/main":
        return httpx2.Response(200, text=SHA)
    if path == f"/repositories/42/git/trees/{SHA}" and request.url.params.get("recursive") == "1":
        return httpx2.Response(200, json={"tree": [{"type": "blob", "path": "requirements.txt", "sha": SHA}]})
    if path == f"/repositories/42/git/blobs/{SHA}" and request.headers["accept"] == "application/vnd.github.raw+json":
        return httpx2.Response(200, content=b"jinja2==2.10\n")
    return httpx2.Response(404)


async def test_github_follows_redirects_of_a_renamed_repository() -> None:
    # Antes la 301 se daba por buena: "respuesta sin default_branch" / "SHA de commit inesperado".
    async with mock_client(renamed_repo) as client:
        source = GitHubRepositorySource(client, RETRIER)
        resolved = await source.resolve_ref(WEBAPP, None)
        listing = await source.list_files(WEBAPP, resolved.commit_sha)
        content = await source.read_file(WEBAPP, listing.files[0])
    assert resolved.ref == "main" and resolved.commit_sha == SHA
    assert [f.path for f in listing.files] == ["requirements.txt"]
    assert content == b"jinja2==2.10\n"


@pytest.mark.parametrize("location", ["https://evil.example/steal", "https://mock/repositories/42"])
async def test_github_rejects_redirects_to_another_origin(location: str) -> None:
    calls: list[str] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        calls.append(str(request.url))
        return httpx2.Response(301, json=MOVED, headers={"location": location})

    async with mock_client(handler) as client:
        with pytest.raises(UpstreamError, match="fuera de la API"):
            await GitHubRepositorySource(client, RETRIER).resolve_ref(WEBAPP, "main")
    assert calls == ["http://mock/repos/acme/webapp/commits/main"]  # el otro origen no se llega a pedir


async def test_github_redirect_loop_and_unexpected_3xx() -> None:
    loop = httpx2.Response(302, headers={"location": "/repos/acme/webapp/commits/main"})
    async with mock_client(lambda r: loop) as client:
        with pytest.raises(UpstreamError, match="demasiadas redirecciones"):
            await GitHubRepositorySource(client, RETRIER).resolve_ref(WEBAPP, "main")
    async with mock_client(lambda r: httpx2.Response(304)) as client:
        with pytest.raises(UpstreamError, match="HTTP 304 inesperada"):
            await GitHubRepositorySource(client, RETRIER).resolve_ref(WEBAPP, "main")


async def test_github_validates_shas_and_tree_shape() -> None:
    async with mock_client(lambda r: httpx2.Response(200, json={"tree": "x"})) as client:
        source = GitHubRepositorySource(client, RETRIER)
        with pytest.raises(UpstreamError, match="no válido"):
            await source.list_files(WEBAPP, "zzz")
        with pytest.raises(UpstreamError, match="inesperada"):
            await source.list_files(WEBAPP, "a" * 40)
        with pytest.raises(UpstreamError, match="blob"):
            await source.read_file(WEBAPP, SourceFile("x", 1, "../../user"))


# --------------------------------------------------------------------------- OSV


def test_parse_osv_records_from_real_api() -> None:
    jinja = PackageRef(Ecosystem.PYPI, "Jinja2", "2.10")
    ghsa = parse_osv(osv_fixture("GHSA-462w-v97r-4m45"), jinja)
    assert ghsa.severity is Severity.HIGH and ghsa.cvss_score == 8.6
    assert ghsa.fixed_versions == ("2.10.1",)
    assert "CVE-2019-10906" in ghsa.cve_ids and ghsa.cwe_ids == ("CWE-693",)

    log4j = parse_osv(osv_fixture("GHSA-jfh8-c2jp-5v3q"))
    assert log4j.severity is Severity.CRITICAL and log4j.cvss_score == 10.0

    v4 = parse_osv(osv_fixture("cvss4-example"))
    assert v4.severity is Severity.CRITICAL and v4.cvss_vector and v4.cvss_vector.startswith("CVSS:4.0")

    go = parse_osv(osv_fixture("GO-2021-0052"), PackageRef(Ecosystem.GO, "github.com/gin-gonic/gin", "v1.6.0"))
    assert go.fixed_versions == ("1.7.7",)
    other = parse_osv(osv_fixture("GO-2021-0052"), PackageRef(Ecosystem.NPM, "gin", "1"))
    assert other.fixed_versions == ()


def test_parse_osv_edge_cases() -> None:
    with pytest.raises(UpstreamError):
        parse_osv({"id": "../x"})
    weird = parse_osv(
        {
            "id": "X-1",
            "details": "Primera línea\nresto",
            "severity": [
                {"type": "CVSS_V3", "score": "CVSS:3.1/garbage"},
                "bad",
                {"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"},
            ],
            "affected": [
                "bad",
                {"package": {"ecosystem": "Hex", "name": "x"}},
                {"ecosystem_specific": {"severity": "LOW"}},
            ],
            "published": "no-es-fecha",
        }
    )
    assert weird.summary == "Primera línea"
    assert weird.severity is Severity.MEDIUM and weird.published is None


def test_merge_aliases_combines_ghsa_and_pysec() -> None:
    jinja = PackageRef(Ecosystem.PYPI, "jinja2", "2.10")
    merged = merge_aliases(
        [parse_osv(osv_fixture("PYSEC-2019-217"), jinja), parse_osv(osv_fixture("GHSA-462w-v97r-4m45"), jinja)]
    )
    assert len(merged) == 1
    [vuln] = merged
    assert vuln.id == "GHSA-462w-v97r-4m45"
    assert {"PYSEC-2019-217", "CVE-2019-10906"} <= set(vuln.aliases)
    assert vuln.severity is Severity.HIGH and vuln.summary


async def test_osv_source_against_stub() -> None:
    packages = [
        PackageRef(Ecosystem.PYPI, "jinja2", "2.10"),
        PackageRef(Ecosystem.NPM, "lodash", "4.17.15"),
        PackageRef(Ecosystem.GO, "github.com/gin-gonic/gin", "v1.6.0"),
        PackageRef(Ecosystem.PYPI, "click", "8.1.7"),
    ]
    async with stub_client() as client:
        source = OsvVulnerabilitySource(client, RETRIER, batch_size=2)
        result = await source.vulnerabilities_for(packages)
        assert [v.id for v in result[packages[0]]] == ["GHSA-462w-v97r-4m45"]
        assert [v.id for v in result[packages[1]]] == ["GHSA-29mw-wpgm-hmr9"]
        assert result[packages[3]] == ()
        assert (await source.get("GO-2021-0052")) is not None
        assert await source.get("NOPE-1") is None
        assert await source.get("../etc") is None


async def test_osv_pagination_and_errors() -> None:
    def handler(request: httpx2.Request) -> httpx2.Response:
        if request.url.path == "/v1/querybatch":
            return httpx2.Response(200, json={"results": [{"vulns": [{"id": "A-1"}], "next_page_token": "p2"}]})
        if request.url.path == "/v1/query":
            body = json.loads(request.content)
            if body["page_token"] == "p2":
                return httpx2.Response(200, json={"vulns": [{"id": "A-2"}], "next_page_token": "p3"})
            return httpx2.Response(200, json={"vulns": [{"id": "A-3"}]})
        vuln_id = request.url.path.rsplit("/", 1)[-1]
        if vuln_id == "A-3":
            return httpx2.Response(404)
        return httpx2.Response(200, json={"id": vuln_id, "summary": vuln_id})

    async with mock_client(handler) as client:
        source = OsvVulnerabilitySource(client, RETRIER)
        result = await source.vulnerabilities_for([PackageRef(Ecosystem.PYPI, "x", "1")])
    assert sorted(v.id for v in next(iter(result.values()))) == ["A-1", "A-2"]

    async with mock_client(lambda r: httpx2.Response(200, json={"results": []})) as client:
        with pytest.raises(UpstreamError, match="inesperada"):
            await OsvVulnerabilitySource(client, RETRIER).vulnerabilities_for([PackageRef(Ecosystem.PYPI, "x", "1")])
    async with mock_client(lambda r: httpx2.Response(400)) as client:
        with pytest.raises(UpstreamError, match="HTTP 400"):
            await OsvVulnerabilitySource(client, RETRIER).vulnerabilities_for([PackageRef(Ecosystem.PYPI, "x", "1")])
    async with mock_client(lambda r: httpx2.Response(500)) as client:
        with pytest.raises(UpstreamError, match="HTTP 500"):
            await OsvVulnerabilitySource(client, RETRIER).get("A-1")


# --------------------------------------------------------------------------- deps.dev


@pytest.mark.parametrize(
    ("licenses", "expected"),
    [
        (["MIT"], "MIT"),
        (["non-standard"], None),
        ([], None),
        ("MIT", None),
        (["GPL-2.0-or-later", "LGPL-2.0-or-later", "MPL-1.1"], "GPL-2.0-or-later OR LGPL-2.0-or-later OR MPL-1.1"),
        (["MIT AND ISC", "Apache-2.0", "MIT AND ISC"], "(MIT AND ISC) OR Apache-2.0"),
    ],
)
def test_license_expression(licenses: object, expected: str | None) -> None:
    assert license_expression(licenses) == expected


async def test_depsdev_against_stub_and_errors() -> None:
    gin = PackageRef(Ecosystem.GO, "github.com/gin-gonic/gin", "1.6.0")
    jinja = PackageRef(Ecosystem.PYPI, "jinja2", "2.10")
    async with stub_client() as client:
        result = await DepsDevLicenseSource(client, RETRIER).licenses_for([gin, jinja])
    assert result == {gin: "MIT", jinja: None}
    assert "/versions/v1.6.0" in upstreams.state.requests[0] or any("v1.6.0" in r for r in upstreams.state.requests)

    async with mock_client(lambda r: httpx2.Response(404)) as client:
        assert await DepsDevLicenseSource(client, RETRIER).licenses_for([jinja]) == {jinja: None}
    async with mock_client(lambda r: httpx2.Response(500)) as client:
        with pytest.raises(UpstreamError):
            await DepsDevLicenseSource(client, RETRIER).licenses_for([jinja])
