"""Adaptador de GitHub (puerto ``RepositorySource``): resolver refs, listar el árbol y leer blobs."""

from __future__ import annotations

import re
import time

import httpx2

from depsentinel.adapters.http import Retrier, json_body
from depsentinel.application.errors import NotFound, RateLimited, UpstreamError
from depsentinel.application.ports import FileListing, ResolvedRef, SourceFile
from depsentinel.domain.errors import DomainError
from depsentinel.domain.model import RepositorySlug, validate_git_ref

SOURCE = "github"
API_VERSION = "2022-11-28"
# Tope de ``retry_after``: ``float()`` de un ``x-ratelimit-reset`` de 309 dígitos o más devuelve ``inf`` y el
# handler HTTP hace ``int()`` al emitir ``Retry-After`` (OverflowError: el 429 se convertía en un 500).
MAX_RETRY_AFTER_SECONDS = 86_400.0
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")


def github_headers(token: str | None) -> dict[str, str]:
    headers = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": API_VERSION}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    return headers


class GitHubRepositorySource:
    """Las rutas se construyen solo con valores validados (``RepositorySlug``, ``validate_git_ref`` y SHAs
    hexadecimales): ningún argumento de una herramienta MCP puede reescribir la ruta de la API."""

    def __init__(self, client: httpx2.AsyncClient, retrier: Retrier) -> None:
        self._client = client
        self._retrier = retrier

    async def _get(self, path: str, what: str, *, accept: str | None = None) -> httpx2.Response:
        headers = {"Accept": accept} if accept else None
        response = await self._retrier.send(self._client, "GET", path, source=SOURCE, headers=headers)
        self._check(response, what)
        return response

    @staticmethod
    def _check(response: httpx2.Response, what: str) -> None:
        status = response.status_code
        if status < 400:
            return
        if status in (404, 422):
            raise NotFound(f"GitHub: {what} no existe o no es accesible con el token configurado")
        if status == 401:
            raise UpstreamError(SOURCE, "token rechazado (401); revisa GITHUB_TOKEN")
        if status == 429 or (status == 403 and response.headers.get("x-ratelimit-remaining") == "0"):
            reset = response.headers.get("x-ratelimit-reset", "")
            # isascii(): isdigit() admite "²" (cabeceras latin-1) y float() fallaría con ValueError.
            retry: float | None = None
            if reset.isascii() and reset.isdigit():
                retry = min(max(0.0, float(reset) - time.time()), MAX_RETRY_AFTER_SECONDS)
            raise RateLimited(SOURCE, "límite de peticiones agotado; configura GITHUB_TOKEN", retry_after=retry)
        if status == 403:
            raise UpstreamError(SOURCE, f"acceso denegado a {what} (403)")
        raise UpstreamError(SOURCE, f"error HTTP {status} consultando {what}")

    async def resolve_ref(self, repository: RepositorySlug, ref: str | None) -> ResolvedRef:
        base = f"/repos/{repository.owner}/{repository.name}"
        if ref is None:
            data = json_body(await self._get(base, f"el repositorio {repository}"), SOURCE)
            default = data.get("default_branch") if isinstance(data, dict) else None
            if not isinstance(default, str):
                raise UpstreamError(SOURCE, "respuesta sin default_branch")
            try:
                ref = validate_git_ref(default)
            except DomainError as exc:
                raise UpstreamError(SOURCE, str(exc)) from None
        response = await self._get(
            f"{base}/commits/{ref}", f"la ref '{ref}' de {repository}", accept="application/vnd.github.sha"
        )
        sha = response.text.strip()
        if not _SHA_RE.match(sha):
            raise UpstreamError(SOURCE, "SHA de commit inesperado")
        return ResolvedRef(ref=ref, commit_sha=sha)

    async def list_files(self, repository: RepositorySlug, commit_sha: str) -> FileListing:
        if not _SHA_RE.match(commit_sha):
            raise UpstreamError(SOURCE, "SHA de commit no válido")
        path = f"/repos/{repository.owner}/{repository.name}/git/trees/{commit_sha}?recursive=1"
        data = json_body(await self._get(path, f"el árbol de {repository}"), SOURCE)
        if not isinstance(data, dict) or not isinstance(data.get("tree"), list):
            raise UpstreamError(SOURCE, "respuesta del árbol inesperada")
        files = tuple(
            SourceFile(path=entry["path"], size=int(entry.get("size", 0)), handle=entry["sha"])
            for entry in data["tree"]
            if isinstance(entry, dict)
            and entry.get("type") == "blob"
            and isinstance(entry.get("path"), str)
            and isinstance(entry.get("sha"), str)
            and _SHA_RE.match(entry["sha"])
        )
        return FileListing(files=files, truncated=bool(data.get("truncated", False)))

    async def read_file(self, repository: RepositorySlug, file: SourceFile) -> bytes:
        if not _SHA_RE.match(file.handle):
            raise UpstreamError(SOURCE, "SHA de blob no válido")
        path = f"/repos/{repository.owner}/{repository.name}/git/blobs/{file.handle}"
        response = await self._get(path, file.path, accept="application/vnd.github.raw+json")
        return response.content
