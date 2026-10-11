"""Simulador de GitHub, OSV.dev y deps.dev para tests (unitarios vía ASGI y e2e en Docker).

Sirve repositorios ficticios con manifiestos reales y avisos OSV grabados de la API real
(``tests/fixtures/osv``). ``POST /_control/vulns`` publica un aviso nuevo para simular que aparece un CVE.
"""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse, PlainTextResponse, Response

FIXTURES = Path(__file__).resolve().parent.parent / "fixtures"

REQUIREMENTS_MAIN = "jinja2==2.10\nrequests==2.32.4\nflask>=2.0\n"
REQUIREMENTS_FEATURE = "jinja2==3.1.6\nrequests==2.32.4\npyyaml==5.3\n"
PACKAGE_LOCK = json.dumps(
    {
        "name": "frontend",
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "frontend", "dependencies": {"lodash": "^4.17.15"}, "devDependencies": {"jest": "^29"}},
            "node_modules/lodash": {"version": "4.17.15"},
            "node_modules/jest": {"version": "29.7.0", "dev": True},
        },
    },
    indent=2,
)
GO_MOD = "module example.com/service\n\ngo 1.22\n\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n)\n"

REPOSITORIES: dict[str, dict[str, Any]] = {
    "acme/webapp": {
        "default_branch": "main",
        "refs": {
            "main": {
                "requirements.txt": REQUIREMENTS_MAIN,
                "frontend/package.json": '{"dependencies": {"lodash": "^4.17.15"}}',
                "frontend/package-lock.json": PACKAGE_LOCK,
                "service/go.mod": GO_MOD,
                "README.md": "# webapp\n",
            },
            "feature/upgrade": {
                "requirements.txt": REQUIREMENTS_FEATURE,
                "frontend/package-lock.json": PACKAGE_LOCK,
                "service/go.mod": GO_MOD,
            },
        },
    },
    "acme/clean": {"default_branch": "main", "refs": {"main": {"requirements.txt": "click==8.1.7\n"}}},
}

SYNTHETIC = {
    "GHSA-test-pyya-ml01": {
        "id": "GHSA-test-pyya-ml01",
        "summary": "Ejecución arbitraria de código al cargar YAML (aviso sintético de pruebas)",
        "details": "Aviso sintético para los tests de DepSentinel.",
        "aliases": ["CVE-2099-0001"],
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [
            {
                "package": {"ecosystem": "PyPI", "name": "pyyaml"},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "5.4"}]}],
            }
        ],
        "references": [{"type": "ADVISORY", "url": "https://example.invalid/advisory"}],
        "published": "2026-01-01T00:00:00Z",
        "modified": "2026-01-02T00:00:00Z",
    }
}

AFFECTED_DEFAULT: dict[tuple[str, str, str], list[str]] = {
    ("PyPI", "jinja2", "2.10"): ["GHSA-462w-v97r-4m45", "PYSEC-2019-217"],
    ("PyPI", "pyyaml", "5.3"): ["GHSA-test-pyya-ml01"],
    ("npm", "lodash", "4.17.15"): ["GHSA-29mw-wpgm-hmr9"],
    ("Go", "github.com/gin-gonic/gin", "v1.6.0"): ["GO-2021-0052"],
}
LICENSES = {
    ("pypi", "jinja2"): ["non-standard"],
    ("go", "github.com/gin-gonic/gin"): ["MIT"],
    ("npm", "lodash"): ["MIT"],
}


def _load_records() -> dict[str, dict[str, Any]]:
    records = dict(copy.deepcopy(SYNTHETIC))
    for path in (FIXTURES / "osv").glob("*.json"):
        data = json.loads(path.read_text(encoding="utf-8"))
        if "id" in data:
            records[data["id"]] = data
    return records


class State:
    def __init__(self) -> None:
        self.reset()

    def reset(self) -> None:
        self.records = _load_records()
        self.affected = {k: list(v) for k, v in AFFECTED_DEFAULT.items()}
        self.requests: list[str] = []


state = State()
app = FastAPI(title="Upstreams simulados (GitHub, OSV, deps.dev)")


def _blob(content: str) -> tuple[str, bytes]:
    data = content.encode()
    return hashlib.sha1(data, usedforsecurity=False).hexdigest(), data


def _commit_sha(repo: str, ref: str) -> str:
    return hashlib.sha1(f"{repo}@{ref}".encode(), usedforsecurity=False).hexdigest()


def _find_tree(repo: str, sha: str) -> dict[str, str] | None:
    for ref, files in REPOSITORIES.get(repo, {}).get("refs", {}).items():
        if _commit_sha(repo, ref) == sha:
            return files  # type: ignore[no-any-return]
    return None


@app.middleware("http")
async def record(request: Request, call_next: Any) -> Any:
    state.requests.append(f"{request.method} {request.url.path}")
    return await call_next(request)


# --------------------------------------------------------------------------- GitHub


@app.get("/repos/{owner}/{repo}")
async def github_repo(owner: str, repo: str) -> dict[str, Any]:
    data = REPOSITORIES.get(f"{owner}/{repo}")
    if data is None:
        raise HTTPException(404, "Not Found")
    return {"full_name": f"{owner}/{repo}", "default_branch": data["default_branch"]}


@app.get("/repos/{owner}/{repo}/commits/{ref:path}")
async def github_commit(owner: str, repo: str, ref: str, accept: str = Header(default="")) -> Response:
    full = f"{owner}/{repo}"
    if ref not in REPOSITORIES.get(full, {}).get("refs", {}):
        return JSONResponse({"message": "No commit found for SHA"}, status_code=422)
    sha = _commit_sha(full, ref)
    if "vnd.github.sha" in accept:
        return PlainTextResponse(sha)
    return JSONResponse({"sha": sha})


@app.get("/repos/{owner}/{repo}/git/trees/{sha}")
async def github_tree(owner: str, repo: str, sha: str) -> dict[str, Any]:
    files = _find_tree(f"{owner}/{repo}", sha)
    if files is None:
        raise HTTPException(404, "Not Found")
    tree = []
    for path, content in sorted(files.items()):
        blob_sha, data = _blob(content)
        tree.append({"path": path, "type": "blob", "sha": blob_sha, "size": len(data), "mode": "100644"})
    tree.append({"path": "frontend", "type": "tree", "sha": "0" * 40, "mode": "040000"})
    return {"sha": sha, "tree": tree, "truncated": False}


@app.get("/repos/{owner}/{repo}/git/blobs/{sha}")
async def github_blob(owner: str, repo: str, sha: str) -> Response:
    for files in REPOSITORIES.get(f"{owner}/{repo}", {}).get("refs", {}).values():
        for content in files.values():
            blob_sha, data = _blob(content)
            if blob_sha == sha:
                return Response(data, media_type="application/vnd.github.raw")
    raise HTTPException(404, "Not Found")


# --------------------------------------------------------------------------- OSV


def _ids_for(query: dict[str, Any]) -> list[str]:
    package = query.get("package") or {}
    version = str(query.get("version", "")).removeprefix("v")
    for (eco, name, ver), ids in state.affected.items():
        if eco == package.get("ecosystem") and name == package.get("name") and ver.removeprefix("v") == version:
            return ids
    return []


@app.post("/v1/querybatch")
async def osv_querybatch(request: Request) -> dict[str, Any]:
    body = await request.json()
    results = []
    for query in body.get("queries", []):
        ids = _ids_for(query)
        results.append({"vulns": [{"id": i, "modified": "2026-01-01T00:00:00Z"} for i in ids]} if ids else {})
    return {"results": results}


@app.post("/v1/query")
async def osv_query(request: Request) -> dict[str, Any]:
    body = await request.json()
    return {"vulns": [state.records[i] for i in _ids_for(body) if i in state.records]}


@app.get("/v1/vulns/{vuln_id}")
async def osv_vuln(vuln_id: str) -> dict[str, Any]:
    record = state.records.get(vuln_id)
    if record is None:
        raise HTTPException(404, "Bug not found")
    return record


# --------------------------------------------------------------------------- deps.dev


@app.get("/v3/systems/{system}/packages/{name:path}/versions/{version}")
async def depsdev_version(system: str, name: str, version: str) -> dict[str, Any]:
    licenses = LICENSES.get((system.lower(), name), ["MIT"])
    return {"versionKey": {"system": system.upper(), "name": name, "version": version}, "licenses": licenses}


# --------------------------------------------------------------------------- control (solo tests)


@app.post("/_control/vulns")
async def add_vulnerability(request: Request) -> dict[str, str]:
    body = await request.json()
    vuln_id = body["id"]
    state.records[vuln_id] = {
        "id": vuln_id,
        "summary": body.get("summary", "Aviso nuevo de pruebas"),
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [
            {
                "package": {"ecosystem": body["ecosystem"], "name": body["name"]},
                "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": body.get("fixed", "99")}]}],
            }
        ],
    }
    key = (body["ecosystem"], body["name"], body["version"])
    state.affected.setdefault(key, []).append(vuln_id)
    return {"status": "ok"}


@app.post("/_control/reset")
async def reset() -> dict[str, str]:
    state.reset()
    return {"status": "ok"}


@app.get("/healthz")
async def healthz() -> dict[str, str]:
    return {"status": "ok"}
