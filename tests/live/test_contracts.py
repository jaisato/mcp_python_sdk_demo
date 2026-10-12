"""Contratos con las APIs reales (nightly): si OSV, deps.dev o GitHub cambian su formato, esto falla primero."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator

import httpx2
import pytest

from depsentinel.adapters.depsdev.client import DepsDevLicenseSource
from depsentinel.adapters.github.client import GitHubRepositorySource, github_headers
from depsentinel.adapters.http import Retrier, build_client
from depsentinel.adapters.osv.client import OsvVulnerabilitySource
from depsentinel.bootstrap import local_container
from depsentinel.config import Settings
from depsentinel.domain.model import Ecosystem, PackageRef, RepositorySlug, Verdict
from depsentinel.domain.severity import Severity

pytestmark = pytest.mark.live
RETRIER = Retrier(attempts=3)


@pytest.fixture
async def osv() -> AsyncIterator[httpx2.AsyncClient]:
    async with build_client(base_url="https://api.osv.dev") as client:
        yield client


async def test_osv_contract(osv: httpx2.AsyncClient) -> None:
    jinja = PackageRef(Ecosystem.PYPI, "jinja2", "2.10")
    gin = PackageRef(Ecosystem.GO, "github.com/gin-gonic/gin", "v1.6.0")
    result = await OsvVulnerabilitySource(osv, RETRIER).vulnerabilities_for([jinja, gin])
    jinja_vulns = {v.id: v for v in result[jinja]}
    assert "GHSA-462w-v97r-4m45" in jinja_vulns
    assert "PYSEC-2019-217" in jinja_vulns["GHSA-462w-v97r-4m45"].aliases
    assert jinja_vulns["GHSA-462w-v97r-4m45"].severity in (Severity.HIGH, Severity.CRITICAL)
    assert result[gin]


async def test_depsdev_contract() -> None:
    async with build_client(base_url="https://api.deps.dev") as client:
        source = DepsDevLicenseSource(client, RETRIER)
        requests = PackageRef(Ecosystem.PYPI, "requests", "2.31.0")
        babel = PackageRef(Ecosystem.NPM, "@babel/core", "7.24.0")
        licenses = await source.licenses_for([requests, babel])
    assert licenses[requests] == "Apache-2.0"
    assert licenses[babel] == "MIT"


async def test_github_contract() -> None:
    token = os.environ.get("GITHUB_TOKEN")
    async with build_client(base_url="https://api.github.com", headers=github_headers(token)) as client:
        source = GitHubRepositorySource(client, RETRIER)
        repo = RepositorySlug("pallets", "flask")
        resolved = await source.resolve_ref(repo, None)
        listing = await source.list_files(repo, resolved.commit_sha)
        pyproject = next(f for f in listing.files if f.path == "pyproject.toml")
        assert b"[project]" in await source.read_file(repo, pyproject)


async def test_full_local_audit_against_real_sources() -> None:
    async with local_container(Settings(app_env="test")) as container:
        audit = await container.audits.audit_manifest(
            container.local_principal, "requirements.txt", "jinja2==2.10\nrequests==2.31.0\n"
        )
    assert audit.verdict is Verdict.FAIL
    assert any(p.license == "Apache-2.0" for p in audit.packages)
