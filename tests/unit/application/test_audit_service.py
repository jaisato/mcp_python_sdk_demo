from __future__ import annotations

import json
from dataclasses import replace

import pytest

from depsentinel.adapters.local_files import LocalDirectoryFiles
from depsentinel.adapters.parsers.catalog import default_registry
from depsentinel.application.errors import InvalidInput, LimitExceeded, NotFound, PermissionDenied
from depsentinel.application.ports import AuditQuery
from depsentinel.application.use_cases.audit import AuditLimits, AuditService
from depsentinel.domain.model import AuditStatus, FindingKind, Verdict
from depsentinel.domain.severity import Severity
from tests.factories import ADMIN, READER, WEBAPP_MAIN, Harness, vuln

LOCK = json.dumps(
    {
        "lockfileVersion": 3,
        "packages": {
            "": {"dependencies": {"lodash": "^4"}, "devDependencies": {"jest": "^29"}},
            "node_modules/lodash": {"version": "4.17.15"},
            "node_modules/jest": {"version": "29.7.0", "dev": True},
        },
    }
)


@pytest.fixture
def webapp(harness: Harness) -> Harness:
    harness.repos.add("acme/webapp", "main", WEBAPP_MAIN)
    harness.vulns.add("pypi:jinja2@2.10", vuln("GHSA-462w-v97r-4m45", Severity.HIGH, fixed=("2.10.1",)))
    harness.vulns.add("go:github.com/gin-gonic/gin@v1.6.0", vuln("GO-2021-0052", Severity.MEDIUM))
    return harness


async def test_audit_repository_end_to_end(webapp: Harness) -> None:
    progress: list[tuple[float, float | None, str]] = []

    async def record(done: float, total: float | None, message: str) -> None:
        progress.append((done, total, message))

    audit = await webapp.container.audits.audit_repository(ADMIN, "acme/webapp", progress=record)

    assert audit.verdict is Verdict.FAIL
    assert audit.status is AuditStatus.COMPLETED
    assert audit.target.ref == "main" and audit.target.commit_sha
    assert {m.path for m in audit.manifests} == {"requirements.txt", "service/go.mod"}
    kinds = {(f.kind, f.vulnerability_id) for f in audit.findings}
    assert (FindingKind.VULNERABILITY, "GHSA-462w-v97r-4m45") in kinds
    assert (FindingKind.VULNERABILITY, "GO-2021-0052") in kinds
    assert any(f.kind is FindingKind.UNPINNED for f in audit.findings)
    assert any(f.kind is FindingKind.MISSING_LOCKFILE for f in audit.findings)
    assert progress[0][0] == 0 and progress[-1][0] == progress[-1][1]
    assert webapp.store.audits[audit.id] == audit
    assert "README.md" not in webapp.repos.reads


async def test_dev_dependencies_follow_policy_or_flag(harness: Harness) -> None:
    harness.repos.add("acme/front", "main", {"package-lock.json": LOCK})
    without = await harness.container.audits.audit_repository(ADMIN, "acme/front")
    assert {p.package.name for p in without.packages} == {"lodash"}
    with_dev = await harness.container.audits.audit_repository(ADMIN, "acme/front", include_dev=True)
    assert {p.package.name for p in with_dev.packages} == {"lodash", "jest"}
    strict = await harness.container.audits.audit_repository(ADMIN, "acme/front", policy="strict")
    assert strict.include_dev


@pytest.mark.parametrize(
    ("repository", "ref", "error"),
    [("../user", None, InvalidInput), ("acme/webapp", "../x", InvalidInput), ("acme/webapp", "nope", NotFound)],
)
async def test_invalid_targets(webapp: Harness, repository: str, ref: str | None, error: type[Exception]) -> None:
    with pytest.raises(error):
        await webapp.container.audits.audit_repository(ADMIN, repository, ref)


async def test_permissions_and_policy(webapp: Harness) -> None:
    with pytest.raises(PermissionDenied):
        await webapp.container.audits.audit_repository(READER, "acme/webapp")
    with pytest.raises(NotFound, match="política"):
        await webapp.container.audits.audit_repository(ADMIN, "acme/webapp", policy="does-not-exist")


async def test_limits_and_warnings(harness: Harness) -> None:
    files = {f"svc{i}/go.mod": "module x\nrequire a.b/c v1.0.0\n" for i in range(5)}
    files["big/requirements.txt"] = "x" * 50
    files["broken/package-lock.json"] = "{not json"
    harness.repos.add("acme/mono", "main", files)
    harness.repos.truncated = True
    service = harness.container.audits
    object.__setattr__(service, "_limits", AuditLimits(max_files=3, max_file_bytes=40, max_dependencies=10))
    audit = await service.audit_repository(ADMIN, "acme/mono")
    text = " ".join(audit.warnings)
    assert "truncado" in text
    assert "Se omite big/requirements.txt" in text
    assert "manifiestos más superficiales" in text
    assert len(audit.manifests) <= 3

    object.__setattr__(service, "_limits", AuditLimits(max_dependencies=1))
    harness.repos.truncated = False
    harness.repos.add("acme/many", "main", {"go.mod": "require (\n a.b/c v1.0.0\n d.e/f v1.0.0\n)\n"})
    with pytest.raises(LimitExceeded):
        await service.audit_repository(ADMIN, "acme/many")


async def test_unparseable_manifest_is_reported(harness: Harness) -> None:
    harness.repos.add("acme/broken", "main", {"package-lock.json": "{not json"})
    audit = await harness.container.audits.audit_repository(ADMIN, "acme/broken")
    assert any("No se pudo interpretar" in w for w in audit.warnings)
    assert audit.verdict is Verdict.WARN
    assert any("No se encontraron manifiestos" in w for w in audit.warnings)


async def test_one_malformed_manifest_does_not_abort_the_audit(harness: Harness) -> None:
    # Un pyproject.toml con `project = "x"` lanzaba AttributeError y la auditoría de todo el repositorio fallaba.
    harness.repos.add(
        "acme/mixed",
        "main",
        {"pyproject.toml": 'project = "x"', "requirements.txt": "requests==2.31.0\n"},
    )
    audit = await harness.container.audits.audit_repository(ADMIN, "acme/mixed")
    assert any("pyproject.toml" in w and "estructura no esperada" in w for w in audit.warnings)
    assert [m.path for m in audit.manifests] == ["requirements.txt"]


async def test_invalid_version_in_a_lockfile_does_not_abort_the_audit(harness: Harness) -> None:
    # La versión vacía pasaba el parser y la auditoría fallaba después, al agregar los paquetes (InvalidPackage).
    harness.repos.add(
        "acme/badversion",
        "main",
        {"poetry.lock": '[[package]]\nname = "a"\nversion = ""\n', "requirements.txt": "requests==2.31.0\n"},
    )
    audit = await harness.container.audits.audit_repository(ADMIN, "acme/badversion")
    assert any("poetry.lock" in w and "versión de paquete no válido" in w for w in audit.warnings)
    assert [m.path for m in audit.manifests] == ["requirements.txt"]


async def test_degraded_when_sources_fail(webapp: Harness) -> None:
    webapp.vulns.fail = True
    webapp.licenses.fail = True
    audit = await webapp.container.audits.audit_repository(ADMIN, "acme/webapp")
    assert audit.status is AuditStatus.DEGRADED
    assert audit.verdict is Verdict.WARN
    assert not [f for f in audit.findings if f.kind is FindingKind.VULNERABILITY]
    assert not [f for f in audit.findings if f.kind.value.startswith("license")]
    assert len([w for w in audit.warnings if "no disponibles" in w]) == 2


async def test_audit_manifest(harness: Harness) -> None:
    harness.vulns.add("pypi:jinja2@2.10", vuln())
    audit = await harness.container.audits.audit_manifest(ADMIN, "sub/dir/requirements.txt", "jinja2==2.10\n")
    assert audit.target.name == "requirements.txt"
    assert audit.verdict is Verdict.FAIL
    with pytest.raises(InvalidInput, match="no soportado"):
        await harness.container.audits.audit_manifest(ADMIN, "Gemfile.lock", "x")
    object.__setattr__(harness.container.audits, "_limits", AuditLimits(max_file_bytes=1_000))
    with pytest.raises(LimitExceeded):
        await harness.container.audits.audit_manifest(ADMIN, "requirements.txt", b"a==1\n" * 500)


async def test_audit_directory(harness: Harness, tmp_path: object) -> None:
    from pathlib import Path

    root = Path(str(tmp_path))
    (root / "api").mkdir()
    (root / "api" / "requirements.txt").write_text("jinja2==2.10\n")
    (root / "node_modules").mkdir()
    (root / "node_modules" / "package.json").write_text("{}")
    harness.vulns.add("pypi:jinja2@2.10", vuln())
    with pytest.raises(InvalidInput, match="CLI"):
        await harness.container.audits.audit_directory(ADMIN, str(root))

    service = harness.container.audits
    local = AuditService(
        uow=service._uow,
        repositories=service._repositories,
        parsers=default_registry(),
        intelligence=service._intelligence,
        policies=service._policies,
        clock=service._clock,
        ids=service._ids,
        telemetry=service._telemetry,
        local_files=LocalDirectoryFiles(default_registry()),
    )
    audit = await local.audit_directory(ADMIN, str(root))
    assert [m.path for m in audit.manifests] == ["api/requirements.txt"]
    assert audit.target.name == root.name
    custom = replace(await harness.container.policies.resolve("default"), name="custom")
    audit = await local.audit_manifest_with(ADMIN, "requirements.txt", b"jinja2==2.10\n", custom)
    assert audit.policy_name == "custom"
    with pytest.raises(InvalidInput):
        await local.audit_manifest_with(ADMIN, "README.md", b"", custom)


async def test_get_search_and_compare(webapp: Harness) -> None:
    service = webapp.container.audits
    first = await service.audit_repository(ADMIN, "acme/webapp")
    webapp.clock.advance(minutes=5)
    webapp.vulns.by_package.clear()
    second = await service.audit_repository(ADMIN, "acme/webapp")

    assert await service.get(READER, first.id) == first
    with pytest.raises(NotFound):
        await service.get(READER, "not-a-uuid")
    with pytest.raises(NotFound):
        await service.get(READER, "00000000-0000-4000-8000-999999999999")

    listed = await service.search(READER, AuditQuery(target="acme/webapp", limit=10))
    assert [s.id for s in listed] == [second.id, first.id]
    assert await service.search(READER, AuditQuery(verdict=Verdict.PASS)) == []
    assert [s.id for s in await service.search(READER, AuditQuery(before=second.created_at))] == [first.id]
    with pytest.raises(InvalidInput):
        await service.search(READER, AuditQuery(limit=0))

    diff = await service.compare(READER, first.id, second.id)
    assert {f.vulnerability_id for f in diff.resolved_findings} == {"GHSA-462w-v97r-4m45", "GO-2021-0052"}


async def test_compare_refs(webapp: Harness) -> None:
    webapp.repos.add("acme/webapp", "feature", {"requirements.txt": "jinja2==3.1.6\nrequests==2.32.4\n"})
    progress: list[float] = []

    async def record(done: float, total: float | None, message: str) -> None:
        progress.append(done)

    base, head, diff = await webapp.container.audits.compare_refs(
        ADMIN, "acme/webapp", "main", "feature", progress=record
    )
    assert base.target.ref == "main" and head.target.ref == "feature"
    assert [c.coordinate for c in diff.updated] == ["pypi:jinja2"]
    assert max(progress) == 10
