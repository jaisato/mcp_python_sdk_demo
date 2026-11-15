from __future__ import annotations

from datetime import timedelta

import pytest

from depsentinel.application.codec import audit_from_dict, audit_to_dict, diff_to_dict, summary_to_dict
from depsentinel.application.errors import Conflict, InvalidInput, NotFound, PermissionDenied
from depsentinel.application.ports import ReportFormat
from depsentinel.application.security import Scope
from depsentinel.application.use_cases.api_keys import TOKEN_PREFIX, hash_token
from depsentinel.application.use_cases.reports import parse_format
from depsentinel.domain.diff import compare
from depsentinel.domain.model import AuditSummary, Verdict
from depsentinel.domain.severity import Severity
from tests.factories import ADMIN, NOBODY, READER, Harness, vuln

# --------------------------------------------------------------------------- paquetes


async def test_check_package(harness: Harness) -> None:
    harness.vulns.add("pypi:jinja2@2.10", vuln(severity=Severity.CRITICAL))
    harness.licenses.licenses["pypi:jinja2@2.10"] = "BSD-3-Clause"
    report = await harness.container.packages.check(READER, "PyPI", "Jinja2", "2.10")
    assert report.verdict is Verdict.FAIL
    assert report.assessment.license == "BSD-3-Clause"
    assert report.policy_name == "default"
    with pytest.raises(InvalidInput):
        await harness.container.packages.check(READER, "cargo", "serde", "1.0")
    with pytest.raises(PermissionDenied):
        await harness.container.packages.check(NOBODY, "pypi", "x", "1")


async def test_check_package_degraded(harness: Harness) -> None:
    harness.licenses.fail = True
    report = await harness.container.packages.check(READER, "npm", "lodash", "4.17.21")
    assert report.verdict is Verdict.WARN
    assert report.warnings


async def test_explain_vulnerability(harness: Harness) -> None:
    harness.vulns.add("pypi:x@1", vuln("GHSA-1234", aliases=("CVE-2020-1",)))
    assert (await harness.container.packages.explain(READER, "CVE-2020-1")).id == "GHSA-1234"
    with pytest.raises(NotFound):
        await harness.container.packages.explain(READER, "CVE-1999-0001")
    with pytest.raises(InvalidInput):
        await harness.container.packages.explain(READER, "../etc/passwd")


# --------------------------------------------------------------------------- políticas

CUSTOM = {"name": "acme", "description": "Política de Acme", "vulnerabilities": {"fail_on": "critical"}}


async def test_policy_lifecycle(harness: Harness) -> None:
    policies = harness.container.policies
    names = [s.policy.name for s in await policies.list_policies(READER)]
    assert names == ["default", "strict"]
    stored = await policies.save(ADMIN, CUSTOM)
    assert not stored.builtin and stored.updated_at == harness.clock.now()
    assert [s.policy.name for s in await policies.list_policies(READER)] == ["default", "strict", "acme"]
    assert (await policies.get(READER, "ACME")).policy.description == "Política de Acme"
    assert "fail_on: critical" in await policies.export(READER, "acme")
    yaml_saved = await policies.save(ADMIN, "name: acme\nvulnerabilities:\n  fail_on: high\n")
    assert yaml_saved.policy.vulnerabilities.fail_on is Severity.HIGH
    await policies.delete(ADMIN, "acme")
    with pytest.raises(NotFound):
        await policies.get(READER, "acme")
    with pytest.raises(NotFound):
        await policies.get(READER, "Not A Valid Name!")


async def test_policy_rules(harness: Harness) -> None:
    policies = harness.container.policies
    with pytest.raises(PermissionDenied):
        await policies.save(READER, CUSTOM)
    with pytest.raises(Conflict):
        await policies.save(ADMIN, {"name": "default"})
    with pytest.raises(InvalidInput, match="no válida"):
        await policies.save(ADMIN, {"name": "x", "bogus": True})
    with pytest.raises(InvalidInput):
        await policies.save(ADMIN, "name: [unterminated")
    with pytest.raises(Conflict):
        await policies.delete(ADMIN, "strict")
    with pytest.raises(NotFound):
        await policies.delete(ADMIN, "ghost")
    await policies.save(ADMIN, CUSTOM)
    harness.repos.add("acme/webapp", "main", {"go.mod": "module x\n"})
    await harness.container.watches.create(ADMIN, "acme/webapp", policy="acme")
    with pytest.raises(Conflict, match="en uso"):
        await policies.delete(ADMIN, "acme")


# --------------------------------------------------------------------------- API keys


async def test_api_key_lifecycle(harness: Harness) -> None:
    keys = harness.container.api_keys
    key, token = await keys.create(ADMIN, "ci", ["audits:read", "audits:write"])
    assert token.startswith(TOKEN_PREFIX) and key.key_hash == hash_token(token)
    assert key.prefix == token[:12]

    principal = await keys.authenticate(token)
    assert principal is not None and principal.has(Scope.AUDITS_WRITE) and not principal.has(Scope.ADMIN)
    assert harness.store.api_keys[key.id].last_used_at == harness.clock.now()

    harness.clock.advance(seconds=10)
    await keys.authenticate(token)
    assert harness.store.api_keys[key.id].last_used_at != harness.clock.now()

    assert await keys.authenticate("nope") is None
    assert await keys.authenticate(TOKEN_PREFIX + "unknown") is None
    assert await keys.authenticate(TOKEN_PREFIX + "x" * 300) is None

    assert [k.id for k in await keys.list_keys(ADMIN)] == [key.id]
    revoked = await keys.revoke(ADMIN, key.id)
    assert revoked.revoked_at is not None
    assert await keys.revoke(ADMIN, key.id) == revoked
    assert await keys.authenticate(token) is None
    with pytest.raises(NotFound):
        await keys.revoke(ADMIN, "missing")


async def test_api_key_validation(harness: Harness) -> None:
    keys = harness.container.api_keys
    with pytest.raises(PermissionDenied):
        await keys.create(READER, "x", ["admin"])
    with pytest.raises(InvalidInput):
        await keys.create(ADMIN, " ", ["admin"])
    with pytest.raises(InvalidInput):
        await keys.create(ADMIN, "x", [])
    with pytest.raises(InvalidInput, match="scope desconocido"):
        await keys.create(ADMIN, "x", ["root"])
    with pytest.raises(InvalidInput, match="futuro"):
        await keys.create(ADMIN, "x", ["admin"], harness.clock.now())
    with pytest.raises(InvalidInput, match="zona horaria"):
        await keys.create(ADMIN, "x", ["admin"], (harness.clock.now() + timedelta(days=1)).replace(tzinfo=None))
    key, token = await keys.create(ADMIN, "temporal", ["admin"], harness.clock.now() + timedelta(hours=1))
    harness.clock.advance(hours=2)
    assert await keys.authenticate(token) is None
    assert key.expires_at is not None


# --------------------------------------------------------------------------- informes y codec


async def test_reports(harness: Harness) -> None:
    audit = await harness.container.audits.audit_manifest(ADMIN, "requirements.txt", "jinja2==2.10\n")
    report = await harness.container.reports.render(READER, audit.id, "markdown")
    assert report.media_type.startswith("text/markdown")
    assert report.filename.endswith(".md")
    with pytest.raises(InvalidInput):
        await harness.container.reports.render(READER, audit.id, "xls")
    assert parse_format("SBOM") is ReportFormat.CYCLONEDX
    assert parse_format(ReportFormat.PDF) is ReportFormat.PDF


async def test_codec_roundtrip(harness: Harness) -> None:
    harness.vulns.add("pypi:jinja2@2.10", vuln(aliases=("CVE-1",), score=7.5))
    audit = await harness.container.audits.audit_manifest(ADMIN, "requirements.txt", "jinja2==2.10\nflask>=2\n")
    data = audit_to_dict(audit)
    restored = audit_from_dict(data)
    assert restored.findings_by_priority() == audit.findings_by_priority()
    assert restored.packages == audit.packages
    assert summary_to_dict(AuditSummary.of(audit))["vulnerabilities"]["total"] == 1
    assert diff_to_dict(compare(None, audit))["worsened"] is True
    with pytest.raises(ValueError, match="no soportada"):
        audit_from_dict({**data, "schema_version": 99})
    with pytest.raises(ValueError, match="created_at"):
        audit_from_dict({**data, "created_at": ""})
