from __future__ import annotations

from datetime import date, datetime
from typing import Any

import pytest

from depsentinel.domain.errors import InvalidPolicy
from depsentinel.domain.model import Action, Dependency, Ecosystem, FindingKind
from depsentinel.domain.policy import Policy, PolicyException, VulnerabilityRules
from depsentinel.domain.severity import Severity
from tests.factories import assessment, pkg, vuln

TODAY = date(2026, 10, 1)


def policy(**overrides: Any) -> Policy:
    data: dict[str, Any] = {
        "name": "test",
        "vulnerabilities": {"fail_on": "high", "warn_on": "medium", "unknown_severity_as": "medium"},
        "licenses": {"deny": ["GPL-3.0-only"], "on_unknown": "warn"},
        "hygiene": {"unpinned": "warn", "missing_lockfile": "warn"},
    }
    data.update(overrides)
    return Policy.from_mapping(data)


def test_minimal_policy_uses_defaults() -> None:
    p = Policy.from_mapping({"name": "mini"})
    assert p.vulnerabilities == VulnerabilityRules()
    assert p.licenses.allow == frozenset()
    assert not p.hygiene.include_dev


def test_roundtrip_through_mapping() -> None:
    original = policy(
        ignore_packages=["PyPI:Setuptools"],
        exceptions=[
            {"id": "cve-2020-1", "package": "pypi:requests", "reason": "no explotable", "expires": "2027-01-01"}
        ],
    )
    assert Policy.from_mapping(original.to_mapping()) == original
    assert original.ignore_packages == frozenset({"pypi:setuptools"})
    assert original.exceptions[0].vulnerability_id == "CVE-2020-1"


@pytest.mark.parametrize(
    ("data", "path"),
    [
        ({"name": "Bad Name"}, "name"),
        ({"name": "x", "extra": 1}, "extra"),
        ({"name": "x", "vulnerabilities": {"fail_on": "low", "warn_on": "high"}}, "vulnerabilities.warn_on"),
        ({"name": "x", "vulnerabilities": {"fail_on": "terrible"}}, "vulnerabilities.fail_on"),
        ({"name": "x", "vulnerabilities": {"unknown_severity_as": "never"}}, "vulnerabilities.unknown_severity_as"),
        ({"name": "x", "vulnerabilities": {"typo": 1}}, "vulnerabilities.typo"),
        ({"name": "x", "licenses": {"allow": ["MIT"], "deny": ["mit"]}}, "licenses"),
        ({"name": "x", "licenses": {"allow": "MIT"}}, "licenses.allow"),
        ({"name": "x", "licenses": {"on_denied": "explode"}}, "licenses.on_denied"),
        ({"name": "x", "licenses": {"on_denied": 3}}, "licenses.on_denied"),
        ({"name": "x", "hygiene": {"include_dev": "yes"}}, "hygiene.include_dev"),
        ({"name": "x", "ignore_packages": ["requests"]}, "ignore_packages[0]"),
        ({"name": "x", "ignore_packages": ["cobol:thing"]}, "ignore_packages[0]"),
        ({"name": "x", "exceptions": [{"reason": "x"}]}, "exceptions[0]"),
        ({"name": "x", "exceptions": [{"id": "CVE-1"}]}, "exceptions[0].reason"),
        ({"name": "x", "exceptions": [{"id": "CVE-1", "reason": "r", "expires": "mañana"}]}, "exceptions[0].expires"),
        ({"name": "x", "exceptions": "todas"}, "exceptions"),
        ({"name": ""}, "name"),
        ({"name": 3}, "name"),
        ([], ""),
    ],
)
def test_invalid_policies_point_to_the_field(data: object, path: str) -> None:
    with pytest.raises(InvalidPolicy) as info:
        Policy.from_mapping(data)
    assert info.value.path == path


def test_never_disables_thresholds() -> None:
    p = policy(vulnerabilities={"fail_on": "never", "warn_on": None})
    assert p.vulnerabilities.action_for(Severity.CRITICAL) is Action.INFO
    assert p.to_mapping()["vulnerabilities"] == {
        "fail_on": "never",
        "warn_on": "never",
        "unknown_severity_as": "medium",
    }


@pytest.mark.parametrize(
    ("severity", "action"),
    [(Severity.CRITICAL, Action.FAIL), (Severity.HIGH, Action.FAIL), (Severity.MEDIUM, Action.WARN),
     (Severity.UNKNOWN, Action.WARN), (Severity.LOW, Action.INFO), (Severity.NONE, Action.INFO)],
)  # fmt: skip
def test_vulnerability_actions(severity: Severity, action: Action) -> None:
    findings = policy().evaluate([assessment(pkg(), vuln(severity=severity))], today=TODAY)
    vulns = [f for f in findings if f.kind is FindingKind.VULNERABILITY]
    assert [f.action for f in vulns] == [action]
    assert "Corregida en: 2.0.0" in vulns[0].detail


def test_active_exception_waives_and_expired_does_not() -> None:
    active = policy(exceptions=[{"id": "GHSA-aaaa-bbbb-cccc", "reason": "mitigado", "expires": "2026-12-31"}])
    [finding] = [
        f for f in active.evaluate([assessment(pkg(), vuln())], today=TODAY) if f.kind is FindingKind.VULNERABILITY
    ]
    assert finding.action is Action.INFO
    assert finding.waived_reason == "mitigado"

    expired = policy(exceptions=[{"id": "GHSA-aaaa-bbbb-cccc", "reason": "mitigado", "expires": "2026-01-01"}])
    [finding] = [
        f for f in expired.evaluate([assessment(pkg(), vuln())], today=TODAY) if f.kind is FindingKind.VULNERABILITY
    ]
    assert finding.action is Action.FAIL
    assert not finding.waived
    assert "caducó el 2026-01-01" in finding.detail


@pytest.mark.parametrize(
    "exceptions",
    [
        # Renovada añadiendo otra entrada con la nueva fecha.
        [
            {"id": "GHSA-aaaa-bbbb-cccc", "reason": "vieja", "expires": "2026-01-01"},
            {"id": "GHSA-aaaa-bbbb-cccc", "reason": "renovada", "expires": "2026-12-31"},
        ],
        # Una excepción por paquete caducada delante de la de un CVE concreto que sigue vigente.
        [
            {"package": "pypi:requests", "reason": "vieja", "expires": "2026-01-01"},
            {"id": "GHSA-aaaa-bbbb-cccc", "reason": "renovada"},
        ],
    ],
)
def test_expired_exception_does_not_shadow_an_active_one(exceptions: list[dict[str, str]]) -> None:
    p = policy(exceptions=exceptions)
    [finding] = [f for f in p.evaluate([assessment(pkg(), vuln())], today=TODAY) if f.kind is FindingKind.VULNERABILITY]
    assert finding.action is Action.INFO
    assert finding.waived_reason == "renovada"
    assert "caducó" not in finding.detail


def test_yaml_timestamp_expiry_counts_as_its_day() -> None:
    # yaml.safe_load convierte ``expires: 2026-10-01 18:30:00`` en un datetime.
    p = policy(
        exceptions=[{"id": "GHSA-aaaa-bbbb-cccc", "reason": "mitigado", "expires": datetime(2026, 10, 1, 18, 30)}]
    )
    assert p.exceptions[0].expires == date(2026, 10, 1)
    [finding] = [f for f in p.evaluate([assessment(pkg(), vuln())], today=TODAY) if f.kind is FindingKind.VULNERABILITY]
    assert finding.waived
    [finding] = [
        f
        for f in p.evaluate([assessment(pkg(), vuln())], today=date(2026, 10, 2))
        if f.kind is FindingKind.VULNERABILITY
    ]
    assert not finding.waived
    assert "caducó el 2026-10-01" in finding.detail
    assert Policy.from_mapping(p.to_mapping()) == p
    # Sin hora, yaml.safe_load da un date y se usa tal cual.
    as_date = policy(exceptions=[{"id": "GHSA-aaaa-bbbb-cccc", "reason": "mitigado", "expires": date(2026, 10, 1)}])
    assert as_date.exceptions == p.exceptions


def test_exception_matches_aliases_and_package_scope() -> None:
    by_alias = policy(exceptions=[{"id": "CVE-2019-1", "package": "pypi:requests", "reason": "ok"}])
    findings = by_alias.evaluate([assessment(pkg(), vuln(aliases=("CVE-2019-1",)))], today=TODAY)
    assert findings[0].waived

    other_package = policy(exceptions=[{"id": "CVE-2019-1", "package": "pypi:flask", "reason": "ok"}])
    findings = other_package.evaluate([assessment(pkg(), vuln(aliases=("CVE-2019-1",)))], today=TODAY)
    assert not findings[0].waived


def test_package_exception_also_covers_license() -> None:
    p = policy(exceptions=[{"package": "pypi:requests", "reason": "aprobado por legal"}])
    [finding] = p.evaluate([assessment(pkg(), license="GPL-3.0-only")], today=TODAY)
    assert finding.kind is FindingKind.LICENSE_DENIED
    assert finding.waived


def test_exception_covers_logic() -> None:
    exception = PolicyException(reason="r", vulnerability_id="X-1")
    assert not exception.covers("pypi:a", None)
    assert exception.is_active(TODAY)


@pytest.mark.parametrize(
    ("license_expr", "kind", "action"),
    [
        ("GPL-3.0-only", FindingKind.LICENSE_DENIED, Action.FAIL),
        (None, FindingKind.LICENSE_UNKNOWN, Action.WARN),
        ("Zlib", FindingKind.LICENSE_NOT_ALLOWED, Action.WARN),
    ],
)
def test_license_findings(license_expr: str | None, kind: FindingKind, action: Action) -> None:
    p = policy(licenses={"allow": ["MIT"], "deny": ["GPL-3.0-only"], "on_unknown": "warn"})
    [finding] = p.evaluate([assessment(pkg(), license=license_expr)], today=TODAY)
    assert (finding.kind, finding.action) == (kind, action)


@pytest.mark.parametrize(
    ("listed", "license_expr"),
    [
        ("GPL-3.0", "GPL-3.0-only"),  # identificador obsoleto en la política
        ("GPL-3.0", "GPL-3.0"),
        ("GPL-2.0+", "GPL-2.0-or-later"),
        ("gpl-3.0-only", "GPL-3.0"),
        ("GPL-2.0 WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"),
    ],
)
def test_license_lists_are_normalized_like_package_licenses(listed: str, license_expr: str) -> None:
    denied = policy(licenses={"deny": [listed]})
    [finding] = denied.evaluate([assessment(pkg(), license=license_expr)], today=TODAY)
    assert finding.kind is FindingKind.LICENSE_DENIED
    allowed = policy(licenses={"allow": [listed], "deny": []})
    assert allowed.evaluate([assessment(pkg(), license=license_expr)], today=TODAY) == ()
    assert Policy.from_mapping(denied.to_mapping()) == denied


def test_license_overlap_is_detected_after_normalizing() -> None:
    with pytest.raises(InvalidPolicy, match=r"GPL-3\.0-ONLY"):
        policy(licenses={"allow": ["GPL-3.0"], "deny": ["GPL-3.0-only"]})


def test_license_rules_can_ignore_and_be_skipped() -> None:
    p = policy(licenses={"on_unknown": "ignore"})
    assert p.evaluate([assessment(pkg(), license=None)], today=TODAY) == ()
    strict = policy()
    assert strict.evaluate([assessment(pkg(), license="GPL-3.0-only")], today=TODAY, check_licenses=False) == ()


def test_ignored_packages_produce_no_findings() -> None:
    p = policy(ignore_packages=["pypi:requests"])
    unpinned = Dependency(Ecosystem.PYPI, "requests", None, ">=2", "requirements.txt")
    assert p.evaluate([assessment(pkg(), vuln(), license="GPL-3.0-only")], [unpinned], today=TODAY) == ()


def test_hygiene_findings() -> None:
    unpinned = Dependency(Ecosystem.PYPI, "flask", None, ">=2.0", "requirements.txt")
    findings = policy().evaluate([], [unpinned], [("", Ecosystem.PYPI), ("web", Ecosystem.NPM)], today=TODAY)
    assert [(f.kind, f.manifest) for f in findings] == [
        (FindingKind.UNPINNED, "requirements.txt"),
        (FindingKind.MISSING_LOCKFILE, "."),
        (FindingKind.MISSING_LOCKFILE, "web"),
    ]
    assert findings[0].subject == "pypi:flask"
    quiet = policy(hygiene={"unpinned": "ignore", "missing_lockfile": "ignore"})
    assert quiet.evaluate([], [unpinned], [("", Ecosystem.PYPI)], today=TODAY) == ()


def test_findings_keys_ignore_versions() -> None:
    p = policy()
    first = p.evaluate([assessment(pkg(version="1.0"), vuln())], today=TODAY)[0]
    second = p.evaluate([assessment(pkg(version="1.1"), vuln())], today=TODAY)[0]
    assert first.key == second.key
