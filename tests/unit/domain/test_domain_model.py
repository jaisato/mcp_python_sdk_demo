from __future__ import annotations

from datetime import UTC, datetime

import pytest

from depsentinel.domain.diff import compare
from depsentinel.domain.errors import InvalidPackage, InvalidRepository, InvalidSchedule
from depsentinel.domain.manifests import select_effective
from depsentinel.domain.model import (
    Action,
    AuditSummary,
    AuditTarget,
    Dependency,
    Ecosystem,
    FindingKind,
    Manifest,
    ManifestKind,
    PackageRef,
    RepositorySlug,
    TargetKind,
    Verdict,
    normalize_package_name,
    validate_git_ref,
)
from depsentinel.domain.scoring import decide_verdict, risk_score
from depsentinel.domain.severity import Severity
from depsentinel.domain.watch import Alert, Channel, ChannelKind
from tests.factories import assessment, audit, finding, pkg, vuln

# --------------------------------------------------------------------------- modelo


@pytest.mark.parametrize(("raw", "eco"), [("pypi", Ecosystem.PYPI), ("PyPI", Ecosystem.PYPI), ("golang", Ecosystem.GO),
                                          ("node", Ecosystem.NPM)])  # fmt: skip
def test_ecosystem_aliases(raw: str, eco: Ecosystem) -> None:
    assert Ecosystem.parse(raw) is eco


def test_unknown_ecosystem() -> None:
    with pytest.raises(InvalidPackage, match="soportados"):
        Ecosystem.parse("cargo")


def test_name_normalization() -> None:
    assert normalize_package_name(Ecosystem.PYPI, " Foo_Bar.baz ") == "foo-bar-baz"
    assert normalize_package_name(Ecosystem.NPM, "@Scope/Pkg") == "@Scope/Pkg"


@pytest.mark.parametrize("value", ["pallets/flask", "https://github.com/pallets/flask.git", " a-b/c.d_e "])
def test_repository_slug_valid(value: str) -> None:
    slug = RepositorySlug.parse(value)
    assert "/" in str(slug)


@pytest.mark.parametrize(
    "value",
    [
        "../user",
        "owner/..",
        "owner/.",
        "owner",
        "a/b/c",
        "-bad/repo",
        "owner/re po",
        "owner/repo?x",
        "",
        "o" * 40 + "/r",
    ],
)
def test_repository_slug_rejects_path_rewrites(value: str) -> None:
    # Regresión de la demo v1: '..' con 'user' apuntaba al perfil del dueño del token.
    with pytest.raises(InvalidRepository):
        RepositorySlug.parse(value)


@pytest.mark.parametrize("ref", ["main", "v1.2.3", "feature/x-y", "a" * 40, "release@2026"])
def test_valid_git_refs(ref: str) -> None:
    assert validate_git_ref(ref) == ref


@pytest.mark.parametrize(
    "ref", ["../main", "a..b", "/main", "-rf", "main/", "x.lock", "a//b", "ma in", "x?y", ".hidden", ""]
)
def test_invalid_git_refs(ref: str) -> None:
    with pytest.raises(InvalidRepository):
        validate_git_ref(ref)


def test_package_ref_purl_and_keys() -> None:
    assert pkg("Requests", "2.0").purl == "pkg:pypi/requests@2.0"
    assert PackageRef(Ecosystem.NPM, "@babel/core", "7.24.0").purl == "pkg:npm/%40babel/core@7.24.0"
    assert PackageRef(Ecosystem.GO, "github.com/a/b", "v1.0.0").purl == "pkg:golang/github.com/a/b@v1.0.0"
    assert pkg().key == "pypi:requests@2.19.0"
    assert str(pkg()) == pkg().key
    assert pkg().coordinate == "pypi:requests"


@pytest.mark.parametrize(
    ("text", "expected"),
    [("pypi:requests@2.31.0", ("pypi", "requests", "2.31.0")), ("npm:@babel/core@7.24.0", ("npm", "@babel/core", "7.24.0")),
     ("go:github.com/x/y@v1.2.3", ("go", "github.com/x/y", "v1.2.3"))],
)  # fmt: skip
def test_package_ref_parse(text: str, expected: tuple[str, str, str]) -> None:
    ref = PackageRef.parse(text)
    assert (ref.ecosystem.slug, ref.name, ref.version) == expected


@pytest.mark.parametrize("text", ["requests@1", "pypi:requests", "pypi:@1", "pypi:x@", "pypi:x\n@1"])
def test_package_ref_parse_invalid(text: str) -> None:
    with pytest.raises(InvalidPackage):
        PackageRef.parse(text)


def test_dependency_helpers() -> None:
    pinned = Dependency(Ecosystem.PYPI, "Flask", "2.0", "==2.0", "a/requirements.txt")
    assert pinned.pinned and pinned.package() == PackageRef(Ecosystem.PYPI, "flask", "2.0")
    loose = Dependency(Ecosystem.PYPI, "flask", None, ">=2", "requirements.txt")
    assert not loose.pinned and loose.package() is None
    manifest = Manifest("a/b/requirements.txt", Ecosystem.PYPI, ManifestKind.MANIFEST, (pinned,))
    assert manifest.directory == "a/b"


def test_vulnerability_identity() -> None:
    v = vuln("GHSA-1", aliases=("CVE-2020-2", "PYSEC-3"))
    assert v.matches("cve-2020-2") and not v.matches("CVE-9")
    assert v.cve_ids == ("CVE-2020-2",)
    assert v.url.endswith("/GHSA-1")
    assert assessment(pkg(), v, vuln("X-2", Severity.CRITICAL)).max_severity is Severity.CRITICAL
    assert assessment(pkg()).max_severity is Severity.NONE


def test_audit_counts_and_priority() -> None:
    findings = (
        finding(action=Action.WARN, severity=Severity.MEDIUM, vulnerability_id="M-1"),
        finding(action=Action.FAIL, severity=Severity.CRITICAL, vulnerability_id="C-1"),
        finding(action=Action.INFO, severity=Severity.HIGH, vulnerability_id="H-1", waived_reason="ok"),
        finding(action=Action.INFO, severity=Severity.LOW, vulnerability_id="L-1"),
        finding(action=Action.WARN, severity=Severity.UNKNOWN, vulnerability_id="U-1"),
    )
    a = audit(findings=findings, packages=(assessment(pkg(), vuln()),))
    counts = a.vulnerability_counts
    assert (counts.critical, counts.high, counts.medium, counts.low, counts.unknown, counts.total) == (1, 0, 1, 1, 1, 4)
    assert [f.vulnerability_id for f in a.findings_by_priority()][:3] == ["C-1", "M-1", "U-1"]
    assert a.vulnerable_package_count == 1
    summary = AuditSummary.of(a)
    assert summary.package_count == 1 and summary.counts == counts


def test_target_label_and_finding_props() -> None:
    assert AuditTarget(TargetKind.REPOSITORY, "a/b", "main").label == "a/b@main"
    assert AuditTarget(TargetKind.MANIFEST, "uv.lock").label == "uv.lock"
    f = finding()
    assert f.blocking and not f.waived
    assert Action.parse(" WARN ") is Action.WARN
    assert Verdict.FAIL.rank > Verdict.WARN.rank > Verdict.PASS.rank


# --------------------------------------------------------------------------- puntuación y veredicto


def test_risk_score_grades() -> None:
    assert risk_score([]) == risk_score([finding(waived_reason="x")])
    assert risk_score([]).grade == "A"
    critical = risk_score([finding(severity=Severity.CRITICAL)])
    assert critical.score == 49 and critical.grade == "C"
    many = risk_score([finding(severity=Severity.CRITICAL)] * 10)
    assert many.score == 100 and many.grade == "F"
    hygiene = risk_score([finding(kind=FindingKind.UNPINNED, action=Action.WARN, severity=Severity.NONE)])
    assert hygiene.score == 3
    assert risk_score([finding(action=Action.IGNORE)]).score == 0


def test_verdict_rules() -> None:
    assert decide_verdict([]) is Verdict.PASS
    assert decide_verdict([finding(action=Action.INFO)]) is Verdict.PASS
    assert decide_verdict([finding(action=Action.WARN)]) is Verdict.WARN
    assert decide_verdict([finding(action=Action.FAIL), finding(action=Action.WARN)]) is Verdict.FAIL
    assert decide_verdict([], degraded=True) is Verdict.WARN
    assert decide_verdict([], analyzed=False) is Verdict.WARN


# --------------------------------------------------------------------------- comparación


def test_compare_without_base_treats_everything_as_new() -> None:
    head = audit(findings=(finding(),), packages=(assessment(pkg(), vuln()),), verdict=Verdict.FAIL)
    diff = compare(None, head)
    assert diff.base_id is None and diff.worsened and not diff.improved
    assert [c.coordinate for c in diff.added] == ["pypi:requests"]


def test_compare_detects_changes() -> None:
    base = audit(
        "base",
        findings=(finding(vulnerability_id="OLD-1"),),
        packages=(
            assessment(pkg("requests", "2.0")),
            assessment(pkg("flask", "1.0")),
            assessment(pkg("six", "1.0"), license="MIT"),
        ),
        verdict=Verdict.FAIL,
    )
    head = audit(
        "head",
        findings=(finding(action=Action.INFO, vulnerability_id="NEW-1"),),
        packages=(assessment(pkg("requests", "2.1")), assessment(pkg("six", "1.0"), license="BSD-3-Clause"),
                  assessment(pkg("click", "8.0"))),
        verdict=Verdict.PASS,
    )  # fmt: skip
    diff = compare(base, head)
    assert [f.vulnerability_id for f in diff.new_findings] == ["NEW-1"]
    assert [f.vulnerability_id for f in diff.resolved_findings] == ["OLD-1"]
    assert [c.coordinate for c in diff.added] == ["pypi:click"]
    assert [c.coordinate for c in diff.removed] == ["pypi:flask"]
    assert [(c.before, c.after) for c in diff.updated] == [("2.0", "2.1")]
    assert [(c.before, c.after) for c in diff.license_changes] == [("MIT", "BSD-3-Clause")]
    assert not diff.worsened and diff.improved


def test_compare_worsens_on_verdict() -> None:
    assert compare(audit(verdict=Verdict.PASS), audit(verdict=Verdict.WARN)).worsened


# --------------------------------------------------------------------------- manifiestos


def _manifest(path: str, kind: ManifestKind, eco: Ecosystem = Ecosystem.PYPI) -> Manifest:
    return Manifest(path, eco, kind, ())


def test_lockfile_supersedes_manifest_in_same_directory() -> None:
    selection = select_effective(
        [
            _manifest("pyproject.toml", ManifestKind.MANIFEST),
            _manifest("uv.lock", ManifestKind.LOCKFILE),
            _manifest("web/package.json", ManifestKind.MANIFEST, Ecosystem.NPM),
            _manifest("api/requirements.txt", ManifestKind.MANIFEST),
        ]
    )
    assert [m.path for m in selection.effective] == ["uv.lock", "api/requirements.txt", "web/package.json"]
    assert selection.superseded == ("pyproject.toml",)
    assert selection.missing_lockfile == (("api", Ecosystem.PYPI), ("web", Ecosystem.NPM))


# --------------------------------------------------------------------------- watchlist


@pytest.mark.parametrize(
    ("kind", "url"),
    [(ChannelKind.WEBHOOK, "ftp://x"), (ChannelKind.WEBHOOK, "https://user:pw@example.com/h"),
     (ChannelKind.SLACK, "https://example.com/hook"), (ChannelKind.WEBHOOK, "https://" + "a" * 2050)],
)  # fmt: skip
def test_invalid_channels(kind: ChannelKind, url: str) -> None:
    with pytest.raises(InvalidSchedule):
        Channel(kind, url)


def test_channel_redaction_hides_secret_path() -> None:
    channel = Channel(ChannelKind.SLACK, "https://hooks.slack.com/services/T000/B000/SECRET")
    assert channel.redacted == "https://hooks.slack.com/…"
    assert Channel(ChannelKind.WEBHOOK, "http://sink:8082/x").redacted == "http://sink:8082/…"


def test_alert_texts() -> None:
    now = datetime(2026, 1, 1, tzinfo=UTC)
    findings = tuple(finding(vulnerability_id=f"V-{i}") for i in range(12))
    first = Alert("w", "acme/web", None, "a", Verdict.FAIL, None, risk_score(findings), findings, 0, now)
    assert "primera auditoría" in first.title
    worse = Alert(
        "w", "acme/web", "main", "a", Verdict.FAIL, Verdict.PASS, risk_score(()), findings, 1, now, "https://x/r"
    )
    assert "PASS → FAIL" in worse.title
    text = worse.summary(limit=10)
    assert "y 2 más" in text and "Informe: https://x/r" in text
