from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from depsentinel.domain.errors import InvalidCvssVector
from depsentinel.domain.severity import Severity, cvss3_base_score, parse_cvss3_vector


@pytest.mark.parametrize(
    ("vector", "score"),
    [
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H", 10.0),
        ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),
        ("CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1),
        ("CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:H/A:H", 9.1),
        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
    ],
)
def test_cvss3_base_score_matches_first_calculator(vector: str, score: float) -> None:
    assert cvss3_base_score(vector) == score


@pytest.mark.parametrize(
    "vector",
    [
        "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N",
        "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H",
        "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:Q/C:H/I:H/A:H",
        "CVSS:3.1/AV",
    ],
)
def test_invalid_vectors_are_rejected(vector: str) -> None:
    with pytest.raises(InvalidCvssVector):
        cvss3_base_score(vector)


def test_parse_vector_keeps_extra_metrics() -> None:
    metrics = parse_cvss3_vector("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P")
    assert metrics["E"] == "P"


@given(
    av=st.sampled_from("NALP"),
    ac=st.sampled_from("LH"),
    pr=st.sampled_from("NLH"),
    ui=st.sampled_from("NR"),
    s=st.sampled_from("UC"),
    c=st.sampled_from("HLN"),
    i=st.sampled_from("HLN"),
    a=st.sampled_from("HLN"),
)
def test_score_is_in_range_and_one_decimal(av: str, ac: str, pr: str, ui: str, s: str, c: str, i: str, a: str) -> None:
    score = cvss3_base_score(f"CVSS:3.1/AV:{av}/AC:{ac}/PR:{pr}/UI:{ui}/S:{s}/C:{c}/I:{i}/A:{a}")
    assert 0.0 <= score <= 10.0
    assert round(score, 1) == score
    if c == i == a == "N":
        assert score == 0.0


@pytest.mark.parametrize(
    ("score", "severity"),
    [(0, Severity.NONE), (0.1, Severity.LOW), (3.9, Severity.LOW), (4.0, Severity.MEDIUM), (6.9, Severity.MEDIUM),
     (7.0, Severity.HIGH), (8.9, Severity.HIGH), (9.0, Severity.CRITICAL), (10, Severity.CRITICAL)],
)  # fmt: skip
def test_from_score_uses_cvss_qualitative_ranges(score: float, severity: Severity) -> None:
    assert Severity.from_score(score) is severity


@pytest.mark.parametrize("score", [-0.1, 10.1, float("nan")])
def test_from_score_rejects_out_of_range(score: float) -> None:
    with pytest.raises(InvalidCvssVector):
        Severity.from_score(score)


@pytest.mark.parametrize(
    ("label", "severity"),
    [("MODERATE", Severity.MEDIUM), ("high", Severity.HIGH), (" Critical ", Severity.CRITICAL), ("important", Severity.HIGH),
     ("info", Severity.NONE), ("weird", Severity.UNKNOWN), (None, Severity.UNKNOWN), ("", Severity.UNKNOWN)],
)  # fmt: skip
def test_parse_labels_from_sources(label: str | None, severity: Severity) -> None:
    assert Severity.parse(label) is severity


def test_ranks_order_severities() -> None:
    ordered = [Severity.UNKNOWN, Severity.NONE, Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    assert [s.rank for s in ordered] == sorted(s.rank for s in ordered)
    assert Severity.CRITICAL.at_least(Severity.HIGH)
    assert not Severity.LOW.at_least(Severity.MEDIUM)
