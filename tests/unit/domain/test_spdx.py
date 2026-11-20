from __future__ import annotations

import pytest
from hypothesis import given
from hypothesis import strategies as st

from depsentinel.domain import spdx
from depsentinel.domain.errors import InvalidLicenseExpression
from depsentinel.domain.spdx import AndExpr, License, LicenseStatus, OrExpr, WithException

IDS = ["MIT", "Apache-2.0", "GPL-3.0-only", "BSD-3-Clause", "LicenseRef-Custom", "ISC"]


def test_parse_precedence_and_over_or() -> None:
    tree = spdx.parse("MIT OR Apache-2.0 AND BSD-3-Clause")
    assert tree == OrExpr((License("MIT"), AndExpr((License("Apache-2.0"), License("BSD-3-Clause")))))


def test_parse_parentheses_with_and_plus() -> None:
    tree = spdx.parse("(MIT OR GPL-2.0+) AND GPL-2.0-only WITH Classpath-exception-2.0")
    assert tree == AndExpr(
        (
            OrExpr((License("MIT"), License("GPL-2.0", or_later=True))),
            WithException(License("GPL-2.0-only"), "Classpath-exception-2.0"),
        )
    )


def test_operators_are_case_insensitive() -> None:
    assert spdx.parse("mit or isc") == OrExpr((License("mit"), License("isc")))


@pytest.mark.parametrize(
    "text",
    ["", "   ", "MIT OR", "(MIT", "MIT)", "MIT AND AND ISC", "MIT WITH", "(MIT OR ISC) WITH X", "MIT WITH OR",
     "MIT WITH X+", "M!T", "AND", "x" * 600],
)  # fmt: skip
def test_invalid_expressions(text: str) -> None:
    with pytest.raises(InvalidLicenseExpression):
        spdx.parse(text)


_leaf = st.builds(License, st.sampled_from(IDS), st.booleans()) | st.builds(
    WithException, st.builds(License, st.sampled_from(IDS[:4])), st.just("Classpath-exception-2.0")
)
_expressions = st.recursive(
    _leaf,
    lambda children: (
        st.lists(children, min_size=2, max_size=3).map(lambda t: AndExpr(tuple(t)))
        | st.lists(children, min_size=2, max_size=3).map(lambda t: OrExpr(tuple(t)))
    ),
    max_leaves=8,
)


@given(_expressions)
def test_render_then_parse_is_identity(expression: spdx.Expression) -> None:
    assert spdx.parse(expression.render()) == expression


@given(_expressions, st.sets(st.sampled_from(IDS)), st.sets(st.sampled_from(IDS)))
def test_or_takes_best_and_and_takes_worst(expression: spdx.Expression, allow: set[str], deny: set[str]) -> None:
    allow_set, deny_set = frozenset(allow - deny), frozenset(deny)
    result = spdx.evaluate(expression.render(), allow=allow_set, deny=deny_set)
    if isinstance(expression, (AndExpr, OrExpr)):
        parts = [spdx.evaluate(t.render(), allow=allow_set, deny=deny_set).status.badness for t in expression.terms]
        expected = max(parts) if isinstance(expression, AndExpr) else min(parts)
        assert result.status.badness == expected


@pytest.mark.parametrize(
    ("raw", "normalized"),
    [
        ("MIT", "MIT"),
        ("mit", "MIT"),
        ("MIT License", "MIT"),
        ("Apache 2.0", "Apache-2.0"),
        ("apache-2.0 OR mit", "Apache-2.0 OR MIT"),
        ("GPL-3.0", "GPL-3.0-only"),
        ("GPL-2.0+", "GPL-2.0-or-later"),
        ("LGPL-2.1+ WITH Classpath-exception-2.0", "LGPL-2.1-or-later WITH Classpath-exception-2.0"),
        ("non-standard", None),
        ("NOASSERTION", None),
        ("", None),
        (None, None),
        ("not a license at all !", None),
        ("LicenseRef-Acme", "LicenseRef-Acme"),
    ],
)
def test_normalize(raw: str | None, normalized: str | None) -> None:
    assert spdx.normalize(raw) == normalized


@pytest.mark.parametrize(
    ("listed", "normalized"),
    [
        ("GPL-3.0", "GPL-3.0-only"),
        ("mit", "MIT"),
        ("Apache 2.0", "Apache-2.0"),
        ("GPL-2.0 WITH Classpath-exception-2.0", "GPL-2.0-only WITH Classpath-exception-2.0"),
        ("LicenseRef-Acme", "LicenseRef-Acme"),
        # Lo que no es SPDX se conserva (solo sin espacios alrededor).
        (" BSD License ", "BSD License"),
        ("NOASSERTION", "NOASSERTION"),
    ],
)
def test_normalize_listed(listed: str, normalized: str) -> None:
    assert spdx.normalize_listed(listed) == normalized


DENY = frozenset({"GPL-3.0-only", "AGPL-3.0-only"})


@pytest.mark.parametrize(
    ("expression", "allow", "status"),
    [
        ("MIT", frozenset(), LicenseStatus.ALLOWED),
        ("GPL-3.0-only", frozenset(), LicenseStatus.DENIED),
        ("gpl-3.0-only", frozenset(), LicenseStatus.DENIED),
        ("MIT OR GPL-3.0-only", frozenset(), LicenseStatus.ALLOWED),
        ("MIT AND GPL-3.0-only", frozenset(), LicenseStatus.DENIED),
        ("Zlib", frozenset({"MIT"}), LicenseStatus.NOT_ALLOWED),
        ("Zlib OR MIT", frozenset({"MIT"}), LicenseStatus.ALLOWED),
        ("LicenseRef-Acme", frozenset(), LicenseStatus.UNKNOWN),
        ("LicenseRef-Acme", frozenset({"LicenseRef-Acme"}), LicenseStatus.ALLOWED),
        (
            "GPL-2.0-only WITH Classpath-exception-2.0",
            frozenset({"GPL-2.0-only WITH Classpath-exception-2.0"}),
            LicenseStatus.ALLOWED,
        ),
        ("GPL-2.0-only WITH Classpath-exception-2.0", frozenset({"MIT"}), LicenseStatus.NOT_ALLOWED),
        (None, frozenset(), LicenseStatus.UNKNOWN),
        ("(((", frozenset(), LicenseStatus.UNKNOWN),
    ],
)
def test_evaluate(expression: str | None, allow: frozenset[str], status: LicenseStatus) -> None:
    assert spdx.evaluate(expression, allow=allow, deny=DENY).status is status


def test_evaluate_reports_offending_identifiers() -> None:
    result = spdx.evaluate("MIT AND GPL-3.0-only AND Zlib", allow=frozenset({"MIT"}), deny=DENY)
    assert result.status is LicenseStatus.DENIED
    assert result.offending == ("GPL-3.0-only", "Zlib")


def test_denied_with_exception_combination() -> None:
    denied = frozenset({"GPL-2.0-only WITH Classpath-exception-2.0"})
    result = spdx.evaluate("GPL-2.0-only WITH Classpath-exception-2.0", allow=frozenset(), deny=denied)
    assert result.status is LicenseStatus.DENIED
