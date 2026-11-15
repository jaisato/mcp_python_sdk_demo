"""Expresiones de licencia SPDX: análisis (``AND``/``OR``/``WITH``/paréntesis) y evaluación contra una política.

Gramática (SPDX 2.3, anexo D), de menor a mayor precedencia::

    expr     := and_expr ("OR" and_expr)*
    and_expr := with_expr ("AND" with_expr)*
    with_expr:= primary ("WITH" exception)?
    primary  := "(" expr ")" | license_id ["+"]

Semántica de la evaluación: ``OR`` deja elegir la mejor opción y ``AND`` obliga a cumplir todas.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import StrEnum

from depsentinel.domain.errors import InvalidLicenseExpression

_TOKEN_RE = re.compile(r"\s*(\(|\)|[A-Za-z0-9.\-:+]+)")
_ID_RE = re.compile(r"^[A-Za-z0-9.\-:]+\+?$")
_MAX_EXPRESSION = 512


@dataclass(frozen=True, slots=True)
class License:
    id: str
    or_later: bool = False

    def render(self) -> str:
        return f"{self.id}+" if self.or_later else self.id


@dataclass(frozen=True, slots=True)
class WithException:
    license: License
    exception: str

    def render(self) -> str:
        return f"{self.license.render()} WITH {self.exception}"


@dataclass(frozen=True, slots=True)
class AndExpr:
    terms: tuple[Expression, ...]

    def render(self) -> str:
        # Los paréntesis se conservan para que analizar lo renderizado devuelva exactamente el mismo árbol.
        return " AND ".join(_wrap(t, (AndExpr, OrExpr)) for t in self.terms)


@dataclass(frozen=True, slots=True)
class OrExpr:
    terms: tuple[Expression, ...]

    def render(self) -> str:
        return " OR ".join(_wrap(t, (OrExpr,)) for t in self.terms)


Expression = License | WithException | AndExpr | OrExpr


def _wrap(term: Expression, needs_parens: tuple[type, ...]) -> str:
    text = term.render()
    return f"({text})" if isinstance(term, needs_parens) else text


def _tokenize(text: str) -> list[str]:
    tokens: list[str] = []
    pos = 0
    stripped = text.rstrip()
    while pos < len(stripped):
        match = _TOKEN_RE.match(stripped, pos)
        if not match:
            raise InvalidLicenseExpression(f"carácter inesperado en la posición {pos}: {text!r}")
        tokens.append(match.group(1))
        pos = match.end()
    return tokens


class _Parser:
    def __init__(self, tokens: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self) -> str | None:
        return self.tokens[self.pos] if self.pos < len(self.tokens) else None

    def take(self) -> str:
        token = self.peek()
        if token is None:
            raise InvalidLicenseExpression("expresión incompleta")
        self.pos += 1
        return token

    def keyword(self, word: str) -> bool:
        token = self.peek()
        if token is not None and token.upper() == word:
            self.pos += 1
            return True
        return False

    def expr(self) -> Expression:
        terms = [self.and_expr()]
        while self.keyword("OR"):
            terms.append(self.and_expr())
        return terms[0] if len(terms) == 1 else OrExpr(tuple(terms))

    def and_expr(self) -> Expression:
        terms = [self.with_expr()]
        while self.keyword("AND"):
            terms.append(self.with_expr())
        return terms[0] if len(terms) == 1 else AndExpr(tuple(terms))

    def with_expr(self) -> Expression:
        primary = self.primary()
        if self.keyword("WITH"):
            if not isinstance(primary, License):
                raise InvalidLicenseExpression("WITH solo puede aplicarse a una licencia simple")
            exception = self.take()
            if not _ID_RE.match(exception) or exception.endswith("+") or exception.upper() in _KEYWORDS:
                raise InvalidLicenseExpression(f"excepción no válida: {exception!r}")
            return WithException(primary, exception)
        return primary

    def primary(self) -> Expression:
        tok = self.take()
        if tok == "(":
            inner = self.expr()
            if self.take() != ")":
                raise InvalidLicenseExpression("falta ')'")
            return inner
        if tok == ")" or tok.upper() in _KEYWORDS or not _ID_RE.match(tok):
            raise InvalidLicenseExpression(f"se esperaba un identificador de licencia y llegó {tok!r}")
        return License(tok.removesuffix("+"), tok.endswith("+"))


_KEYWORDS = frozenset({"AND", "OR", "WITH"})


def parse(text: str) -> Expression:
    """Analiza una expresión SPDX. Lanza ``InvalidLicenseExpression`` si no es válida."""
    if not text or not text.strip():
        raise InvalidLicenseExpression("expresión vacía")
    if len(text) > _MAX_EXPRESSION:
        raise InvalidLicenseExpression("expresión demasiado larga")
    parser = _Parser(_tokenize(text))
    result = parser.expr()
    if parser.peek() is not None:
        raise InvalidLicenseExpression(f"sobra texto a partir de {parser.peek()!r}")
    return result


# --------------------------------------------------------------------------- normalización

# Identificadores obsoletos de SPDX y nombres libres frecuentes en los metadatos de los registros.
_ALIASES = {
    "GPL-2.0": "GPL-2.0-only",
    "GPL-2.0+": "GPL-2.0-or-later",
    "GPL-3.0": "GPL-3.0-only",
    "GPL-3.0+": "GPL-3.0-or-later",
    "LGPL-2.0": "LGPL-2.0-only",
    "LGPL-2.1": "LGPL-2.1-only",
    "LGPL-2.1+": "LGPL-2.1-or-later",
    "LGPL-3.0": "LGPL-3.0-only",
    "LGPL-3.0+": "LGPL-3.0-or-later",
    "AGPL-3.0": "AGPL-3.0-only",
    "AGPL-3.0+": "AGPL-3.0-or-later",
    "MIT LICENSE": "MIT",
    "THE MIT LICENSE": "MIT",
    "APACHE 2.0": "Apache-2.0",
    "APACHE-2": "Apache-2.0",
    "APACHE 2": "Apache-2.0",
    "APACHE LICENSE 2.0": "Apache-2.0",
    "APACHE LICENSE, VERSION 2.0": "Apache-2.0",
    "APACHE SOFTWARE LICENSE": "Apache-2.0",
    "BSD-3": "BSD-3-Clause",
    "BSD 3-CLAUSE": "BSD-3-Clause",
    "NEW BSD": "BSD-3-Clause",
    "BSD-2": "BSD-2-Clause",
    "SIMPLIFIED BSD": "BSD-2-Clause",
    "ISC LICENSE": "ISC",
    "MOZILLA PUBLIC LICENSE 2.0": "MPL-2.0",
    "PYTHON SOFTWARE FOUNDATION LICENSE": "PSF-2.0",
    "PSFL": "PSF-2.0",
    "UNLICENSE": "Unlicense",
    "PUBLIC DOMAIN": "Unlicense",
}

# Grafía canónica de los identificadores más comunes (la comparación es insensible a mayúsculas).
_CANONICAL = {
    lic.upper(): lic
    for lic in (
        "0BSD",
        "AFL-3.0",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "Apache-1.1",
        "Apache-2.0",
        "Artistic-2.0",
        "BlueOak-1.0.0",
        "BSD-1-Clause",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "BSL-1.0",
        "CC-BY-3.0",
        "CC-BY-4.0",
        "CC-BY-NC-4.0",
        "CC-BY-SA-4.0",
        "CC0-1.0",
        "CDDL-1.0",
        "CDDL-1.1",
        "EPL-1.0",
        "EPL-2.0",
        "EUPL-1.2",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "HPND",
        "ISC",
        "LGPL-2.0-only",
        "LGPL-2.0-or-later",
        "LGPL-2.1-only",
        "LGPL-2.1-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "MIT",
        "MIT-0",
        "MPL-1.1",
        "MPL-2.0",
        "MS-PL",
        "NCSA",
        "OFL-1.1",
        "OpenSSL",
        "PostgreSQL",
        "PSF-2.0",
        "Python-2.0",
        "SSPL-1.0",
        "Unicode-3.0",
        "Unicode-DFS-2016",
        "Unlicense",
        "UPL-1.0",
        "W3C",
        "WTFPL",
        "X11",
        "Zlib",
        "ZPL-2.1",
        "BUSL-1.1",
        "Elastic-2.0",
    )
}

_UNKNOWN_MARKERS = frozenset({"", "NOASSERTION", "NONE", "UNKNOWN", "NON-STANDARD", "OTHER", "SEE LICENSE IN LICENSE"})


def canonical_id(identifier: str) -> str:
    key = identifier.strip().upper()
    return _CANONICAL.get(key, identifier.strip())


def normalize_listed(identifier: str) -> str:
    """Forma de una entrada de ``allow``/``deny`` de una política: la misma normalización que recibe la licencia de
    cada paquete antes de evaluarla (``GPL-3.0`` -> ``GPL-3.0-only``, ``Apache 2.0`` -> ``Apache-2.0``).

    Si solo se canonizaran las mayúsculas, ``deny: [GPL-3.0]`` no encajaría nunca: el paquete ``GPL-3.0`` se evalúa
    como ``GPL-3.0-only``. Lo que no es una expresión SPDX válida se conserva tal cual."""
    return normalize(identifier) or canonical_id(identifier)


def normalize(raw: str | None) -> str | None:
    """Convierte lo que publica un registro en una expresión SPDX canónica, o ``None`` si es desconocida."""
    if raw is None:
        return None
    text = " ".join(raw.split())
    if text.upper() in _UNKNOWN_MARKERS:
        return None
    alias = _ALIASES.get(text.upper())
    if alias:
        return alias
    try:
        expression = parse(text)
    except InvalidLicenseExpression:
        return None
    return _canonicalize(expression).render()


def _canonical_license(lic: License) -> License:
    alias = _ALIASES.get(lic.render().upper())
    if alias:
        return License(alias)
    return License(canonical_id(lic.id), lic.or_later)


def _canonicalize(expression: Expression) -> Expression:
    if isinstance(expression, License):
        return _canonical_license(expression)
    if isinstance(expression, WithException):
        return WithException(_canonical_license(expression.license), expression.exception)
    if isinstance(expression, AndExpr):
        return AndExpr(tuple(_canonicalize(t) for t in expression.terms))
    return OrExpr(tuple(_canonicalize(t) for t in expression.terms))


# --------------------------------------------------------------------------- evaluación


class LicenseStatus(StrEnum):
    ALLOWED = "allowed"
    UNKNOWN = "unknown"
    NOT_ALLOWED = "not_allowed"
    DENIED = "denied"

    @property
    def badness(self) -> int:
        return {
            LicenseStatus.ALLOWED: 0,
            LicenseStatus.UNKNOWN: 1,
            LicenseStatus.NOT_ALLOWED: 2,
            LicenseStatus.DENIED: 3,
        }[self]


@dataclass(frozen=True, slots=True)
class LicenseEvaluation:
    status: LicenseStatus
    offending: tuple[str, ...] = ()


def evaluate(expression: str | None, *, allow: frozenset[str], deny: frozenset[str]) -> LicenseEvaluation:
    """Evalúa una licencia contra listas permitidas/denegadas (sin distinguir mayúsculas).

    Con ``allow`` vacío todo lo no denegado se permite. ``LicenseRef-*`` (licencias propias del paquete) es
    desconocida salvo que se permita explícitamente.
    """
    if expression is None:
        return LicenseEvaluation(LicenseStatus.UNKNOWN)
    try:
        tree = parse(expression)
    except InvalidLicenseExpression:
        return LicenseEvaluation(LicenseStatus.UNKNOWN, (expression,))
    allow_keys = frozenset(a.upper() for a in allow)
    deny_keys = frozenset(d.upper() for d in deny)
    return _evaluate(_canonicalize(tree), allow_keys, deny_keys)


def _leaf(identifier: str, allow: frozenset[str], deny: frozenset[str]) -> LicenseEvaluation:
    key = identifier.upper()
    if key in deny:
        return LicenseEvaluation(LicenseStatus.DENIED, (identifier,))
    if key in allow:
        return LicenseEvaluation(LicenseStatus.ALLOWED)
    if key.startswith(("LICENSEREF-", "DOCUMENTREF-")):
        return LicenseEvaluation(LicenseStatus.UNKNOWN, (identifier,))
    if not allow:
        return LicenseEvaluation(LicenseStatus.ALLOWED)
    return LicenseEvaluation(LicenseStatus.NOT_ALLOWED, (identifier,))


def _evaluate(tree: Expression, allow: frozenset[str], deny: frozenset[str]) -> LicenseEvaluation:
    if isinstance(tree, License):
        return _leaf(tree.render(), allow, deny)
    if isinstance(tree, WithException):
        # La combinación completa puede estar listada ("GPL-2.0-only WITH Classpath-exception-2.0").
        full = tree.render().upper()
        if full in deny:
            return LicenseEvaluation(LicenseStatus.DENIED, (tree.render(),))
        if full in allow:
            return LicenseEvaluation(LicenseStatus.ALLOWED)
        return _evaluate(tree.license, allow, deny)
    results = [_evaluate(term, allow, deny) for term in tree.terms]
    if isinstance(tree, OrExpr):
        best = min(results, key=lambda r: r.status.badness)
        return best
    worst = max(results, key=lambda r: r.status.badness)
    offending = tuple(dict.fromkeys(o for r in results if r.status is not LicenseStatus.ALLOWED for o in r.offending))
    return LicenseEvaluation(worst.status, offending)
