"""Severidad de vulnerabilidades y cálculo de la puntuación base CVSS v3.x.

OSV publica la severidad como vector CVSS (``CVSS:3.1/AV:N/...``) y, en los avisos de GitHub, también como
etiqueta (``database_specific.severity``). La puntuación base v3.x se calcula aquí con la fórmula oficial de
FIRST; los vectores CVSS v4 se resuelven con la etiqueta porque su cálculo depende de tablas de macrovectores.
"""

from __future__ import annotations

import math
from enum import StrEnum

from depsentinel.domain.errors import InvalidCvssVector


class Severity(StrEnum):
    UNKNOWN = "unknown"
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return _RANK[self]

    @classmethod
    def parse(cls, value: str | None) -> Severity:
        """Interpreta etiquetas de distintas fuentes (``MODERATE`` de GitHub equivale a ``medium``)."""
        if not value:
            return cls.UNKNOWN
        key = value.strip().lower()
        return _ALIASES.get(key, cls.UNKNOWN)

    @classmethod
    def from_score(cls, score: float) -> Severity:
        """Rangos cualitativos de CVSS v3.x (sección 5 de la especificación)."""
        if score < 0 or score > 10 or math.isnan(score):
            raise InvalidCvssVector(f"puntuación fuera de rango: {score}")
        if score == 0:
            return cls.NONE
        if score < 4.0:
            return cls.LOW
        if score < 7.0:
            return cls.MEDIUM
        if score < 9.0:
            return cls.HIGH
        return cls.CRITICAL

    def at_least(self, other: Severity) -> bool:
        return self.rank >= other.rank


_RANK = {
    Severity.UNKNOWN: -1,
    Severity.NONE: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}

_ALIASES = {
    "unknown": Severity.UNKNOWN,
    "none": Severity.NONE,
    "info": Severity.NONE,
    "informational": Severity.NONE,
    "low": Severity.LOW,
    "medium": Severity.MEDIUM,
    "moderate": Severity.MEDIUM,
    "high": Severity.HIGH,
    "important": Severity.HIGH,
    "critical": Severity.CRITICAL,
}

# Pesos de las métricas base de CVSS v3.x (tabla 15 de la especificación v3.1).
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}
_REQUIRED = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")


def _roundup(value: float) -> float:
    """``Roundup`` de CVSS v3.1 (apéndice A): evita errores de coma flotante del ``ceil`` ingenuo."""
    int_input = round(value * 100_000)
    if int_input % 10_000 == 0:
        return int_input / 100_000
    return (math.floor(int_input / 10_000) + 1) / 10.0


def parse_cvss3_vector(vector: str) -> dict[str, str]:
    """Separa un vector ``CVSS:3.x/AV:N/...`` en métricas. Rechaza métricas base duplicadas o ausentes."""
    parts = vector.strip().split("/")
    if not parts or parts[0] not in ("CVSS:3.0", "CVSS:3.1"):
        raise InvalidCvssVector(f"no es un vector CVSS v3.x: {vector!r}")
    metrics: dict[str, str] = {}
    for part in parts[1:]:
        key, sep, value = part.partition(":")
        if not sep or not key or not value:
            raise InvalidCvssVector(f"métrica mal formada: {part!r}")
        if key in metrics:
            raise InvalidCvssVector(f"métrica duplicada: {key}")
        metrics[key] = value
    missing = [key for key in _REQUIRED if key not in metrics]
    if missing:
        raise InvalidCvssVector(f"faltan métricas base: {', '.join(missing)}")
    return metrics


def cvss3_base_score(vector: str) -> float:
    """Puntuación base CVSS v3.0/v3.1 (las métricas temporales y de entorno se ignoran)."""
    metrics = parse_cvss3_vector(vector)
    try:
        scope_changed = {"U": False, "C": True}[metrics["S"]]
        av = _AV[metrics["AV"]]
        ac = _AC[metrics["AC"]]
        pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
        ui = _UI[metrics["UI"]]
        c, i, a = (_CIA[metrics[key]] for key in ("C", "I", "A"))
    except KeyError as exc:
        raise InvalidCvssVector(f"valor de métrica no válido en {vector!r}") from exc

    iss = 1 - (1 - c) * (1 - i) * (1 - a)
    impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if scope_changed else 6.42 * iss
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope_changed:
        return _roundup(min(1.08 * (impact + exploitability), 10))
    return _roundup(min(impact + exploitability, 10))
