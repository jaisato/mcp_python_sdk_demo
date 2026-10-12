"""Veredicto y puntuación de riesgo de una auditoría."""

from __future__ import annotations

import math
from collections.abc import Iterable

from depsentinel.domain.model import Action, Finding, FindingKind, RiskScore, Verdict
from depsentinel.domain.severity import Severity

# Peso de cada hallazgo no exonerado. La suma se satura con 1 - e^(-x/60): pocas vulnerabilidades graves
# disparan el riesgo y cientos de avisos menores no lo llevan por encima de un crítico real.
_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 40.0,
    Severity.HIGH: 20.0,
    Severity.MEDIUM: 8.0,
    Severity.LOW: 3.0,
    Severity.NONE: 1.0,
    Severity.UNKNOWN: 8.0,
}
_KIND_WEIGHT = {
    FindingKind.LICENSE_DENIED: 15.0,
    FindingKind.LICENSE_NOT_ALLOWED: 5.0,
    FindingKind.LICENSE_UNKNOWN: 1.0,
    FindingKind.UNPINNED: 2.0,
    FindingKind.MISSING_LOCKFILE: 4.0,
}
_SATURATION = 60.0
_GRADES = ((10, "A"), (30, "B"), (50, "C"), (75, "D"))


def risk_score(findings: Iterable[Finding]) -> RiskScore:
    raw = 0.0
    for finding in findings:
        if finding.waived or finding.action is Action.IGNORE:
            continue
        if finding.kind is FindingKind.VULNERABILITY:
            raw += _SEVERITY_WEIGHT[finding.severity]
        else:
            raw += _KIND_WEIGHT[finding.kind]
    score = min(100, round(100 * (1 - math.exp(-raw / _SATURATION))))
    grade = next((g for limit, g in _GRADES if score < limit), "F")
    return RiskScore(score=score, grade=grade)


def decide_verdict(findings: Iterable[Finding], *, degraded: bool = False, analyzed: bool = True) -> Verdict:
    """``fail`` si algún hallazgo bloquea; ``warn`` si avisa, si faltan datos o si no había nada que auditar.

    Una auditoría parcial (``degraded``) o vacía nunca devuelve ``pass``: un falso verde es peor que un aviso.
    """
    worst = max((f.action.rank for f in findings), default=Action.IGNORE.rank)
    if worst >= Action.FAIL.rank:
        return Verdict.FAIL
    if worst >= Action.WARN.rank or degraded or not analyzed:
        return Verdict.WARN
    return Verdict.PASS
