"""SBOM CycloneDX 1.6 (JSON) con componentes, licencias y vulnerabilidades (VEX básico)."""

from __future__ import annotations

import uuid
from typing import Any

from depsentinel.domain.model import Audit, PackageAssessment, Vulnerability
from depsentinel.domain.severity import Severity

_NAMESPACE = uuid.UUID("6f0d7a5e-1d7b-4c43-9a37-2f1f8a9b0c11")
_RATING = {
    Severity.CRITICAL: "critical",
    Severity.HIGH: "high",
    Severity.MEDIUM: "medium",
    Severity.LOW: "low",
    Severity.NONE: "none",
    Severity.UNKNOWN: "unknown",
}


def _component(assessment: PackageAssessment) -> dict[str, Any]:
    package = assessment.package
    component: dict[str, Any] = {
        "type": "library",
        "bom-ref": package.purl,
        "name": package.name,
        "version": package.version,
        "purl": package.purl,
        "scope": "optional" if assessment.dev else "required",
    }
    if assessment.license:
        component["licenses"] = [{"expression": assessment.license}]
    return component


def _rating(vuln: Vulnerability) -> dict[str, Any]:
    rating: dict[str, Any] = {"severity": _RATING[vuln.severity]}
    if vuln.cvss_score is not None:
        rating["score"] = vuln.cvss_score
    if vuln.cvss_vector:
        rating["vector"] = vuln.cvss_vector
        rating["method"] = (
            "CVSSv31"
            if vuln.cvss_vector.startswith("CVSS:3.1")
            else ("CVSSv3" if vuln.cvss_vector.startswith("CVSS:3") else "CVSSv4")
        )
    return rating


def build_cyclonedx(audit: Audit, *, product_version: str) -> dict[str, Any]:
    components = [_component(a) for a in audit.packages]
    affected: dict[str, tuple[Vulnerability, list[str]]] = {}
    for assessment in audit.packages:
        for vuln in assessment.vulnerabilities:
            entry = affected.setdefault(vuln.id, (vuln, []))
            entry[1].append(assessment.package.purl)
    vulnerabilities = []
    for vuln_id in sorted(affected):
        vuln, refs = affected[vuln_id]
        item: dict[str, Any] = {
            "bom-ref": f"vuln:{vuln.id}",
            "id": vuln.id,
            "source": {"name": "OSV", "url": vuln.url},
            "ratings": [_rating(vuln)],
            "description": vuln.summary,
            "affects": [{"ref": ref} for ref in sorted(set(refs))],
        }
        if vuln.aliases:
            item["references"] = [{"id": alias, "source": {"name": "OSV alias"}} for alias in vuln.aliases]
        if vuln.cwe_ids:
            # isascii(): los CWE vienen de OSV y "CWE-²" pasaba isdigit() pero int() lanzaba ValueError.
            cwes = [
                int(c[4:]) for c in vuln.cwe_ids if c.upper().startswith("CWE-") and c[4:].isascii() and c[4:].isdigit()
            ]
            if cwes:
                item["cwes"] = cwes
        if vuln.fixed_versions:
            item["recommendation"] = f"Actualizar a una versión corregida: {', '.join(vuln.fixed_versions)}"
        if vuln.published:
            item["published"] = vuln.published.isoformat()
        vulnerabilities.append(item)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(_NAMESPACE, audit.id)}",
        "version": 1,
        "metadata": {
            "timestamp": audit.created_at.isoformat(),
            "tools": {
                "components": [
                    {"type": "application", "name": "depsentinel", "version": product_version, "group": "jaisato"}
                ]
            },
            "component": {
                "type": "application",
                "bom-ref": "root",
                "name": audit.target.name,
                **({"version": audit.target.commit_sha or audit.target.ref} if audit.target.ref else {}),
            },
            "properties": [
                {"name": "depsentinel:audit_id", "value": audit.id},
                {"name": "depsentinel:verdict", "value": audit.verdict.value},
                {"name": "depsentinel:policy", "value": audit.policy_name},
            ],
        },
        "components": components,
        "dependencies": [{"ref": "root", "dependsOn": [c["bom-ref"] for c in components if c["scope"] == "required"]}],
        "vulnerabilities": vulnerabilities,
    }
