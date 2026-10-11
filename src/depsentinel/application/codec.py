"""Conversión del modelo de dominio a/desde estructuras JSON (persistencia JSONB, caché e informe JSON).

Es una pieza pura y versionada (``SCHEMA_VERSION``): los documentos guardados en Postgres deben poder leerse
aunque el modelo evolucione.
"""

from __future__ import annotations

from collections.abc import Mapping
from datetime import datetime
from typing import Any

from depsentinel.domain.diff import AuditDiff, LicenseChange, PackageChange
from depsentinel.domain.model import (
    Action,
    Audit,
    AuditStatus,
    AuditSummary,
    AuditTarget,
    Ecosystem,
    Finding,
    FindingKind,
    ManifestInfo,
    ManifestKind,
    PackageAssessment,
    PackageRef,
    RiskScore,
    SeverityCounts,
    TargetKind,
    Verdict,
    Vulnerability,
)
from depsentinel.domain.severity import Severity

SCHEMA_VERSION = 1
JSON = dict[str, Any]


def _dt(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _parse_dt(value: object) -> datetime | None:
    return datetime.fromisoformat(value) if isinstance(value, str) and value else None


def package_to_dict(package: PackageRef) -> JSON:
    return {
        "ecosystem": package.ecosystem.slug,
        "name": package.name,
        "version": package.version,
        "purl": package.purl,
    }


def package_from_dict(data: Mapping[str, Any]) -> PackageRef:
    return PackageRef(Ecosystem.parse(data["ecosystem"]), data["name"], data["version"])


def vulnerability_to_dict(vuln: Vulnerability) -> JSON:
    return {
        "id": vuln.id,
        "summary": vuln.summary,
        "details": vuln.details,
        "aliases": list(vuln.aliases),
        "severity": vuln.severity.value,
        "cvss_score": vuln.cvss_score,
        "cvss_vector": vuln.cvss_vector,
        "fixed_versions": list(vuln.fixed_versions),
        "references": list(vuln.references),
        "cwe_ids": list(vuln.cwe_ids),
        "published": _dt(vuln.published),
        "modified": _dt(vuln.modified),
        "url": vuln.url,
    }


def vulnerability_from_dict(data: Mapping[str, Any]) -> Vulnerability:
    return Vulnerability(
        id=data["id"],
        summary=data.get("summary", ""),
        details=data.get("details", ""),
        aliases=tuple(data.get("aliases", ())),
        severity=Severity(data.get("severity", Severity.UNKNOWN.value)),
        cvss_score=data.get("cvss_score"),
        cvss_vector=data.get("cvss_vector"),
        fixed_versions=tuple(data.get("fixed_versions", ())),
        references=tuple(data.get("references", ())),
        cwe_ids=tuple(data.get("cwe_ids", ())),
        published=_parse_dt(data.get("published")),
        modified=_parse_dt(data.get("modified")),
    )


def finding_to_dict(finding: Finding) -> JSON:
    return {
        "kind": finding.kind.value,
        "action": finding.action.value,
        "title": finding.title,
        "severity": finding.severity.value,
        "package": package_to_dict(finding.package) if finding.package else None,
        "manifest": finding.manifest,
        "vulnerability_id": finding.vulnerability_id,
        "detail": finding.detail,
        "fixed_versions": list(finding.fixed_versions),
        "waived_reason": finding.waived_reason,
        "subject": finding.subject,
        "key": finding.key,
    }


def finding_from_dict(data: Mapping[str, Any]) -> Finding:
    return Finding(
        kind=FindingKind(data["kind"]),
        action=Action(data["action"]),
        title=data["title"],
        severity=Severity(data.get("severity", Severity.NONE.value)),
        package=package_from_dict(data["package"]) if data.get("package") else None,
        manifest=data.get("manifest"),
        vulnerability_id=data.get("vulnerability_id"),
        detail=data.get("detail", ""),
        fixed_versions=tuple(data.get("fixed_versions", ())),
        waived_reason=data.get("waived_reason"),
        subject=data.get("subject"),
    )


def assessment_to_dict(assessment: PackageAssessment) -> JSON:
    return {
        "package": package_to_dict(assessment.package),
        "license": assessment.license,
        "direct": assessment.direct,
        "dev": assessment.dev,
        "manifests": list(assessment.manifests),
        "vulnerabilities": [vulnerability_to_dict(v) for v in assessment.vulnerabilities],
    }


def assessment_from_dict(data: Mapping[str, Any]) -> PackageAssessment:
    return PackageAssessment(
        package=package_from_dict(data["package"]),
        vulnerabilities=tuple(vulnerability_from_dict(v) for v in data.get("vulnerabilities", ())),
        license=data.get("license"),
        direct=data.get("direct", True),
        dev=data.get("dev", False),
        manifests=tuple(data.get("manifests", ())),
    )


def target_to_dict(target: AuditTarget) -> JSON:
    return {
        "kind": target.kind.value,
        "name": target.name,
        "ref": target.ref,
        "commit_sha": target.commit_sha,
    }


def target_from_dict(data: Mapping[str, Any]) -> AuditTarget:
    return AuditTarget(TargetKind(data["kind"]), data["name"], data.get("ref"), data.get("commit_sha"))


def counts_to_dict(counts: SeverityCounts) -> JSON:
    return {
        "critical": counts.critical,
        "high": counts.high,
        "medium": counts.medium,
        "low": counts.low,
        "unknown": counts.unknown,
        "total": counts.total,
    }


def summary_to_dict(summary: AuditSummary) -> JSON:
    return {
        "id": summary.id,
        "target": target_to_dict(summary.target),
        "policy": summary.policy_name,
        "created_at": _dt(summary.created_at),
        "status": summary.status.value,
        "verdict": summary.verdict.value,
        "risk": {"score": summary.risk.score, "grade": summary.risk.grade},
        "vulnerabilities": counts_to_dict(summary.counts),
        "package_count": summary.package_count,
    }


def audit_to_dict(audit: Audit) -> JSON:
    return {
        "schema_version": SCHEMA_VERSION,
        "id": audit.id,
        "target": target_to_dict(audit.target),
        "policy": audit.policy_name,
        "created_at": _dt(audit.created_at),
        "status": audit.status.value,
        "verdict": audit.verdict.value,
        "risk": {"score": audit.risk.score, "grade": audit.risk.grade},
        "include_dev": audit.include_dev,
        "duration_ms": audit.duration_ms,
        "vulnerabilities": counts_to_dict(audit.vulnerability_counts),
        "manifests": [
            {
                "path": m.path,
                "ecosystem": m.ecosystem.slug,
                "kind": m.kind.value,
                "dependency_count": m.dependency_count,
            }
            for m in audit.manifests
        ],
        "warnings": list(audit.warnings),
        "findings": [finding_to_dict(f) for f in audit.findings_by_priority()],
        "packages": [assessment_to_dict(p) for p in audit.packages],
    }


def audit_from_dict(data: Mapping[str, Any]) -> Audit:
    version = data.get("schema_version", SCHEMA_VERSION)
    if version != SCHEMA_VERSION:
        raise ValueError(f"versión de documento de auditoría no soportada: {version}")
    created = _parse_dt(data["created_at"])
    if created is None:
        raise ValueError("documento de auditoría sin created_at")
    return Audit(
        id=data["id"],
        target=target_from_dict(data["target"]),
        policy_name=data["policy"],
        created_at=created,
        status=AuditStatus(data["status"]),
        verdict=Verdict(data["verdict"]),
        risk=RiskScore(score=data["risk"]["score"], grade=data["risk"]["grade"]),
        manifests=tuple(
            ManifestInfo(m["path"], Ecosystem.parse(m["ecosystem"]), ManifestKind(m["kind"]), m["dependency_count"])
            for m in data.get("manifests", ())
        ),
        packages=tuple(assessment_from_dict(p) for p in data.get("packages", ())),
        findings=tuple(finding_from_dict(f) for f in data.get("findings", ())),
        warnings=tuple(data.get("warnings", ())),
        duration_ms=data.get("duration_ms", 0),
        include_dev=data.get("include_dev", False),
    )


def _change(change: PackageChange | LicenseChange) -> JSON:
    return {"package": change.coordinate, "before": change.before, "after": change.after}


def diff_to_dict(diff: AuditDiff) -> JSON:
    return {
        "base_audit_id": diff.base_id,
        "head_audit_id": diff.head_id,
        "base_verdict": diff.base_verdict.value if diff.base_verdict else None,
        "head_verdict": diff.head_verdict.value,
        "worsened": diff.worsened,
        "improved": diff.improved,
        "new_findings": [finding_to_dict(f) for f in diff.new_findings],
        "resolved_findings": [finding_to_dict(f) for f in diff.resolved_findings],
        "added": [_change(c) for c in diff.added],
        "removed": [_change(c) for c in diff.removed],
        "updated": [_change(c) for c in diff.updated],
        "license_changes": [_change(c) for c in diff.license_changes],
    }
