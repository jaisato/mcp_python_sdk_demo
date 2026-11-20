"""Contratos de entrada/salida (Pydantic) compartidos por MCP y REST.

Los mismos modelos generan el ``input_schema``/``output_schema`` de las herramientas MCP y el OpenAPI de la API,
así que ambos transportes validan exactamente igual.
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

REPOSITORY_PATTERN = r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?/[A-Za-z0-9._-]{1,100}$"
UUID_PATTERN = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
VULN_ID_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9._:-]{1,99}$"
POLICY_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$"

EcosystemName = Literal["pypi", "npm", "go"]
VerdictName = Literal["pass", "warn", "fail"]


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Output(BaseModel):
    model_config = ConfigDict(extra="forbid")


# --------------------------------------------------------------------------- entradas


def _repository() -> Any:
    return Field(
        pattern=REPOSITORY_PATTERN,
        description="Repositorio de GitHub en formato 'owner/repo'.",
        examples=["pallets/flask"],
    )


def _policy() -> Any:
    return Field(default="default", pattern=POLICY_PATTERN, description="Política a aplicar ('default', 'strict'...).")


class AuditRepositoryInput(Input):
    repository: str = _repository()
    ref: str | None = Field(
        default=None, max_length=255, description="Rama, tag o SHA. Si se omite, la rama por defecto."
    )
    policy: str = _policy()
    include_dev: bool | None = Field(
        default=None, description="Incluir dependencias de desarrollo. Si se omite, decide la política."
    )


class AuditManifestInput(Input):
    filename: str = Field(
        min_length=1,
        max_length=200,
        description="Nombre del fichero: requirements.txt, pyproject.toml, uv.lock, poetry.lock, package.json, "
        "package-lock.json o go.mod.",
        examples=["requirements.txt"],
    )
    content: str = Field(min_length=1, max_length=2_000_000, description="Contenido completo del manifiesto.")
    policy: str = _policy()
    include_dev: bool | None = None


class CheckPackageInput(Input):
    ecosystem: EcosystemName = Field(description="Ecosistema del paquete.")
    name: str = Field(min_length=1, max_length=214, examples=["requests"])
    version: str = Field(min_length=1, max_length=128, examples=["2.19.0"])
    policy: str = _policy()


class AuditIdInput(Input):
    audit_id: str = Field(pattern=UUID_PATTERN, description="Identificador de la auditoría.")


class ListAuditsInput(Input):
    repository: str | None = Field(default=None, max_length=300, description="Filtra por objetivo (owner/repo).")
    verdict: VerdictName | None = None
    limit: int = Field(default=20, ge=1, le=100)
    # Con zona horaria: una fecha "naive" no se puede comparar con created_at y no se sabe de qué zona es.
    before: AwareDatetime | None = Field(
        default=None, description="Paginación: auditorías anteriores a esta fecha (con zona horaria)."
    )


class CompareAuditsInput(Input):
    base_audit_id: str = Field(pattern=UUID_PATTERN, description="Auditoría de referencia (antes).")
    head_audit_id: str = Field(pattern=UUID_PATTERN, description="Auditoría a comparar (después).")


class CompareRefsInput(Input):
    repository: str = _repository()
    base_ref: str = Field(min_length=1, max_length=255, description="Ref base (p. ej. main).")
    head_ref: str = Field(min_length=1, max_length=255, description="Ref a revisar (p. ej. la rama del PR).")
    policy: str = _policy()


class ExplainVulnerabilityInput(Input):
    vulnerability_id: str = Field(
        pattern=VULN_ID_PATTERN, description="CVE, GHSA, PYSEC, GO...", examples=["CVE-2019-10906"]
    )


class EmptyInput(Input):
    pass


class ChannelInput(Input):
    type: Literal["webhook", "slack"] = Field(description="webhook (POST firmado HMAC) o slack (incoming webhook).")
    url: str = Field(min_length=8, max_length=2048, description="URL https de destino.")


class WatchRepositoryInput(Input):
    repository: str = _repository()
    ref: str | None = Field(default=None, max_length=255)
    policy: str = _policy()
    cron: str = Field(default="0 6 * * *", max_length=120, description="Expresión cron de 5 campos.")
    timezone: str = Field(default="UTC", max_length=64, description="Zona horaria IANA (p. ej. Europe/Madrid).")
    channels: list[ChannelInput] = Field(default_factory=list, max_length=5)


class WatchIdInput(Input):
    watch_id: str = Field(pattern=UUID_PATTERN)


class WatchPatchInput(Input):
    enabled: bool


class ApiKeyCreateInput(Input):
    name: str = Field(min_length=1, max_length=100)
    scopes: list[str] = Field(min_length=1, max_length=5, examples=[["audits:read", "audits:write"]])
    expires_at: AwareDatetime | None = Field(
        default=None,
        description="Caducidad con zona horaria (p. ej. 2027-01-01T00:00:00Z).",
        examples=["2027-01-01T00:00:00Z"],
    )


# --------------------------------------------------------------------------- salidas


class PackageOut(Output):
    ecosystem: str
    name: str
    version: str
    purl: str


class FindingOut(Output):
    kind: str
    action: str
    severity: str
    title: str
    detail: str
    package: PackageOut | None
    subject: str | None
    manifest: str | None
    vulnerability_id: str | None
    fixed_versions: list[str]
    waived: bool
    waived_reason: str | None


class CountsOut(Output):
    critical: int
    high: int
    medium: int
    low: int
    unknown: int
    total: int


class RiskOut(Output):
    score: int = Field(ge=0, le=100)
    grade: str


class TargetOut(Output):
    kind: str
    name: str
    ref: str | None
    commit_sha: str | None


class AuditSummaryOut(Output):
    id: str
    target: TargetOut
    policy: str
    created_at: datetime
    status: str
    verdict: str
    risk: RiskOut
    vulnerabilities: CountsOut
    package_count: int


class ManifestOut(Output):
    path: str
    ecosystem: str
    kind: str
    dependency_count: int


class VulnerabilityOut(Output):
    id: str
    summary: str
    details: str
    aliases: list[str]
    severity: str
    cvss_score: float | None
    cvss_vector: str | None
    fixed_versions: list[str]
    references: list[str]
    cwe_ids: list[str]
    published: datetime | None
    modified: datetime | None
    url: str


class AssessmentOut(Output):
    package: PackageOut
    license: str | None
    direct: bool
    dev: bool
    manifests: list[str]
    vulnerabilities: list[VulnerabilityOut]


class AuditOut(AuditSummaryOut):
    include_dev: bool
    duration_ms: int
    manifests: list[ManifestOut]
    warnings: list[str]
    findings: list[FindingOut]
    findings_total: int
    findings_truncated: bool
    report_uri: str = Field(description="Recurso MCP con el informe completo en Markdown.")
    packages: list[AssessmentOut] | None = Field(default=None, description="Solo en la API REST.")


class AuditListOut(Output):
    items: list[AuditSummaryOut]
    next_before: datetime | None = Field(description="Valor de 'before' para pedir la página siguiente.")


class ChangeOut(Output):
    package: str
    before: str | None
    after: str | None


class DiffOut(Output):
    base_audit_id: str | None
    head_audit_id: str
    base_verdict: str | None
    head_verdict: str
    worsened: bool
    improved: bool
    new_findings: list[FindingOut]
    resolved_findings: list[FindingOut]
    added: list[ChangeOut]
    removed: list[ChangeOut]
    updated: list[ChangeOut]
    license_changes: list[ChangeOut]


class CompareRefsOut(Output):
    base: AuditSummaryOut
    head: AuditSummaryOut
    diff: DiffOut


class PackageReportOut(Output):
    package: PackageOut
    license: str | None
    verdict: str
    policy: str
    vulnerabilities: list[VulnerabilityOut]
    findings: list[FindingOut]
    warnings: list[str]


class PolicySummaryOut(Output):
    name: str
    description: str
    builtin: bool
    updated_at: datetime | None


class PolicyOut(PolicySummaryOut):
    definition: dict[str, Any]


class PolicyListOut(Output):
    items: list[PolicySummaryOut]


class ChannelOut(Output):
    type: str
    destination: str = Field(description="Destino sin ruta ni secretos.")


class WatchOut(Output):
    id: str
    repository: str
    ref: str | None
    policy: str
    cron: str
    timezone: str
    enabled: bool
    channels: list[ChannelOut]
    created_at: datetime
    created_by: str
    next_run_at: datetime | None
    last_run_at: datetime | None
    last_audit_id: str | None
    last_verdict: str | None
    last_error: str | None


class WatchListOut(Output):
    items: list[WatchOut]


class UnwatchOut(Output):
    watch_id: str
    deleted: bool


class DeliveryOut(Output):
    id: str
    audit_id: str
    channel: str
    status: str
    error: str | None
    created_at: datetime


class WatchRunOut(Output):
    watch: WatchOut
    audit: AuditSummaryOut | None
    alerted: bool
    worsened: bool
    new_findings: int
    deliveries: list[DeliveryOut]
    error: str | None


class ApiKeyOut(Output):
    id: str
    name: str
    prefix: str
    scopes: list[str]
    created_at: datetime
    created_by: str
    expires_at: datetime | None
    revoked_at: datetime | None
    last_used_at: datetime | None


class ApiKeyCreatedOut(ApiKeyOut):
    token: str = Field(description="Secreto de la API key. Solo se muestra ahora: guárdalo.")
