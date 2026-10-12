"""Watchlist: repositorios vigilados, canales de notificación y alertas."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from urllib.parse import urlsplit

from depsentinel.domain.errors import InvalidSchedule
from depsentinel.domain.model import Finding, RepositorySlug, RiskScore, Verdict

SLACK_WEBHOOK_PREFIX = "https://hooks.slack.com/"
_MAX_URL = 2048


class ChannelKind(StrEnum):
    WEBHOOK = "webhook"
    SLACK = "slack"


@dataclass(frozen=True, slots=True)
class Channel:
    """Destino de una alerta. La comprobación de SSRF (DNS, IP privadas) la hace el adaptador al validar."""

    kind: ChannelKind
    url: str

    def __post_init__(self) -> None:
        parts = urlsplit(self.url)
        if len(self.url) > _MAX_URL or parts.scheme not in ("http", "https") or not parts.hostname:
            raise InvalidSchedule("la URL del canal debe ser http(s) con un host")
        if parts.username or parts.password:
            raise InvalidSchedule("la URL del canal no puede llevar credenciales")
        if self.kind is ChannelKind.SLACK and not self.url.startswith(SLACK_WEBHOOK_PREFIX):
            raise InvalidSchedule(f"un canal de Slack debe ser un incoming webhook ({SLACK_WEBHOOK_PREFIX}...)")

    @property
    def redacted(self) -> str:
        """URL sin ruta ni query: los webhooks llevan el secreto en la ruta y no deben salir en logs ni APIs."""
        parts = urlsplit(self.url)
        port = f":{parts.port}" if parts.port else ""
        return f"{parts.scheme}://{parts.hostname}{port}/…"


@dataclass(frozen=True, slots=True)
class Watch:
    id: str
    repository: RepositorySlug
    ref: str | None
    policy_name: str
    cron: str
    timezone: str
    channels: tuple[Channel, ...]
    created_at: datetime
    created_by: str
    enabled: bool = True
    next_run_at: datetime | None = None
    last_run_at: datetime | None = None
    last_audit_id: str | None = None
    last_verdict: Verdict | None = None
    last_error: str | None = None


@dataclass(frozen=True, slots=True)
class Alert:
    watch_id: str
    repository: str
    ref: str | None
    audit_id: str
    verdict: Verdict
    previous_verdict: Verdict | None
    risk: RiskScore
    new_findings: tuple[Finding, ...]
    resolved_count: int
    created_at: datetime
    report_url: str | None = None

    @property
    def title(self) -> str:
        target = f"{self.repository}@{self.ref}" if self.ref else self.repository
        if self.previous_verdict is None:
            return f"DepSentinel: primera auditoría de {target} con veredicto {self.verdict.value.upper()}"
        return (
            f"DepSentinel: {target} ha empeorado ({self.previous_verdict.value.upper()} → {self.verdict.value.upper()})"
        )

    def summary(self, limit: int = 10) -> str:
        lines = [
            self.title,
            f"Riesgo {self.risk.score}/100 ({self.risk.grade}). Hallazgos nuevos: {len(self.new_findings)}.",
        ]
        lines.extend(f"- [{f.action.value.upper()}] {f.title}" for f in self.new_findings[:limit])
        if len(self.new_findings) > limit:
            lines.append(f"... y {len(self.new_findings) - limit} más.")
        if self.report_url:
            lines.append(f"Informe: {self.report_url}")
        return "\n".join(lines)
