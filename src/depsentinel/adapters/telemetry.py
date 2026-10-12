"""Métricas Prometheus (puerto ``Telemetry``) sobre los contadores definidos en ``observability``."""

from __future__ import annotations

from depsentinel.observability import (
    ALERT_DELIVERIES,
    AUDIT_DURATION,
    AUDIT_PACKAGES,
    AUDITS,
    WATCH_RUNS,
)


class PrometheusTelemetry:
    def audit_finished(self, *, verdict: str, status: str, duration_seconds: float, packages: int) -> None:
        AUDITS.labels(verdict=verdict, status=status).inc()
        AUDIT_DURATION.observe(duration_seconds)
        AUDIT_PACKAGES.observe(packages)

    def watch_run(self, *, outcome: str) -> None:
        WATCH_RUNS.labels(outcome=outcome).inc()

    def alert_delivery(self, *, channel: str, outcome: str) -> None:
        ALERT_DELIVERIES.labels(channel=channel, outcome=outcome).inc()
