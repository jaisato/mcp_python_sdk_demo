"""Ejecución de vigilancias: re-auditar, comparar con la ejecución anterior y alertar solo si empeora.

El ``SchedulerService`` reserva las vigilancias vencidas con ``FOR UPDATE SKIP LOCKED`` (puerto
``WatchRepository.claim_due``) y un *lease*: varias réplicas del scheduler pueden convivir sin duplicar trabajo, y
si una muere a mitad, el lease caduca y otra réplica la retoma.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any

from depsentinel.application.errors import ApplicationError, UpstreamError
from depsentinel.application.ports import (
    Clock,
    Delivery,
    IdGenerator,
    Notifier,
    ScheduleCalculator,
    Telemetry,
    UnitOfWorkFactory,
)
from depsentinel.application.security import SYSTEM
from depsentinel.application.use_cases.audit import AuditService
from depsentinel.domain.diff import AuditDiff, compare
from depsentinel.domain.model import Audit
from depsentinel.domain.watch import Alert, Watch

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class WatchRun:
    watch: Watch
    audit: Audit | None
    diff: AuditDiff | None
    alerted: bool
    deliveries: tuple[Delivery, ...] = ()
    error: str | None = None


class WatchRunner:
    def __init__(
        self,
        *,
        uow: UnitOfWorkFactory,
        audits: AuditService,
        notifier: Notifier,
        schedule: ScheduleCalculator,
        clock: Clock,
        ids: IdGenerator,
        telemetry: Telemetry,
        public_base_url: str | None = None,
    ) -> None:
        self._uow = uow
        self._audits = audits
        self._notifier = notifier
        self._schedule = schedule
        self._clock = clock
        self._ids = ids
        self._telemetry = telemetry
        self._public_base_url = public_base_url.rstrip("/") if public_base_url else None

    def _next_run(self, watch: Watch, now: datetime) -> dict[str, Any]:
        """Próxima ejecución; ninguna, con el motivo en ``last_error``, si la expresión guardada no se puede planificar.

        Pasa cuando la biblioteca de cron deja de aceptar una expresión que aceptó al crearla. Lanzar aquí dejaba la
        ejecución sin registrar y, cada vez que caducaba el lease, se volvía a auditar y a avisar de lo mismo."""
        try:
            return {"next_run_at": self._schedule.next_after(watch.cron, watch.timezone, now)}
        except Exception as exc:
            logger.exception(
                "vigilancia %s sin próxima ejecución: no se puede planificar el cron %r (%s)",
                watch.id,
                watch.cron,
                watch.timezone,
            )
            error = f"no se puede planificar el cron {watch.cron!r} ({watch.timezone}): {exc}"
            return {"next_run_at": None, "last_error": error}

    async def run(self, watch: Watch) -> WatchRun:
        now = self._clock.now()
        previous: Audit | None = None
        if watch.last_audit_id:
            async with self._uow() as uow:
                previous = await uow.audits.get(watch.last_audit_id)
        try:
            audit = await self._audits.audit_repository(
                SYSTEM, watch.repository.full_name, watch.ref, watch.policy_name
            )
        except ApplicationError as exc:
            failed = await self._record(watch, (), now, last_error=exc.message)
            self._telemetry.watch_run(outcome="error")
            logger.warning("vigilancia %s fallida: %s", watch.id, exc.message)
            return WatchRun(failed, None, None, alerted=False, error=exc.message)

        diff = compare(previous, audit)
        deliveries = await self._notify(watch, audit, diff) if diff.worsened else ()
        updated = await self._record(
            watch, deliveries, now, last_audit_id=audit.id, last_verdict=audit.verdict, last_error=None
        )
        alerted = any(d.status == "sent" for d in deliveries)
        self._telemetry.watch_run(outcome="alerted" if alerted else "ok")
        return WatchRun(updated, audit, diff, alerted=alerted, deliveries=deliveries)

    async def _record(self, watch: Watch, deliveries: Sequence[Delivery], now: datetime, **result: Any) -> Watch:
        """Guarda el resultado de la ejecución sobre la vigilancia tal como está AHORA, no sobre la copia reservada.

        Una auditoría tarda segundos: si mientras tanto alguien pausó la vigilancia, escribir la copia de antes la
        reactivaba. Si la borró, no queda fila que actualizar ni a la que colgar las entregas (en Postgres, la clave
        ajena de ``deliveries`` hacía fallar la transacción)."""
        result |= {"last_run_at": now, **self._next_run(watch, now)}
        async with self._uow() as uow:
            current = await uow.watches.get(watch.id)
            if current is None:
                logger.info("la vigilancia %s se borró durante la ejecución; no se guarda el resultado", watch.id)
                return replace(watch, **result)
            updated = replace(current, **result)
            await uow.watches.update(updated)
            for delivery in deliveries:
                await uow.deliveries.add(delivery)
            await uow.commit()
        return updated

    async def _notify(self, watch: Watch, audit: Audit, diff: AuditDiff) -> tuple[Delivery, ...]:
        report_url = f"{self._public_base_url}/api/v1/audits/{audit.id}/report.html" if self._public_base_url else None
        alert = Alert(
            watch_id=watch.id,
            repository=watch.repository.full_name,
            ref=watch.ref,
            audit_id=audit.id,
            verdict=audit.verdict,
            previous_verdict=diff.base_verdict,
            risk=audit.risk,
            new_findings=diff.relevant_new_findings,
            resolved_count=len(diff.resolved_findings),
            created_at=self._clock.now(),
            report_url=report_url,
        )
        deliveries: list[Delivery] = []
        for channel in watch.channels:
            error: str | None = None
            try:
                await self._notifier.send(channel, alert)
            except UpstreamError as exc:
                error = exc.message
                logger.warning("alerta de %s a %s fallida: %s", watch.id, channel.redacted, exc.message)
            status = "failed" if error else "sent"
            self._telemetry.alert_delivery(channel=channel.kind.value, outcome=status)
            deliveries.append(
                Delivery(
                    id=self._ids(),
                    watch_id=watch.id,
                    audit_id=audit.id,
                    channel=f"{channel.kind.value}:{channel.redacted}",
                    status=status,
                    created_at=self._clock.now(),
                    error=error,
                )
            )
        return tuple(deliveries)


class SchedulerService:
    def __init__(
        self,
        *,
        uow: UnitOfWorkFactory,
        runner: WatchRunner,
        clock: Clock,
        batch_size: int = 10,
        lease: timedelta = timedelta(minutes=15),
    ) -> None:
        self._uow = uow
        self._runner = runner
        self._clock = clock
        self._batch_size = batch_size
        self._lease = lease

    async def tick(self) -> list[WatchRun]:
        """Reserva y ejecuta las vigilancias vencidas. Un fallo inesperado en una no detiene las demás."""
        now = self._clock.now()
        async with self._uow() as uow:
            due = await uow.watches.claim_due(now, self._batch_size, now + self._lease)
            await uow.commit()
        runs: list[WatchRun] = []
        for watch in due:
            try:
                runs.append(await self._runner.run(watch))
            except Exception:
                logger.exception("error inesperado ejecutando la vigilancia %s", watch.id)
        return runs
