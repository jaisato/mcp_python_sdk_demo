"""Watchlist: alta, consulta, baja, activación y ejecución inmediata de vigilancias."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, replace

from depsentinel.application.errors import InvalidInput, LimitExceeded, NotFound
from depsentinel.application.ports import (
    Clock,
    Delivery,
    IdGenerator,
    Notifier,
    ScheduleCalculator,
    UnitOfWorkFactory,
)
from depsentinel.application.security import Principal, Scope
from depsentinel.application.use_cases.audit import parse_ref, parse_repository
from depsentinel.application.use_cases.policies import PolicyService
from depsentinel.application.use_cases.scheduler import WatchRun, WatchRunner
from depsentinel.domain.errors import DomainError
from depsentinel.domain.watch import Channel, ChannelKind, Watch


@dataclass(frozen=True, slots=True)
class WatchLimits:
    max_watches: int = 200
    max_channels: int = 5


class WatchService:
    def __init__(
        self,
        *,
        uow: UnitOfWorkFactory,
        policies: PolicyService,
        schedule: ScheduleCalculator,
        notifier: Notifier,
        runner: WatchRunner,
        clock: Clock,
        ids: IdGenerator,
        limits: WatchLimits | None = None,
    ) -> None:
        self._uow = uow
        self._policies = policies
        self._schedule = schedule
        self._notifier = notifier
        self._runner = runner
        self._clock = clock
        self._ids = ids
        self._limits = limits or WatchLimits()

    async def create(
        self,
        principal: Principal,
        repository: str,
        *,
        ref: str | None = None,
        policy: str = "default",
        cron: str = "0 6 * * *",
        timezone: str = "UTC",
        channels: Sequence[tuple[str, str]] = (),
    ) -> Watch:
        principal.require(Scope.WATCHES_WRITE)
        slug = parse_repository(repository)
        clean_ref = parse_ref(ref)
        await self._policies.resolve(policy)
        try:
            self._schedule.validate(cron, timezone)
            parsed = tuple(Channel(ChannelKind(kind.strip().lower()), url.strip()) for kind, url in channels)
        except (DomainError, ValueError) as exc:
            raise InvalidInput(str(exc)) from None
        if len(parsed) > self._limits.max_channels:
            raise InvalidInput(f"máximo {self._limits.max_channels} canales por vigilancia")
        for channel in parsed:
            await self._notifier.validate(channel)

        now = self._clock.now()
        watch = Watch(
            id=self._ids(),
            repository=slug,
            ref=clean_ref,
            policy_name=policy.strip().lower(),
            cron=cron.strip(),
            timezone=timezone.strip(),
            channels=parsed,
            created_at=now,
            created_by=principal.name,
            # La primera ejecución (línea base) se hace en el siguiente ciclo del scheduler.
            next_run_at=now,
        )
        async with self._uow() as uow:
            if len(await uow.watches.all()) >= self._limits.max_watches:
                raise LimitExceeded(f"se ha alcanzado el máximo de {self._limits.max_watches} vigilancias")
            await uow.watches.add(watch)
            await uow.commit()
        return watch

    async def list_watches(self, principal: Principal) -> list[Watch]:
        principal.require(Scope.AUDITS_READ)
        async with self._uow() as uow:
            return sorted(await uow.watches.all(), key=lambda w: w.created_at)

    async def get(self, principal: Principal, watch_id: str) -> Watch:
        principal.require(Scope.AUDITS_READ)
        async with self._uow() as uow:
            watch = await uow.watches.get(watch_id.strip())
        if watch is None:
            raise NotFound(f"no existe la vigilancia {watch_id!r}")
        return watch

    async def deliveries(self, principal: Principal, watch_id: str, limit: int = 20) -> list[Delivery]:
        await self.get(principal, watch_id)
        async with self._uow() as uow:
            return await uow.deliveries.list_for_watch(watch_id.strip(), limit)

    async def delete(self, principal: Principal, watch_id: str) -> None:
        principal.require(Scope.WATCHES_WRITE)
        async with self._uow() as uow:
            if not await uow.watches.delete(watch_id.strip()):
                raise NotFound(f"no existe la vigilancia {watch_id!r}")
            await uow.commit()

    async def set_enabled(self, principal: Principal, watch_id: str, enabled: bool) -> Watch:
        principal.require(Scope.WATCHES_WRITE)
        principal.require(Scope.AUDITS_READ)  # devuelve la vigilancia, como get()
        now = self._clock.now()
        # Lectura y escritura en la misma unidad de trabajo: con una copia leída antes, una ejecución que terminara
        # entre medias perdía su resultado (last_audit_id) y la siguiente volvía a alertar de lo mismo.
        async with self._uow() as uow:
            watch = await uow.watches.get(watch_id.strip())
            if watch is None:
                raise NotFound(f"no existe la vigilancia {watch_id!r}")
            try:
                next_run = self._schedule.next_after(watch.cron, watch.timezone, now) if enabled else watch.next_run_at
            except ValueError as exc:  # la biblioteca de cron ya no acepta la expresión guardada: no se toca nada
                raise InvalidInput(
                    f"no se puede planificar el cron {watch.cron!r} ({watch.timezone}): {exc}; "
                    "borra la vigilancia y créala de nuevo con una expresión válida"
                ) from None
            updated = replace(watch, enabled=enabled, next_run_at=next_run)
            await uow.watches.update(updated)
            await uow.commit()
        return updated

    async def run_now(self, principal: Principal, watch_id: str) -> WatchRun:
        principal.require(Scope.WATCHES_WRITE)
        watch = await self.get(principal, watch_id)
        return await self._runner.run(watch)
