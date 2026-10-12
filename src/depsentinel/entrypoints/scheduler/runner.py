"""Proceso del scheduler: ciclo de reclamar y ejecutar vigilancias vencidas, con parada limpia (SIGTERM)."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import signal

import httpx2

from depsentinel.bootstrap import Container
from depsentinel.observability import SCHEDULER_LAST_TICK, SCHEDULER_TICKS

logger = logging.getLogger(__name__)
# Purga de la caché de OSV/deps.dev cada N ciclos (con 30 s por ciclo, una vez por hora).
_MAINTENANCE_EVERY = 120


def _install_signal_handlers(stop: asyncio.Event) -> None:
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop.set)


async def _heartbeat(url: str) -> None:
    try:
        async with httpx2.AsyncClient(timeout=5.0) as client:
            await client.get(url)
    except httpx2.HTTPError as exc:
        logger.warning("heartbeat fallido: %s", type(exc).__name__)


async def run_scheduler(
    container: Container,
    *,
    interval: float,
    once: bool = False,
    stop: asyncio.Event | None = None,
    install_signals: bool = True,
) -> int:
    """Devuelve el número de ciclos ejecutados. ``once`` ejecuta un solo ciclo (útil en tests y cron externo)."""
    stop_event = stop or asyncio.Event()
    if install_signals:
        _install_signal_handlers(stop_event)
    heartbeat_url = container.settings.scheduler_heartbeat_url
    ticks = 0
    logger.info("scheduler iniciado", extra={"interval_s": interval})
    while not stop_event.is_set():
        try:
            runs = await container.scheduler.tick()
            SCHEDULER_TICKS.labels(outcome="ok").inc()
            if runs:
                logger.info(
                    "vigilancias ejecutadas",
                    extra={"runs": len(runs), "alerted": sum(1 for r in runs if r.alerted)},
                )
        except Exception:
            SCHEDULER_TICKS.labels(outcome="error").inc()
            logger.exception("ciclo del scheduler fallido")
        SCHEDULER_LAST_TICK.set_to_current_time()
        if ticks % _MAINTENANCE_EVERY == 0:
            try:
                purged = await container.maintenance()
                if purged:
                    logger.info("caché purgada", extra={"entries": purged})
            except Exception:
                logger.exception("mantenimiento fallido")
        ticks += 1
        if heartbeat_url:
            await _heartbeat(heartbeat_url)
        if once:
            break
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(stop_event.wait(), timeout=interval)
    logger.info("scheduler detenido", extra={"ticks": ticks})
    return ticks
