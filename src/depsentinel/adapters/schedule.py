"""Cálculo de la siguiente ejecución de una vigilancia (cron + zona horaria IANA) con ``croniter``."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from croniter import croniter

from depsentinel.domain.errors import InvalidSchedule


class CronScheduleCalculator:
    def __init__(self, *, min_interval: timedelta = timedelta(minutes=15)) -> None:
        self._min_interval = min_interval

    @staticmethod
    def _zone(timezone: str) -> ZoneInfo:
        try:
            return ZoneInfo(timezone)
        except (ZoneInfoNotFoundError, ValueError):
            raise InvalidSchedule(f"zona horaria desconocida: {timezone!r}") from None

    def validate(self, cron: str, timezone: str) -> None:
        zone = self._zone(timezone)
        if len(cron) > 120 or not croniter.is_valid(cron) or len(cron.split()) != 5:
            raise InvalidSchedule(f"expresión cron no válida (5 campos): {cron!r}")
        start = datetime.now(zone)
        iterator = croniter(cron, start)
        first = iterator.get_next(datetime)
        second = iterator.get_next(datetime)
        if second - first < self._min_interval:
            minutes = int(self._min_interval.total_seconds() // 60)
            raise InvalidSchedule(f"la vigilancia no puede ejecutarse más de una vez cada {minutes} minutos")

    def next_after(self, cron: str, timezone: str, after: datetime) -> datetime:
        zone = self._zone(timezone)
        local = after.astimezone(zone)
        result: datetime = croniter(cron, local).get_next(datetime)
        return result.astimezone(UTC)
