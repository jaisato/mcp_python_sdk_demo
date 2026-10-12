"""Observabilidad: logs JSON a stderr y métricas Prometheus.

Los logs van SIEMPRE a stderr: en MCP por stdio, stdout es el canal del protocolo y una sola línea de log ahí
rompería la sesión con el cliente.
"""

from __future__ import annotations

import contextvars
import json
import logging
import sys
from datetime import UTC, datetime

from prometheus_client import Counter, Gauge, Histogram

request_id_var: contextvars.ContextVar[str | None] = contextvars.ContextVar("request_id", default=None)

_RESERVED = set(logging.makeLogRecord({}).__dict__) | {"message", "asctime"}


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(timespec="milliseconds"),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
        }
        request_id = request_id_var.get()
        if request_id:
            payload["request_id"] = request_id
        for key, value in record.__dict__.items():
            if key not in _RESERVED and not key.startswith("_"):
                payload[key] = value
        if record.exc_info:
            payload["exc"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_logging(level: str = "INFO", *, json_format: bool = True) -> None:
    handler = logging.StreamHandler(sys.stderr)
    handler.setFormatter(
        JsonFormatter() if json_format else logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
    )
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level.upper())
    for noisy in ("httpx2", "httpcore2", "uvicorn.access"):
        logging.getLogger(noisy).setLevel(logging.WARNING)


# --------------------------------------------------------------------------- métricas

AUDITS = Counter("depsentinel_audits_total", "Auditorías completadas", ["verdict", "status"])
AUDIT_DURATION = Histogram(
    "depsentinel_audit_duration_seconds", "Duración de una auditoría", buckets=(0.5, 1, 2, 5, 10, 15, 30, 60, 120)
)
AUDIT_PACKAGES = Histogram(
    "depsentinel_audit_packages", "Paquetes por auditoría", buckets=(0, 10, 50, 100, 250, 500, 1000, 3000)
)
WATCH_RUNS = Counter("depsentinel_watch_runs_total", "Ejecuciones de vigilancias", ["outcome"])
ALERT_DELIVERIES = Counter("depsentinel_alert_deliveries_total", "Envíos de alertas", ["channel", "outcome"])
HTTP_REQUESTS = Counter("depsentinel_http_requests_total", "Peticiones HTTP", ["method", "route", "status"])
HTTP_LATENCY = Histogram("depsentinel_http_request_seconds", "Latencia HTTP", ["route"])
SCHEDULER_TICKS = Counter("depsentinel_scheduler_ticks_total", "Ciclos del scheduler", ["outcome"])
SCHEDULER_LAST_TICK = Gauge("depsentinel_scheduler_last_tick_timestamp", "Último ciclo del scheduler (epoch)")
