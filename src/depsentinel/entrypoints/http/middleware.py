"""Middleware ASGI puro (no rompe el streaming SSE de MCP): request id, log de acceso, métricas y la ruta
canónica ``/mcp`` -> ``/mcp/`` sin redirección (los clientes MCP no deberían depender de seguir un 307)."""

from __future__ import annotations

import logging
import re
import time
import uuid
from typing import Any

from starlette.types import ASGIApp, Message, Receive, Scope, Send

from depsentinel.observability import HTTP_LATENCY, HTTP_REQUESTS, request_id_var

logger = logging.getLogger("depsentinel.access")
_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{8,64}$")


def _route_label(scope: Scope) -> str:
    route = scope.get("route")
    path = getattr(route, "path", None)
    if isinstance(path, str):
        return path
    raw = str(scope.get("path", ""))
    return "/mcp" if raw.startswith("/mcp") else "unmatched"


class RequestContextMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        if scope["path"] == "/mcp":
            scope = {**scope, "path": "/mcp/", "raw_path": b"/mcp/"}
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        incoming = headers.get("x-request-id", "")
        request_id = incoming if _REQUEST_ID_RE.match(incoming) else uuid.uuid4().hex
        token = request_id_var.set(request_id)
        started = time.perf_counter()
        status = {"code": 500}

        async def send_wrapper(message: Message) -> None:
            if message["type"] == "http.response.start":
                status["code"] = message["status"]
                message.setdefault("headers", [])
                message["headers"] = [*message["headers"], (b"x-request-id", request_id.encode())]
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            elapsed = time.perf_counter() - started
            route = _route_label(scope)
            method = str(scope.get("method", ""))
            HTTP_REQUESTS.labels(method=method, route=route, status=str(status["code"])).inc()
            HTTP_LATENCY.labels(route=route).observe(elapsed)
            if route not in ("/healthz", "/metrics"):
                extra: dict[str, Any] = {
                    "method": method,
                    "path": scope.get("path"),
                    "status": status["code"],
                    "duration_ms": round(elapsed * 1000, 1),
                }
                logger.info("petición HTTP", extra=extra)
            request_id_var.reset(token)
