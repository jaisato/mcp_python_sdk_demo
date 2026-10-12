"""Cliente HTTP saliente compartido (``httpx2``, el mismo que usa el SDK de MCP) con reintentos y backoff.

``httpx2`` valida TLS con el almacén de certificados del sistema (``truststore``): la imagen Docker instala
``ca-certificates`` por eso.
"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable, Mapping
from typing import Any

import httpx2

from depsentinel import __version__
from depsentinel.application.errors import UpstreamError

USER_AGENT = f"DepSentinel/{__version__} (+https://github.com/jaisato/mcp_python_sdk_demo)"
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})

Sleep = Callable[[float], Awaitable[None]]


def build_client(
    *,
    base_url: str = "",
    timeout: float = 20.0,
    headers: Mapping[str, str] | None = None,
    transport: httpx2.AsyncBaseTransport | None = None,
    max_connections: int = 20,
) -> httpx2.AsyncClient:
    """Cliente sin redirecciones automáticas: una API que redirige a otro host no debe recibir nuestros tokens."""
    return httpx2.AsyncClient(
        base_url=base_url,
        timeout=httpx2.Timeout(timeout, connect=min(timeout, 10.0)),
        headers={"User-Agent": USER_AGENT, **(headers or {})},
        transport=transport,
        follow_redirects=False,
        limits=httpx2.Limits(max_connections=max_connections, max_keepalive_connections=max_connections),
    )


class Retrier:
    """Reintenta errores de red y respuestas 429/5xx con backoff exponencial y jitter, respetando ``Retry-After``.

    Tras el último intento devuelve la respuesta (el llamante la interpreta) o lanza ``UpstreamError`` si ni
    siquiera hubo respuesta.
    """

    def __init__(
        self,
        *,
        attempts: int = 3,
        base_delay: float = 0.5,
        max_delay: float = 10.0,
        sleep: Sleep = asyncio.sleep,
    ) -> None:
        if attempts < 1:
            raise ValueError("attempts debe ser >= 1")
        self.attempts = attempts
        self.base_delay = base_delay
        self.max_delay = max_delay
        self._sleep = sleep

    def _delay(self, attempt: int, response: httpx2.Response | None = None) -> float:
        if response is not None:
            retry_after = response.headers.get("retry-after", "")
            if retry_after.isdigit():
                return min(float(retry_after), self.max_delay)
        backoff = self.base_delay * (2.0 ** (attempt - 1))
        return min(backoff + random.uniform(0, self.base_delay), self.max_delay)  # noqa: S311 - jitter, no cripto

    async def send(
        self, client: httpx2.AsyncClient, method: str, url: str, *, source: str, **kwargs: Any
    ) -> httpx2.Response:
        for attempt in range(1, self.attempts + 1):
            try:
                response = await client.request(method, url, **kwargs)
            except httpx2.TransportError as exc:
                if attempt == self.attempts:
                    raise UpstreamError(
                        source, f"sin respuesta tras {attempt} intentos ({type(exc).__name__})"
                    ) from exc
                await self._sleep(self._delay(attempt))
                continue
            if response.status_code in RETRY_STATUSES and attempt < self.attempts:
                await self._sleep(self._delay(attempt, response))
                continue
            return response
        raise AssertionError("inalcanzable")  # pragma: no cover


def json_body(response: httpx2.Response, source: str) -> Any:
    try:
        return response.json()
    except ValueError as exc:
        raise UpstreamError(source, f"respuesta no JSON (HTTP {response.status_code})") from exc
