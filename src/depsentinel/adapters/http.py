"""Cliente HTTP saliente compartido (``httpx2``, el mismo que usa el SDK de MCP) con reintentos y backoff.

``httpx2`` valida TLS con el almacén de certificados del sistema (``truststore``): la imagen Docker instala
``ca-certificates`` por eso.
"""

from __future__ import annotations

import asyncio
import random
from collections.abc import Awaitable, Callable, Mapping, Sequence
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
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


def retry_after_seconds(value: str, *, now: datetime | None = None) -> float | None:
    """Segundos de una cabecera ``Retry-After`` (entero o fecha HTTP), o ``None`` si no se entiende.

    ``str.isdigit()`` acepta dígitos no ASCII: httpx decodifica las cabeceras como latin-1 y un ``²`` (0xB2)
    pasaba el filtro y hacía fallar ``float()`` con ValueError, que salía del reintento como error interno.
    La forma de fecha (RFC 9110) se ignoraba y se usaba el backoff propio.

    Una fecha con un año, día u hora absurdos (``Sun, 01 Nov 99999999999999999999 12:00:00 GMT``) hace que
    ``parsedate_to_datetime`` lance ``OverflowError`` (el número no cabe en el entero de C de ``datetime``), y una
    zona horaria enorme lo mismo desde ``timedelta``: también se ignora en vez de romper el reintento.
    """
    value = value.strip()
    if not value:
        return None
    if value.isascii() and value.isdigit():
        return float(value)
    try:
        when = parsedate_to_datetime(value)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=UTC)
    return max(0.0, (when - (now or datetime.now(UTC))).total_seconds())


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
            retry_after = retry_after_seconds(response.headers.get("retry-after", ""))
            if retry_after is not None:
                return min(retry_after, self.max_delay)
        backoff = self.base_delay * (2.0 ** (attempt - 1))
        return min(backoff + random.uniform(0, self.base_delay), self.max_delay)  # noqa: S311 - jitter, no cripto

    async def send(
        self,
        client: httpx2.AsyncClient,
        method: str,
        url: str,
        *,
        source: str,
        fallback_urls: Sequence[str] = (),
        **kwargs: Any,
    ) -> httpx2.Response:
        """``fallback_urls`` son otras URL del mismo destino (otra de sus IP): dentro de cada intento se pasa a la
        siguiente solo si no se logra conectar. Una respuesta, sea cual sea su código, o un fallo con la petición
        ya enviada no cambian de URL."""
        for attempt in range(1, self.attempts + 1):
            try:
                response = await self._request(client, method, (url, *fallback_urls), **kwargs)
            except httpx2.TransportError as exc:
                if attempt == self.attempts:
                    raise UpstreamError(
                        source, f"sin respuesta tras {attempt} intentos ({type(exc).__name__})"
                    ) from exc
                await self._sleep(self._delay(attempt))
                continue
            except httpx2.HTTPError as exc:
                # El destino contestó, pero la respuesta no se puede leer: un ``Content-Encoding`` que no
                # corresponde al cuerpo da DecodingError, que no es un TransportError. Salía del puerto como una
                # excepción de httpx2 (500 en la API) y, al enviar una alerta, sin registrar la ejecución de la
                # vigilancia: al caducar el lease se volvía a auditar y a avisar por los canales anteriores. No se
                # reintenta: la petición ya llegó y un POST repetido duplicaría la alerta.
                raise UpstreamError(source, f"respuesta ilegible ({type(exc).__name__})") from exc
            if response.status_code in RETRY_STATUSES and attempt < self.attempts:
                await self._sleep(self._delay(attempt, response))
                continue
            return response
        raise AssertionError("inalcanzable")  # pragma: no cover

    @staticmethod
    async def _request(client: httpx2.AsyncClient, method: str, urls: Sequence[str], **kwargs: Any) -> httpx2.Response:
        *earlier, last = urls
        for url in earlier:
            try:
                return await client.request(method, url, **kwargs)
            except (httpx2.ConnectError, httpx2.ConnectTimeout):
                continue  # no se llegó a conectar: no se ha enviado nada y queda otra URL que probar
        return await client.request(method, last, **kwargs)


def json_body(response: httpx2.Response, source: str) -> Any:
    try:
        return response.json()
    except ValueError as exc:
        raise UpstreamError(source, f"respuesta no JSON (HTTP {response.status_code})") from exc
