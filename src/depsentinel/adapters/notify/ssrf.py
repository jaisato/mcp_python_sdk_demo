"""Protección SSRF de los destinos de las alertas.

Un usuario con ``watches:write`` elige la URL a la que el servidor hará POST. Sin control, podría apuntar a
servicios internos (``http://postgres:5432``, metadatos de la nube en ``169.254.169.254``...). Se exige HTTPS y que
TODAS las IP a las que resuelve el host sean públicas; se comprueba al crear la vigilancia y otra vez antes de
cada envío (el DNS puede cambiar). ``allow_private`` solo existe para desarrollo y los tests e2e.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from depsentinel.application.errors import InvalidInput

Resolver = Callable[[str, int], Awaitable[list[str]]]


async def system_resolver(host: str, port: int) -> list[str]:
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return sorted({str(info[4][0]) for info in infos})


class UrlGuard:
    def __init__(self, *, allow_private: bool = False, resolver: Resolver = system_resolver) -> None:
        self._allow_private = allow_private
        self._resolver = resolver

    async def check(self, url: str) -> None:
        parts = urlsplit(url)
        if parts.scheme != "https" and not (self._allow_private and parts.scheme == "http"):
            raise InvalidInput("el destino de la alerta debe usar https")
        host = parts.hostname
        if not host:
            raise InvalidInput("el destino de la alerta no tiene host")
        if self._allow_private:
            return
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            addresses = await self._resolver(host, port)
        except OSError:
            raise InvalidInput(f"no se puede resolver el host {host!r}") from None
        if not addresses:
            raise InvalidInput(f"el host {host!r} no resuelve a ninguna IP")
        for address in addresses:
            ip = ipaddress.ip_address(address.split("%", 1)[0])
            if not ip.is_global:
                raise InvalidInput(f"el host {host!r} resuelve a una IP no pública ({ip}); destino rechazado")
