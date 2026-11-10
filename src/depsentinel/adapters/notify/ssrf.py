"""Protección SSRF de los destinos de las alertas.

Un usuario con ``watches:write`` elige la URL a la que el servidor hará POST. Sin control, podría apuntar a
servicios internos (``http://postgres:5432``, metadatos de la nube en ``169.254.169.254``...). Se exige HTTPS y que
TODAS las IP a las que resuelve el host sean públicas; se comprueba al crear la vigilancia y otra vez antes de
cada envío (el DNS puede cambiar), y el envío se conecta a las IP comprobadas (``resolve``) en vez de dejar que el
cliente HTTP vuelva a resolver el nombre: con un DNS de TTL 0, la comprobación podía recibir una IP pública y la
conexión, un instante después, ``127.0.0.1`` (DNS rebinding). ``allow_private`` solo existe para desarrollo y los
tests e2e.
"""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from collections.abc import Awaitable, Callable
from urllib.parse import urlsplit

from depsentinel.application.errors import InvalidInput

Resolver = Callable[[str, int], Awaitable[list[str]]]

# Prefijo NAT64 bien conocido (RFC 6052): ``ipaddress`` lo considera global, pero en una red con NAT64 la
# dirección ``64:ff9b::7f00:1`` llega a 127.0.0.1. Se comprueba la IPv4 que lleva embebida.
_NAT64_WKP = ipaddress.IPv6Network("64:ff9b::/96")
# IPv4-compatible (RFC 4291, obsoleto): ``ipaddress`` también da por global ``::a9fe:a9fe``, que lleva dentro
# 169.254.169.254. ``::`` y ``::1`` caen aquí, pero ya no son globales y se rechazan antes.
_IPV4_COMPATIBLE = ipaddress.IPv6Network("::/96")


def _is_public(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """``is_global`` y, para IPv6 que embeben una IPv4 (mapeada, 6to4, NAT64, IPv4-compatible), que esa IPv4
    también lo sea."""
    if not ip.is_global:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = ip.ipv4_mapped or ip.sixtofour
        if embedded is None and (ip in _NAT64_WKP or ip in _IPV4_COMPATIBLE):
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        if embedded is not None and not embedded.is_global:
            return False
    return True


async def system_resolver(host: str, port: int) -> list[str]:
    """Las IP del host, sin repetir y en el orden de ``getaddrinfo``.

    El orden importa desde que el envío las prueba una a una (``UrlGuard.resolve``): el sistema pone delante las
    que puede alcanzar (RFC 6724). Ordenadas como texto, un host con A y AAAA podía dar primero la IPv6 y, sin
    salida IPv6 (lo normal en un contenedor), cada envío empezaba por una dirección inalcanzable.
    """
    loop = asyncio.get_running_loop()
    infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    return list(dict.fromkeys(str(info[4][0]) for info in infos))


class UrlGuard:
    def __init__(self, *, allow_private: bool = False, resolver: Resolver = system_resolver) -> None:
        self._allow_private = allow_private
        self._resolver = resolver

    async def check(self, url: str) -> None:
        await self.resolve(url)

    async def resolve(self, url: str) -> list[str] | None:
        """Valida ``url`` y devuelve las IP comprobadas, en el orden del resolver (``None`` con ``allow_private``).

        El envío se conecta a la primera y, si no logra conectar, pasa a la siguiente: todas están validadas y no
        hace falta volver a resolver el nombre.
        """
        parts = urlsplit(url)
        if parts.scheme != "https" and not (self._allow_private and parts.scheme == "http"):
            raise InvalidInput("el destino de la alerta debe usar https")
        host = parts.hostname
        if not host:
            raise InvalidInput("el destino de la alerta no tiene host")
        if self._allow_private:
            return None
        port = parts.port or (443 if parts.scheme == "https" else 80)
        try:
            addresses = await self._resolver(host, port)
        except OSError:
            raise InvalidInput(f"no se puede resolver el host {host!r}") from None
        if not addresses:
            raise InvalidInput(f"el host {host!r} no resuelve a ninguna IP")
        checked = [ipaddress.ip_address(address.split("%", 1)[0]) for address in addresses]
        for ip in checked:
            if not _is_public(ip):
                raise InvalidInput(f"el host {host!r} resuelve a una IP no pública ({ip}); destino rechazado")
        return [str(ip) for ip in checked]
