"""Referencia diferida al contenedor: el servidor MCP y la app se construyen antes que el contenedor (que nace en
el *lifespan*), así que los handlers lo resuelven en cada petición a través de esta referencia."""

from __future__ import annotations

from depsentinel.bootstrap import Container


class ContainerRef:
    def __init__(self, container: Container | None = None) -> None:
        self._container = container

    def set(self, container: Container | None) -> None:
        self._container = container

    def get(self) -> Container:
        if self._container is None:
            raise RuntimeError("el contenedor de la aplicación aún no está inicializado")
        return self._container
