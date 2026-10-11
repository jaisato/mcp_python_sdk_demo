"""Aplicación ASGI: API REST v1 + servidor MCP (Streamable HTTP) en ``/mcp`` en el mismo proceso."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import AsyncExitStack, asynccontextmanager

from fastapi import FastAPI

from depsentinel import __version__
from depsentinel.bootstrap import Container, server_container
from depsentinel.config import Settings, get_settings
from depsentinel.entrypoints.container_ref import ContainerRef
from depsentinel.entrypoints.http.errors import install_error_handlers
from depsentinel.entrypoints.http.middleware import RequestContextMiddleware
from depsentinel.entrypoints.http.routers import api_keys, audits, health, packages, policies, watches
from depsentinel.entrypoints.mcp.server import build_mcp_server, mcp_http_app
from depsentinel.observability import configure_logging

DESCRIPTION = """
**DepSentinel** audita la cadena de suministro de software: vulnerabilidades (OSV.dev), licencias (deps.dev) y
políticas, para repositorios de GitHub y manifiestos sueltos (PyPI, npm y Go).

- Autenticación: `Authorization: Bearer dsk_...` (API key con scopes).
- Errores: *Problem Details* (RFC 9457).
- El mismo servicio expone un servidor **MCP** (Streamable HTTP) en `/mcp/` con las mismas API keys.
"""


def create_app(settings: Settings | None = None, container: Container | None = None) -> FastAPI:
    """Factoría de la app. Con ``container`` (tests) no se crea infraestructura real."""
    resolved = settings or (container.settings if container else get_settings())
    ref = ContainerRef(container)
    mcp_server = build_mcp_server(ref)
    mcp_app = mcp_http_app(mcp_server, ref, resolved)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        async with AsyncExitStack() as stack:
            if container is None:
                configure_logging(resolved.log_level, json_format=resolved.log_json)
                ref.set(await stack.enter_async_context(server_container(resolved)))
            # Una app montada no ejecuta su propio lifespan: el gestor de sesiones MCP lo arranca la app anfitriona.
            await stack.enter_async_context(mcp_server.session_manager.run())
            yield

    app = FastAPI(
        title="DepSentinel API",
        version=__version__,
        description=DESCRIPTION,
        lifespan=lifespan,
        docs_url="/docs",
        redoc_url=None,
    )
    app.state.container_ref = ref
    install_error_handlers(app)
    app.add_middleware(RequestContextMiddleware)
    for router in (health.router, audits.router, packages.router, policies.router, watches.router, api_keys.router):
        app.include_router(router)

    @app.get("/", include_in_schema=False)
    async def root() -> dict[str, str]:
        return {"name": "DepSentinel", "version": __version__, "docs": "/docs", "mcp": "/mcp/", "health": "/healthz"}

    app.mount("/mcp", mcp_app)
    return app
