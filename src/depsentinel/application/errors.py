"""Errores de aplicación. Cada entrypoint los traduce a su transporte (HTTP 4xx/5xx, ``is_error`` en MCP,
códigos de salida en la CLI) sin conocer los detalles del caso de uso que los lanzó."""

from __future__ import annotations


class ApplicationError(Exception):
    code = "error"

    def __init__(self, message: str) -> None:
        self.message = message
        super().__init__(message)


class InvalidInput(ApplicationError):
    code = "invalid_input"


class NotFound(ApplicationError):
    code = "not_found"


class Conflict(ApplicationError):
    code = "conflict"


class AuthenticationFailed(ApplicationError):
    code = "unauthorized"


class PermissionDenied(ApplicationError):
    code = "forbidden"


class LimitExceeded(ApplicationError):
    code = "limit_exceeded"


class UpstreamError(ApplicationError):
    """Una fuente externa (GitHub, OSV, deps.dev, webhook) falló tras los reintentos."""

    code = "upstream_unavailable"

    def __init__(self, source: str, message: str, *, retry_after: float | None = None) -> None:
        self.source = source
        self.retry_after = retry_after
        super().__init__(f"{source}: {message}")


class RateLimited(UpstreamError):
    code = "rate_limited"


class ManifestParseError(InvalidInput):
    """El contenido no es un manifiesto válido del formato que indica su nombre."""

    def __init__(self, path: str, message: str) -> None:
        self.path = path
        super().__init__(f"{path}: {message}")
