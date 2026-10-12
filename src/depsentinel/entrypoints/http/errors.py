"""Errores HTTP como *Problem Details* (RFC 9457, ``application/problem+json``)."""

from __future__ import annotations

import logging
import uuid
from typing import Any

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from depsentinel.application.errors import (
    ApplicationError,
    AuthenticationFailed,
    Conflict,
    InvalidInput,
    LimitExceeded,
    NotFound,
    PermissionDenied,
    RateLimited,
    UpstreamError,
)
from depsentinel.observability import request_id_var

logger = logging.getLogger(__name__)

PROBLEM_JSON = "application/problem+json"

_STATUS: list[tuple[type[ApplicationError], int, str]] = [
    (RateLimited, 503, "Fuente externa con límite de peticiones agotado"),
    (UpstreamError, 502, "Fuente externa no disponible"),
    (AuthenticationFailed, 401, "No autenticado"),
    (PermissionDenied, 403, "Permiso denegado"),
    (NotFound, 404, "No encontrado"),
    (Conflict, 409, "Conflicto"),
    (LimitExceeded, 422, "Límite superado"),
    (InvalidInput, 422, "Entrada no válida"),
]


def problem(
    status: int, title: str, detail: str, *, code: str, instance: str | None = None, **extra: Any
) -> JSONResponse:
    body: dict[str, Any] = {
        "type": f"urn:depsentinel:problem:{code}",
        "title": title,
        "status": status,
        "detail": detail,
        "code": code,
    }
    if instance:
        body["instance"] = instance
    request_id = request_id_var.get()
    if request_id:
        body["request_id"] = request_id
    body.update(extra)
    return JSONResponse(body, status_code=status, media_type=PROBLEM_JSON)


def _for_application_error(request: Request, exc: ApplicationError) -> JSONResponse:
    status, title = 500, "Error"
    for kind, kind_status, kind_title in _STATUS:
        if isinstance(exc, kind):
            status, title = kind_status, kind_title
            break
    response = problem(status, title, exc.message, code=exc.code, instance=request.url.path)
    if isinstance(exc, AuthenticationFailed):
        response.headers["WWW-Authenticate"] = 'Bearer realm="depsentinel"'
    if isinstance(exc, UpstreamError) and exc.retry_after:
        response.headers["Retry-After"] = str(int(exc.retry_after) + 1)
    return response


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApplicationError)
    async def application_error(request: Request, exc: ApplicationError) -> JSONResponse:
        return _for_application_error(request, exc)

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError) -> JSONResponse:
        errors = [
            {"loc": [str(p) for p in error.get("loc", ())], "msg": str(error.get("msg", ""))}
            for error in exc.errors()[:20]
        ]
        return problem(
            422, "Entrada no válida", "La petición no cumple el esquema.", code="validation_error",
            instance=request.url.path, errors=errors,
        )  # fmt: skip

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> JSONResponse:
        return problem(exc.status_code, "Error HTTP", str(exc.detail), code=f"http_{exc.status_code}",
                       instance=request.url.path)  # fmt: skip

    @app.exception_handler(Exception)
    async def unexpected(request: Request, exc: Exception) -> JSONResponse:
        ref = uuid.uuid4().hex[:12]
        logger.error("error no controlado", exc_info=exc, extra={"ref": ref, "path": request.url.path})
        return problem(500, "Error interno", f"Error inesperado (ref {ref}).", code="internal_error",
                       instance=request.url.path)  # fmt: skip
