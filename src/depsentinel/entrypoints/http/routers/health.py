"""Salud y métricas: ``/healthz`` (liveness), ``/readyz`` (readiness: base de datos) y ``/metrics``."""

from __future__ import annotations

import hmac
import logging

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

from depsentinel import __version__
from depsentinel.entrypoints.http.deps import ContainerDep
from depsentinel.entrypoints.http.errors import problem

logger = logging.getLogger(__name__)
router = APIRouter(tags=["salud"])


@router.get("/healthz", summary="Liveness: el proceso responde")
async def healthz() -> dict[str, str]:
    return {"status": "ok", "version": __version__}


@router.get("/readyz", summary="Readiness: dependencias (Postgres) disponibles", response_model=None)
async def readyz(container: ContainerDep) -> JSONResponse | dict[str, str]:
    try:
        await container.readiness()
    except Exception as exc:
        logger.warning("readiness fallida: %s", type(exc).__name__)
        return problem(503, "No disponible", "La base de datos no responde.", code="not_ready")
    return {"status": "ready", "version": __version__}


@router.get("/metrics", summary="Métricas Prometheus", include_in_schema=False)
async def metrics(request: Request, container: ContainerDep) -> Response:
    token = container.settings.metrics_token
    if token is not None:
        expected = f"Bearer {token.get_secret_value()}"
        if not hmac.compare_digest(request.headers.get("authorization", ""), expected):
            return problem(401, "No autenticado", "Se requiere el token de métricas.", code="unauthorized")
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
