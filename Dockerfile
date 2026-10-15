# syntax=docker/dockerfile:1.7
# Imagen multi-stage de DepSentinel:
#   base    -> sistema (WeasyPrint, certificados) + uv + usuario no-root
#   deps    -> venv con las dependencias de runtime (uv.lock congelado)
#   dev     -> + dependencias de desarrollo y el proyecto editable; el código llega por bind mount
#   build   -> instala el proyecto (no editable) en el venv de runtime
#   runtime -> imagen de producción mínima (por defecto)
ARG PYTHON_IMAGE=python:3.12-slim-trixie

FROM ${PYTHON_IMAGE} AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    UV_PYTHON_DOWNLOADS=never \
    UV_PROJECT_ENVIRONMENT=/opt/venv \
    VIRTUAL_ENV=/opt/venv \
    PATH="/opt/venv/bin:${PATH}"
# ca-certificates: httpx2 valida TLS con el almacén del sistema (truststore).
# pango/harfbuzz/fuentes: WeasyPrint (PDF). curl: HEALTHCHECK.
# upgrade: la imagen oficial se reconstruye con retraso respecto a los parches de Debian y Trivy falla
# ante CVE altas o críticas que ya tienen corrección.
# OS_PATCH_DAY: los workflows pasan la fecha del día. Al cambiar, Buildx descarta la caché de esta
# capa y vuelve a aplicar los parches; sin ella, la caché de GHA reutilizaba la capa de apt durante
# semanas y Trivy fallaba por CVE de curl que Debian ya había corregido (15-10-2026).
ARG OS_PATCH_DAY=unset
RUN echo "parches del SO: ${OS_PATCH_DAY}" \
    && apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl \
        libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*
COPY --from=ghcr.io/astral-sh/uv:0.11 /uv /uvx /bin/
ARG UID=10001
ARG GID=10001
RUN groupadd --gid "${GID}" app \
    && useradd --uid "${UID}" --gid "${GID}" --create-home --shell /bin/bash app \
    && mkdir -p /workspace /app \
    && chown app:app /workspace /app
WORKDIR /workspace

FROM base AS deps
COPY pyproject.toml uv.lock README.md ./
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project --no-dev

FROM deps AS dev
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-install-project
COPY --chown=app:app . .
# Proyecto editable: el bind mount de ./ en /workspace sustituye al código copiado y el venv apunta a él.
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen && chown -R app:app /opt/venv
USER app
EXPOSE 8090
CMD ["uvicorn", "depsentinel.entrypoints.http.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8090", "--reload", "--reload-dir", "src"]

FROM deps AS build
COPY src ./src
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --frozen --no-dev --no-editable

FROM base AS runtime
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="depsentinel" \
      org.opencontainers.image.description="DepSentinel: auditor de la cadena de suministro (CVEs, licencias y políticas) vía MCP, REST y CLI" \
      org.opencontainers.image.source="https://github.com/jaisato/mcp_python_sdk_demo" \
      org.opencontainers.image.licenses="MIT" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
ENV APP_VERSION=${VERSION} \
    DEPSENTINEL_ALEMBIC_INI=/app/alembic.ini
COPY --from=build /opt/venv /opt/venv
COPY --chown=app:app alembic.ini /app/alembic.ini
COPY --chown=app:app migrations /app/migrations
WORKDIR /app
USER 10001:10001
EXPOSE 8090
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["curl", "-fsS", "http://127.0.0.1:8090/healthz"]
CMD ["uvicorn", "depsentinel.entrypoints.http.app:create_app", "--factory", "--host", "0.0.0.0", "--port", "8090", "--proxy-headers", "--forwarded-allow-ips=*", "--no-server-header"]
