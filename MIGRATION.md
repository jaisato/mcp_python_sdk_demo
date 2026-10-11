# Migración de la v1 (demo) a la v2 (DepSentinel)

La v2.0.0 es una **ruptura limpia**: el repositorio deja de ser una demo de dos servidores MCP y pasa a ser
DepSentinel, un producto con persistencia, autenticación, CI/CD y despliegue. No hay capa de compatibilidad.

## Qué desaparece

| v1 | Sustituto en v2 |
|---|---|
| `app/mcp_servers/github_server.py` (`repo_summary`, `repo_latest_commits`, `search_repositories`) | Sin equivalente directo. GitHub se usa ahora como **fuente de manifiestos** (`audit_repository`, `compare_refs`). |
| `app/mcp_servers/document_server.py` (conversión MD/HTML/DOCX/PDF) | Los formatos se reutilizan para **informes de auditoría**: `GET /api/v1/audits/{id}/report.{md,html,pdf,docx,json}`. |
| Gateway FastAPI con subproceso MCP por petición (`/github/*`, `/documents/convert`, `/download/*`) | API REST v1 en `/api/v1` y servidor MCP en el mismo proceso (`/mcp`). |
| `requirements.txt` + `pip` | `pyproject.toml` + `uv.lock` (uv). |
| `docker-compose.yml` con pandoc y LibreOffice | `compose.yaml` (API, scheduler, Postgres; perfil e2e) e imagen sin pandoc/LibreOffice (WeasyPrint y python-docx). |
| SDK `mcp<2` (decoradores `@server.list_tools`) | SDK `mcp` 2.3: `Server(name, on_list_tools=..., on_call_tool=...)` + registro tipado propio. |
| Sin autenticación | API keys `dsk_...` con scopes, también en MCP por HTTP. |

## Qué se conserva

- La **validación de `owner/repo`** que impedía reescribir rutas de la API de GitHub con `..` (corrección de
  seguridad de la v1) vive ahora en el dominio: `RepositorySlug` y `validate_git_ref`, con sus tests de regresión.
- El puerto de la API ya no es 8080 sino **8090** (para convivir con otros stacks locales).

## Pasos

1. `git pull` y `make clean` si tenías la v1 levantada (`docker compose down -v` del compose antiguo).
2. `make bootstrap` y `make up` (ver [docs/local-dev.md](docs/local-dev.md)).
3. Sustituye las llamadas a `/github/*` y `/documents/convert` por los endpoints de `/api/v1` con una API key.
4. En tu cliente MCP, cambia el servidor stdio de la v1 por `depsentinel mcp-stdio` o por
   `http://localhost:8090/mcp` con `Authorization: Bearer dsk_...` ([docs/mcp.md](docs/mcp.md)).
