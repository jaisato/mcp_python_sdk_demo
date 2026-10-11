# Estrategia de tests

## Pirámide

| Nivel | Qué cubre | Herramientas | Dónde | Comando |
|---|---|---|---|---|
| Dominio | Política, SPDX, CVSS, riesgo, diff, selección de manifiestos, modelo | pytest + **hypothesis** (propiedades) | `tests/unit/domain` | `make test` |
| Aplicación | Casos de uso con dobles en memoria de todos los puertos (`tests/stubs/fakes.py`) | pytest (anyio) | `tests/unit/application` | `make test` |
| Adaptadores | Parsers (un fixture real por formato + casos raros), GitHub/OSV/deps.dev contra el simulador ASGI y `MockTransport`, caché, render (snapshot **syrupy**, PDF con **pypdf**, DOCX con python-docx), SBOM, SSRF, firma HMAC, cron | pytest | `tests/unit/adapters` | `make test` |
| Entrypoints | MCP con el `Client` del SDK **en memoria** (modo moderno y `legacy`): esquemas, cada herramienta, errores, recursos, prompts, progreso; MCP sobre HTTP con API keys; REST completo vía ASGI; CLI con `CliRunner`; scheduler | pytest | `tests/unit/entrypoints` | `make test` |
| Arquitectura | 4 contratos de capas | import-linter | `pyproject.toml` | `make arch` |
| Integración | Postgres real: migraciones arriba/abajo/arriba, repositorios, rollback de la UoW, `FOR UPDATE SKIP LOCKED` con dos sesiones concurrentes, caché | pytest `-m integration` | `tests/integration` | `make test-integration` |
| E2E | Stack completo (API + scheduler + Postgres) con GitHub/OSV/deps.dev simulados y receptor de webhooks: auditoría REST con PDF y SBOM, revisión de PR por MCP sobre HTTP, alerta firmada cuando aparece un CVE nuevo | pytest `-m e2e` + compose `--profile e2e` | `tests/e2e` | `make test-e2e` |
| Live | Contrato con las APIs reales (OSV, deps.dev, GitHub) | pytest `-m live` | `tests/live` | nightly |

## Datos de prueba

- `tests/fixtures/osv/*.json` y `tests/fixtures/depsdev/*.json`: **respuestas reales grabadas** de OSV.dev y
  deps.dev (GHSA y PYSEC de Jinja2, log4shell, un aviso con CVSS v4, GO-2021-0052, lodash...).
- `tests/stubs/upstreams.py`: simulador de GitHub (repos, refs, árbol, blobs), OSV (`querybatch`, `query`,
  `vulns/{id}`) y deps.dev, que sirve esos fixtures. Se usa **en proceso** (ASGI) en los tests de adaptadores y
  como contenedor en e2e. `POST /_control/vulns` publica un CVE nuevo para probar las alertas.
- `tests/stubs/webhook_sink.py`: receptor que verifica la firma `X-DepSentinel-Signature`.
- `tests/factories.py`: factorías de dominio y `build_harness()`, que monta el contenedor REAL (todos los casos de
  uso) con dobles en los puertos externos.

## Cobertura

- **Cobertura de ramas >= 90 %** (`[tool.coverage.report] fail_under`) sobre unitarios + integración
  (`make cov`; hoy ~98 %). Solo unitarios rondan el 95 % (el repositorio SQL se cubre con Postgres real).
- En PR, **diff-cover >= 90 %** sobre las líneas cambiadas.
- Las clases `Protocol` y `...` se excluyen del cómputo (no tienen lógica).

## Convenciones

- Los tests asíncronos usan el plugin de **anyio** (el runtime del SDK de MCP); `conftest.py` los marca
  automáticamente antes de parametrizarlos.
- Nada de red en unitarios: todo HTTP pasa por `httpx2.MockTransport` o `httpx2.ASGITransport`.
- Snapshots: `uv run pytest --snapshot-update` tras un cambio intencionado del informe Markdown.
- Los tests de integración crean una base de datos propia (`<db>_it`) y la recrean en cada ejecución.

## En CI

`ci.yml` ejecuta en paralelo: lint (ruff, hadolint, actionlint, shellcheck, compose config, `caddy validate`),
tipos (mypy estricto + import-linter), tests con Postgres como *service container* (cobertura + diff-cover), e2e
con Docker Compose, imagen runtime (smoke + Trivy) y seguridad (gitleaks, pip-audit y **DepSentinel auditando su
propio `uv.lock`**, con el informe en el resumen del job). `nightly.yml` ejecuta los tests live, pip-audit, la
política `strict` y Trivy sobre la imagen publicada.
