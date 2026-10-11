# Changelog

Las entradas de cada versión las genera **release-please** a partir de los Conventional Commits al fusionar en
`main` (ver `.github/workflows/release.yml`).

## Historial previo a release-please

### 2.0.0 (DepSentinel) — ruptura

- Nuevo producto: auditor de la cadena de suministro (OSV.dev + deps.dev + políticas) por MCP, REST y CLI.
- Watchlist con scheduler (`FOR UPDATE SKIP LOCKED`) y alertas por webhook firmado o Slack.
- Informes MD/HTML/PDF/DOCX/JSON y SBOM CycloneDX 1.6.
- Arquitectura hexagonal verificada con import-linter, mypy estricto, cobertura de ramas >= 90 %.
- CI propio con uv, e2e con simuladores, Trivy, gitleaks, pip-audit y dogfooding; release a GHCR; deploy con
  rollback.
- Se eliminan los servidores y endpoints de la demo v1 (ver [MIGRATION.md](MIGRATION.md)).

### 1.x (demo)

- Dos servidores MCP low-level (GitHub y conversor de documentos) lanzados por stdio desde un gateway FastAPI.
- Validación de `owner/repo` contra reescritura de rutas de la API de GitHub.
