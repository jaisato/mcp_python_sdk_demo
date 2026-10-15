# Changelog

Las entradas de cada versión las genera **release-please** a partir de los Conventional Commits al fusionar en
`main` (ver `.github/workflows/release.yml`).

## Historial previo a release-please

## [2.0.1](https://github.com/jaisato/mcp_python_sdk_demo/compare/depsentinel-v2.0.0...depsentinel-v2.0.1) (2026-10-15)


### 🏗️ Build y despliegue

* **deps-dev:** Update hatchling requirement from &gt;=1.27 to &gt;=1.32.4 ([6577db8](https://github.com/jaisato/mcp_python_sdk_demo/commit/6577db871618894f3ddc125e259e82c991ffa657))
* **deps:** Bump astral-sh/setup-uv from 10.2.0 to 10.3.0 in the minor-and-patch group ([988341f](https://github.com/jaisato/mcp_python_sdk_demo/commit/988341f1b71cc34a78045f3fac403a21796fa64b))

## [2.0.0](https://github.com/jaisato/mcp_python_sdk_demo/compare/depsentinel-v1.0.0...depsentinel-v2.0.0) (2026-10-12)


### ⚠ BREAKING CHANGES

* desaparecen los endpoints /github/*, /documents/convert y /download/* y los servidores MCP github y document de la v1. Ver MIGRATION.md.

### chore

* retirar la demo v1 y preparar el proyecto DepSentinel ([872a7ca](https://github.com/jaisato/mcp_python_sdk_demo/commit/872a7ca3fe9e155b8dbd48868bee23b66acd5b92))


### ✨ Funcionalidad

* **adapters:** fuentes externas, persistencia, informes y notificaciones ([f9b94f9](https://github.com/jaisato/mcp_python_sdk_demo/commit/f9b94f9d8e51cbba100d931b84e78591e2a01589))
* **api:** API REST v1 y MCP Streamable HTTP con API keys ([673f5c9](https://github.com/jaisato/mcp_python_sdk_demo/commit/673f5c9982f3f1a5fe3f908ea0dacff591316635))
* **application:** casos de uso, puertos y codec de auditorías ([20b9891](https://github.com/jaisato/mcp_python_sdk_demo/commit/20b9891f0c6630a00e671f8cf29623d7d14102a2))
* **cli:** CLI para CI y proceso scheduler de la watchlist ([1b3a5c8](https://github.com/jaisato/mcp_python_sdk_demo/commit/1b3a5c836ca6e9ce8117864ea6e9055f9fc05477))
* **deploy:** producción con Compose, Caddy, cloud-init, backups y rollback ([6249335](https://github.com/jaisato/mcp_python_sdk_demo/commit/624933508fe9738dfca30625215f36afc5a695a5))
* **domain:** modelo, políticas, SPDX, CVSS, riesgo y comparación de auditorías ([f2011da](https://github.com/jaisato/mcp_python_sdk_demo/commit/f2011da2d71e315fa75561ef9bf64962efb2c5da))
* **mcp:** servidor MCP low-level del SDK 2.3 con registro tipado ([8e99e0c](https://github.com/jaisato/mcp_python_sdk_demo/commit/8e99e0cba3edc734213aa0652e2e2dd8c6c312b6))


### 🐛 Correcciones

* acotar mcp&lt;2 y devolver 502 cuando la herramienta MCP falla ([f43d3ee](https://github.com/jaisato/mcp_python_sdk_demo/commit/f43d3ee485bd50955f47395cecf010a8ecdaaf68))
* acotar mcp&lt;2 y devolver 502 cuando la herramienta MCP falla ([c9a87b2](https://github.com/jaisato/mcp_python_sdk_demo/commit/c9a87b23f5b735338860f4abff61bbd154f6a203))
* **api:** reject '.' and '..' as repo at the gateway (422, not 502) ([4f49a9a](https://github.com/jaisato/mcp_python_sdk_demo/commit/4f49a9a064df8b964dd54838f5e29e837e5833d4))


### 📚 Documentación

* análisis, arquitectura, ADRs y guías de uso, despliegue y operación ([d0291c6](https://github.com/jaisato/mcp_python_sdk_demo/commit/d0291c6dfda56db4876ac42e2282711ea38a8092))


### 🏗️ Build y despliegue

* **docker:** imagen multi-stage y entorno local WSL2 con Compose ([dcec150](https://github.com/jaisato/mcp_python_sdk_demo/commit/dcec150a42c7ec7ba81997dec70ad898530c7031))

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
