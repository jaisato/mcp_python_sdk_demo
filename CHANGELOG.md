# Changelog

Las entradas de cada versión las genera **release-please** a partir de los Conventional Commits al fusionar en
`main` (ver `.github/workflows/release.yml`).

## Historial previo a release-please

## [2.0.3](https://github.com/jaisato/mcp_python_sdk_demo/compare/depsentinel-v2.0.2...depsentinel-v2.0.3) (2026-12-06)


### 🐛 Correcciones

* **http:** una respuesta ilegible (DecodingError) es un UpstreamError y no repite alertas cada 15 minutos (+2) ([#48](https://github.com/jaisato/mcp_python_sdk_demo/issues/48)) ([f59f8c1](https://github.com/jaisato/mcp_python_sdk_demo/commit/f59f8c125562ab9bb123d4b90e7d274474b78914))

## [2.0.2](https://github.com/jaisato/mcp_python_sdk_demo/compare/depsentinel-v2.0.1...depsentinel-v2.0.2) (2026-12-03)


### 🐛 Correcciones

* **api:** expires_at y before sin zona horaria dan 422 en vez de un error interno ([5d2aa9b](https://github.com/jaisato/mcp_python_sdk_demo/commit/5d2aa9be5990a247082f121bfece105c17a178bc))
* **github:** acotar retry_after a un día para que un x-ratelimit-reset absurdo no acabe en 500 ([0c9c76d](https://github.com/jaisato/mcp_python_sdk_demo/commit/0c9c76d4657d0df8991467e92eaafdebf22bdac1))
* **github:** seguir las redirecciones de un repositorio renombrado o transferido (+1) ([#28](https://github.com/jaisato/mcp_python_sdk_demo/issues/28)) [skip ci] ([a0373c9](https://github.com/jaisato/mcp_python_sdk_demo/commit/a0373c9dd1eb5fc59ca4cee7e8587cc72e71a6d3))
* **http:** Retry-After, x-ratelimit-reset y CWE con dígitos no ASCII ya no lanzan ValueError ([ccad4f1](https://github.com/jaisato/mcp_python_sdk_demo/commit/ccad4f155e73559f892b83dce501dc420fc99c61))
* **http:** una fecha Retry-After con un año absurdo ya no rompe el reintento con OverflowError ([aa44aa7](https://github.com/jaisato/mcp_python_sdk_demo/commit/aa44aa79d2a603806d6c3320fe5634cd9e835387))
* **notify:** el envío de alertas se conecta a la IP validada (DNS rebinding) ([69788c9](https://github.com/jaisato/mcp_python_sdk_demo/commit/69788c91639caa5f18ec7fd93d58dd081ff03455))
* **notify:** el envío fijado a la IP no reutiliza conexiones entre destinos y elige la IP que prefiere el sistema ([9d42048](https://github.com/jaisato/mcp_python_sdk_demo/commit/9d420486197146f0553af3266c48cdb2041ad39d))
* **notify:** el envío pasa a la siguiente IP validada si no logra conectar ([d0827f2](https://github.com/jaisato/mcp_python_sdk_demo/commit/d0827f27e43858585a752e3ec831a7a7ec5ce280))
* **notify:** la protección SSRF mira también la IPv4 de una dirección IPv4-compatible (::/96) ([7bb4991](https://github.com/jaisato/mcp_python_sdk_demo/commit/7bb4991331a10cfc59063542649a7285c32b51fd))
* **parsers:** un manifiesto con otra forma es un aviso, no un fallo de toda la auditoría (+2) ([#29](https://github.com/jaisato/mcp_python_sdk_demo/issues/29)) [skip ci] ([c5257ed](https://github.com/jaisato/mcp_python_sdk_demo/commit/c5257ed8658183f1c70186ca418c0509e475553e))
* **policy:** normalizar allow/deny como las licencias de los paquetes (deny: [GPL-3.0] ya bloquea) ([2a86eea](https://github.com/jaisato/mcp_python_sdk_demo/commit/2a86eea8fc049efc2c6014041364f3819ab506a4))
* **policy:** una excepción caducada ya no tapa a otra vigente y la caducidad con hora no rompe la auditoría ([b369ebd](https://github.com/jaisato/mcp_python_sdk_demo/commit/b369ebd28bd08120eee56a32900530c5485ee990))
* **watches,backup:** croniter 7 y Postgres 19; un cron no planificable da 422 y las copias vuelven a ejecutarse ([#41](https://github.com/jaisato/mcp_python_sdk_demo/issues/41)) [skip ci] ([6eb2c70](https://github.com/jaisato/mcp_python_sdk_demo/commit/6eb2c700dee7ac3712fadf9a1aeacc88de07e33b))
* **watches:** una ejecución ya no reactiva una vigilancia pausada ni falla si se borró mientras auditaba ([4326ee6](https://github.com/jaisato/mcp_python_sdk_demo/commit/4326ee6de84c99caebe825f7fa5901a9d5fa3045))
* **watches:** una vigilancia cuyo cron ya no se puede planificar no se vuelve a auditar ni a avisar en cada ciclo ([#40](https://github.com/jaisato/mcp_python_sdk_demo/issues/40)) [skip ci] ([360cd80](https://github.com/jaisato/mcp_python_sdk_demo/commit/360cd808856acaeb18a3511f2ce355f4a4e9af00))

## [2.0.1](https://github.com/jaisato/mcp_python_sdk_demo/compare/depsentinel-v2.0.0...depsentinel-v2.0.1) (2026-10-26)


### 🐛 Correcciones

* **notify:** la protección SSRF revisa la IPv4 embebida en direcciones NAT64, 6to4 y mapeadas ([eaff5c9](https://github.com/jaisato/mcp_python_sdk_demo/commit/eaff5c9326306994aa7880dc2c4d097753f297e7))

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
