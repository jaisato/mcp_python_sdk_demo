# DepSentinel

**Auditor de la cadena de suministro de software** construido sobre el **SDK oficial de MCP para Python**
(`mcp` 2.3, servidor *low-level*). Audita las dependencias de un repositorio de GitHub (o de un manifiesto suelto),
las cruza con **OSV.dev** (vulnerabilidades) y **deps.dev** (licencias), aplica una **política** y devuelve un
veredicto (`pass`/`warn`/`fail`), un riesgo 0-100 y hallazgos priorizados, con informes en
**Markdown, HTML, PDF, DOCX, JSON** y **SBOM CycloneDX 1.6**. Además **vigila** repositorios: los re-audita
periódicamente y alerta (webhook firmado o Slack) solo cuando la situación empeora.

Se usa de tres formas, con las mismas reglas de negocio y los mismos permisos:

| Canal | Para quién | Dónde |
|---|---|---|
| **MCP** (stdio y Streamable HTTP) | Asistentes IA: Claude, VS Code, Copilot CLI, MCP Inspector | `http://localhost:8090/mcp` · `depsentinel mcp-stdio` |
| **API REST v1** | Integraciones, paneles | `http://localhost:8090/docs` |
| **CLI** | Pipelines de CI ("falla el build si se incumple la política") | `depsentinel audit uv.lock` |

> Esta es la v2.0.0: sustituye a la demo anterior de este repositorio (dos servidores MCP de ejemplo). Ver
> [MIGRATION.md](MIGRATION.md).

## Arquitectura en 30 segundos

Arquitectura **hexagonal** (puertos y adaptadores) con la regla de dependencias verificada en CI por
`import-linter`:

```mermaid
flowchart LR
  subgraph entrypoints["Entrypoints"]
    MCP["MCP (Server low-level)"]
    REST["REST (FastAPI)"]
    CLI["CLI (Typer)"]
    SCH["Scheduler"]
  end
  subgraph app["Aplicación"]
    UC["Casos de uso"]
    P["Puertos (Protocol)"]
  end
  D["Dominio puro<br/>(política, SPDX, CVSS, riesgo, diff)"]
  subgraph adapters["Adaptadores"]
    GH["GitHub"]
    OSV["OSV.dev"]
    DD["deps.dev"]
    PG["Postgres"]
    R["Informes/SBOM"]
    N["Webhook/Slack"]
  end
  entrypoints --> UC --> D
  UC --> P
  adapters -. implementan .-> P
```

Detalle en [docs/architecture.md](docs/architecture.md) y decisiones en [docs/adr/](docs/adr/README.md).

## Inicio rápido (WSL2 + Docker Engine)

Requisitos: Docker Engine con Compose v2, `make` y (opcional) `uv` para trabajar fuera de contenedores.

```bash
make bootstrap        # imagen dev, Postgres (127.0.0.1:5433), migraciones y API key de admin (guárdala)
make up               # API + MCP en http://localhost:8090 y scheduler
export DSK=dsk_...    # la API key que imprimió bootstrap (o crea otra con: make seed)

# Auditar un repositorio de GitHub (un GITHUB_TOKEN en .env sube el rate limit)
curl -s -X POST localhost:8090/api/v1/audits/repository \
  -H "Authorization: Bearer $DSK" -H 'content-type: application/json' \
  -d '{"repository":"pallets/flask"}' | jq '{verdict, risk, vulnerabilities}'
```

Todo lo demás (MCP, CLI, informes, vigilancias, producción local) está en la
[guía de desarrollo local](docs/local-dev.md).

### CLI sin servidor (CI)

```bash
uv run depsentinel audit samples/manifests/requirements.txt          # tabla + código de salida
uv run depsentinel audit . --policy strict --fail-on high             # directorio local
uv run depsentinel audit pallets/flask --ref main -f pdf -o flask.pdf # repositorio de GitHub
uv run depsentinel check pypi jinja2 2.10                             # un paquete concreto
```

Códigos de salida: `0` OK · `1` la política falla · `2` uso incorrecto · `3` error de una fuente externa ·
`4` auditoría incompleta (tolerable con `--allow-degraded`).

### MCP

Herramientas: `audit_repository`, `audit_manifest`, `check_package`, `get_audit`, `list_audits`,
`compare_audits`, `compare_refs`, `explain_vulnerability`, `list_policies`, `watch_repository`,
`unwatch_repository`, `list_watches`. Recursos `depsentinel://audits/{id}`, `depsentinel://audits/{id}/sbom` y
`depsentinel://policies/{name}`; prompts `triage_vulnerabilities`, `pr_supply_chain_review` y `remediation_plan`.
Configuración para VS Code, Claude Desktop, Copilot CLI e Inspector en [docs/mcp.md](docs/mcp.md).

## Calidad

| Comprobación | Herramienta | Comando |
|---|---|---|
| Lint y formato | ruff | `make lint` |
| Tipos | mypy `--strict` | `make typecheck` |
| Arquitectura | import-linter (4 contratos) | `make arch` |
| Unitarios + integración | pytest, hypothesis, syrupy, Postgres real | `make cov` (cobertura de ramas >= 90 %; hoy ~98 %) |
| E2E | stack completo + GitHub/OSV/deps.dev simulados + receptor de webhooks | `make test-e2e` |
| Todo lo del CI | | `make check` |

Estrategia completa en [docs/testing.md](docs/testing.md).

## Despliegue

VPS Ubuntu + Docker Compose + Caddy (TLS automático). La imagen se publica en GHCR; `staging` se despliega solo
tras cada push a `main` y `production` bajo demanda con aprobación, con health check y rollback automático. Se
puede probar la producción completa en local con `make prod-local` (Caddy con CA interna en
`https://localhost:8443`). Ver [docs/deploy.md](docs/deploy.md) y [docs/runbook.md](docs/runbook.md).

## Documentación

- [Análisis funcional](docs/analysis.md): actores, casos de uso, requisitos, riesgos y fuera de alcance.
- [Arquitectura](docs/architecture.md) y [ADRs](docs/adr/README.md).
- [Desarrollo local](docs/local-dev.md) · [MCP](docs/mcp.md) · [Políticas](docs/policies.md).
- [Tests](docs/testing.md) · [Despliegue](docs/deploy.md) · [Runbook](docs/runbook.md).
- [MIGRATION.md](MIGRATION.md) (v1 → v2) · [CHANGELOG.md](CHANGELOG.md).

## Licencia

MIT.
