# Arquitectura

## Contexto (C4 nivel 1)

```mermaid
flowchart TB
  dev["Desarrollador<br/>con asistente IA"]
  ci["Pipeline de CI"]
  sec["Seguridad / compliance"]
  ops["Operador"]
  ds["DepSentinel"]
  gh["GitHub API<br/>(árbol y blobs)"]
  osv["OSV.dev<br/>(vulnerabilidades)"]
  dd["deps.dev<br/>(licencias)"]
  hooks["Webhooks / Slack"]

  dev -- "MCP (stdio / Streamable HTTP)" --> ds
  ci -- "CLI (sin servidor)" --> ds
  sec -- "REST + MCP" --> ds
  ops -- "REST admin, CLI, runbook" --> ds
  ds -- "HTTPS" --> gh
  ds -- "HTTPS" --> osv
  ds -- "HTTPS" --> dd
  ds -- "alertas firmadas" --> hooks
```

## Contenedores (C4 nivel 2)

```mermaid
flowchart LR
  subgraph vps["VPS (Docker Compose)"]
    caddy["Caddy<br/>TLS, cabeceras, /metrics oculto"]
    api["api<br/>FastAPI + MCP (uvicorn x2)"]
    sch["scheduler<br/>watchlist"]
    mig["migrate<br/>alembic (one-shot)"]
    pg[("Postgres 18<br/>audits JSONB, watches, keys, caché")]
    bk["backup<br/>pg_dump diario a S3"]
  end
  cli["CLI depsentinel<br/>(memoria, sin BD)"]
  caddy --> api
  api --> pg
  sch --> pg
  mig --> pg
  bk --> pg
  api & sch & cli --> ext["GitHub · OSV · deps.dev"]
  sch --> hooks["Webhook / Slack"]
```

La API y el scheduler son **la misma imagen** con distinto comando. La CLI es el mismo paquete Python con un
contenedor de dependencias en memoria (`local_container`): en CI no hace falta servidor ni base de datos.

## Capas (hexagonal)

```text
src/depsentinel/
  domain/        Reglas puras (solo biblioteca estándar): modelo, severidad CVSS, SPDX, política, riesgo,
                 diff, selección de manifiestos, watchlist.
  application/   Casos de uso + puertos (typing.Protocol) + codec JSON + seguridad (Principal, Scope, ApiKey).
  adapters/      GitHub, OSV, deps.dev, HTTP con reintentos, caché, parsers, Postgres/memoria, render, SBOM,
                 notificaciones con SSRF guard, cron, políticas YAML, Prometheus.
  entrypoints/   MCP (registro Pydantic sobre Server low-level), REST (FastAPI), CLI (Typer), scheduler.
  bootstrap.py   Composition root: único sitio que conoce casos de uso y adaptadores concretos.
  config.py      Configuración 12-factor (pydantic-settings) con salvaguardas de producción.
```

Regla de dependencias (verificada por `import-linter` en CI, `make arch`):

1. `bootstrap` → `entrypoints | adapters` → `application` → `domain` (nunca al revés).
2. `entrypoints` y `adapters` no se importan entre sí (todo pasa por el composition root).
3. `domain` no importa nada fuera de la biblioteca estándar (ni Pydantic).
4. `application` no importa frameworks ni infraestructura (FastAPI, SQLAlchemy, httpx2, mcp, YAML...).

Consecuencias prácticas: los casos de uso se prueban con dobles en memoria (sin red ni Postgres), la misma
autorización se aplica en MCP, REST y CLI (vive en los casos de uso) y cambiar una fuente (p. ej. otra base de
vulnerabilidades) es implementar un puerto.

### Puertos principales

| Puerto | Implementaciones |
|---|---|
| `RepositorySource` | `GitHubRepositorySource` (árbol + blobs por SHA) · `FakeRepositorySource` (tests) |
| `LocalFiles` | `LocalDirectoryFiles` (CLI) |
| `ManifestParsers` | `ParserRegistry` con 7 formatos |
| `VulnerabilitySource` | `OsvVulnerabilitySource` decorado con `CachedVulnerabilitySource` |
| `LicenseSource` | `DepsDevLicenseSource` decorado con `CachedLicenseSource` |
| `UnitOfWork` (+5 repositorios) | `SqlUnitOfWork` (Postgres) · `MemoryUnitOfWork` |
| `ReportRenderer` | `JinjaReportRenderer` (MD, HTML, PDF, DOCX, JSON, CycloneDX) |
| `Notifier` | `ChannelNotifier` (webhook HMAC, Slack) + `UrlGuard` |
| `ScheduleCalculator` | `CronScheduleCalculator` (croniter + zoneinfo) |
| `PolicyCodec` | `YamlPolicyCodec` (`yaml.safe_load`) |
| `Telemetry` | `PrometheusTelemetry` · `NullTelemetry` |

## Secuencia: auditar un repositorio por MCP

```mermaid
sequenceDiagram
  autonumber
  participant C as Cliente MCP
  participant M as Server MCP (registro Pydantic)
  participant A as AuditService
  participant G as GitHub
  participant O as OSV.dev
  participant D as deps.dev
  participant P as Política (dominio)
  participant DB as Postgres

  C->>M: tools/call audit_repository {repository, ref}
  M->>M: valida argumentos (Pydantic) y resuelve Principal (API key)
  M->>A: audit_repository(principal, ...)
  A->>A: principal.require(audits:write), valida owner/repo y ref
  A->>G: commits/{ref} (SHA) + git/trees/{sha}?recursive=1
  A-->>C: progreso 1/5
  A->>G: git/blobs/{sha} de cada manifiesto
  A->>A: parsea y selecciona (el lockfile manda)
  par en paralelo
    A->>O: querybatch + vulns/{id}
  and
    A->>D: versions/{version} por paquete
  end
  A-->>C: progreso 4/5
  A->>P: evaluate(paquetes, sin fijar, sin lockfile)
  P-->>A: hallazgos → veredicto y riesgo
  A->>DB: INSERT audits (documento JSONB)
  A-->>M: Audit
  M-->>C: CallToolResult(structured_content + resumen con datos externos delimitados)
```

## Modelo de dominio

```mermaid
classDiagram
  class Audit {
    id
    target: AuditTarget
    policy_name
    status: completed|degraded
    verdict: pass|warn|fail
    risk: RiskScore
    warnings
  }
  class PackageAssessment {
    package: PackageRef
    license: SPDX
    direct
    dev
  }
  class Vulnerability {
    id, aliases
    severity, cvss
    fixed_versions
  }
  class Finding {
    kind
    action: fail|warn|info
    severity
    waived_reason
    key()
  }
  class Policy {
    vulnerabilities: umbrales
    licenses: allow/deny
    hygiene
    exceptions
    evaluate()
  }
  class Watch {
    repository, ref
    cron, timezone
    channels
    last_verdict
  }
  Audit "1" *-- "*" PackageAssessment
  PackageAssessment "1" *-- "*" Vulnerability
  Audit "1" *-- "*" Finding
  Policy ..> Finding : genera
  Watch ..> Audit : última ejecución
```

## Persistencia

```mermaid
erDiagram
  audits {
    uuid id PK
    timestamptz created_at
    text target_name
    text verdict
    int risk_score
    int critical
    int high
    jsonb document
  }
  policies {
    text name PK
    jsonb document
  }
  watches {
    uuid id PK
    text repository
    text cron
    jsonb channels
    timestamptz next_run_at
    timestamptz locked_until
    uuid last_audit_id
  }
  deliveries {
    uuid id PK
    uuid watch_id FK
    uuid audit_id
    text status
  }
  api_keys {
    uuid id PK
    text key_hash UK
    jsonb scopes
    timestamptz revoked_at
  }
  upstream_cache {
    text key PK
    jsonb value
    timestamptz expires_at
  }
  watches ||--o{ deliveries : "historial"
```

`Audit` es un agregado inmutable que se lee entero: se guarda como documento JSONB (con `schema_version`) y las
columnas por las que se filtra u ordena se extraen e indexan (ADR 0006). Las migraciones (Alembic) son
compatibles hacia atrás para permitir rollback de imagen sin tocar la base de datos.

## Servidor MCP

- `Server` **low-level** del SDK 2.3 con handlers por constructor (`on_list_tools`, `on_call_tool`,
  `on_list_resources`, `on_read_resource`, `on_list_prompts`...). Ver ADR 0002.
- **Registro propio** (`entrypoints/mcp/registry.py`): el low-level no valida argumentos y convierte cualquier
  excepción en un `-32603` opaco; el registro valida con Pydantic, aplica permisos y devuelve
  `CallToolResult(is_error=True)` legible, además de `structured_content` conforme al `output_schema`.
- Transporte HTTP montado en FastAPI (`/mcp`), *stateless*, con `TokenVerifier` del SDK sobre las API keys
  (ADR 0007) y protección de cabeceras Host/Origin configurable. stdio con identidad local.
- Progreso con `ctx.session.report_progress`; anotaciones `readOnlyHint`, `destructiveHint`, `idempotentHint`.

## Observabilidad y seguridad

- Logs JSON a stderr con `request_id`; acceso HTTP con método, ruta, estado y duración.
- Métricas: `depsentinel_audits_total{verdict,status}`, `depsentinel_audit_duration_seconds`,
  `depsentinel_watch_runs_total`, `depsentinel_alert_deliveries_total`, `depsentinel_http_requests_total`...
- Contenedores no-root (UID 10001), `read_only`, `cap_drop: ALL`, `no-new-privileges`; Postgres solo en red interna.
- API keys `dsk_` con 256 bits de entropía, guardadas como SHA-256; comparación por hash.
