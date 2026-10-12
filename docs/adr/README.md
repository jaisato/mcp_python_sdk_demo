# Registro de decisiones de arquitectura (ADR)

Formato: contexto, decisión, alternativas y consecuencias. Estado de todas: **aceptada** (v2.0.0).

| ADR | Decisión |
|---|---|
| [0001](0001-arquitectura-hexagonal.md) | Arquitectura hexagonal con contratos verificados por import-linter |
| [0002](0002-sdk-mcp-low-level.md) | SDK `mcp` 2.3 con `Server` low-level y registro tipado propio |
| [0003](0003-osv-y-deps-dev.md) | OSV.dev para vulnerabilidades y deps.dev para licencias |
| [0004](0004-auditoria-sincrona-y-scheduler.md) | Auditorías síncronas y scheduler con `FOR UPDATE SKIP LOCKED` (sin colas) |
| [0005](0005-informes-bajo-demanda.md) | Informes generados bajo demanda (Jinja2, WeasyPrint, python-docx), sin pandoc ni almacenamiento |
| [0006](0006-postgres-jsonb.md) | Postgres con el agregado `Audit` como documento JSONB |
| [0007](0007-api-keys-token-verifier.md) | API keys con scopes, integradas como `TokenVerifier` del SDK |
| [0008](0008-vps-compose-caddy.md) | Producción en VPS con Docker Compose y Caddy |
| [0009](0009-ruptura-v1.md) | Ruptura limpia con la demo v1 |
