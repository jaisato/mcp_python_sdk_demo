# ADR 0009 · Ruptura limpia con la demo v1

## Contexto

La v1 era una demo: dos servidores MCP (GitHub y conversor de documentos) lanzados como subproceso por cada
petición desde un gateway FastAPI, con `mcp<2`, sin persistencia ni autenticación. Su API no tiene usuarios que
dependan de ella.

## Decisión

Publicar DepSentinel como **v2.0.0** sustituyendo por completo la demo, sin capa de compatibilidad. Se documenta
la transición en `MIGRATION.md` y se reaprovecha lo valioso: la validación de `owner/repo` contra reescritura de
rutas (ahora `RepositorySlug`/`validate_git_ref` en el dominio, con sus tests de regresión), el cliente de GitHub
y la conversión de documentos (ahora informes de auditoría).

## Consecuencias

- Código y dependencias mucho más limpios (sin pandoc, LibreOffice ni `mcp<2`).
- Quien usara los endpoints `/github/*` o `/documents/convert` debe migrar (ver MIGRATION.md).
- La rama `origin/claude/sleepy-newton-v7peem` no se fusiona: sus ideas (límite de tamaño, puertos en loopback,
  suelos de dependencias) quedan cubiertas por el nuevo diseño.
