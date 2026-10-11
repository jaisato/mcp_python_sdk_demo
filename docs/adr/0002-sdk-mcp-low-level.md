# ADR 0002 · SDK `mcp` 2.3 con `Server` low-level y registro tipado propio

## Contexto

El proyecto nace como demostración del SDK oficial de MCP para Python y debe seguir usándolo. La v2 del SDK
(2.3.0) trae el protocolo 2026-07-28 (peticiones sin sesión), compatibilidad con clientes 2025, un `Client`
unificado que también conecta en memoria y un `Server` low-level con handlers por constructor. Se verificó con un
spike antes de implementar: `Server(name, on_list_tools=..., on_call_tool=...)`, handlers `async (ctx, params)`,
`structured_content`, recursos y prompts, `ctx.session.report_progress`, `streamable_http_app()` montado en
FastAPI (cuyo *lifespan* debe arrancar `session_manager.run()`), `TokenVerifier` + `AuthSettings` y
`request.scope["user"]` dentro de los handlers, y `Client(server)` en memoria en modo moderno y `legacy`.

## Decisión

- Usar el `Server` **low-level** (no `MCPServer`), para controlar exactamente esquemas, `structured_content`,
  `is_error` y anotaciones.
- Añadir un **registro propio** (`entrypoints/mcp/registry.py`) que compensa lo que el low-level no hace: valida
  los argumentos con el modelo Pydantic de entrada (el low-level anuncia el `input_schema` pero no lo aplica),
  traduce errores de aplicación a `CallToolResult(is_error=True)` legibles (el low-level convierte cualquier
  excepción en un `-32603` opaco) y genera `output_schema` + `structured_content` desde el mismo modelo de salida
  (el `Client` del SDK valida que coincidan).
- HTTP *stateless* montado en `/mcp` de la app FastAPI; stdio con identidad local.

## Alternativas

- `MCPServer` con decoradores: menos código, pero esquemas derivados de firmas, menos control sobre errores y
  resultados, y no muestra el SDK "por debajo", que es el objetivo del repositorio.
- FastMCP: ya usado en el proyecto hermano RepoPulse; aquí se quería el SDK oficial.

## Consecuencias

- Cada herramienta es una función pequeña sobre un caso de uso, con esquemas compartidos con la API REST.
- La API del SDK marcada como provisional (middleware, contexto) no se usa; el registro solo depende de las partes
  estables (`Server`, tipos, `TokenVerifier`).
- Los tests usan el `Client` del SDK en memoria y sobre HTTP (ASGI), en ambos modos de protocolo.
