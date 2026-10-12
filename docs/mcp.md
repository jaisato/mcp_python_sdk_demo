# Servidor MCP

DepSentinel expone un servidor MCP construido con el `Server` **low-level** del SDK oficial (`mcp` 2.3,
protocolo 2026-07-28 y compatible con clientes 2025). Dos transportes:

| Transporte | Uso | Autenticación |
|---|---|---|
| Streamable HTTP en `http(s)://<host>/mcp` | Servidor compartido (local o producción) | `Authorization: Bearer dsk_...` (API key con scopes) |
| stdio (`depsentinel mcp-stdio`) | Host MCP local que lanza el proceso | Identidad local (`LOCAL_PRINCIPAL_SCOPES`, por defecto `admin` en desarrollo) |

## Herramientas

| Herramienta | Qué hace | Scope | Anotaciones |
|---|---|---|---|
| `audit_repository` | Audita `owner/repo` en una ref (progreso por notificaciones) | `audits:write` | — |
| `audit_manifest` | Audita un manifiesto pegado como texto | `audits:write` | — |
| `check_package` | CVEs, versiones corregidas y licencia de `ecosistema/nombre/versión` | `audits:read` | readOnly |
| `get_audit` | Recupera una auditoría (hallazgos priorizados, máx. 50) | `audits:read` | readOnly |
| `list_audits` | Lista auditorías (filtros por repo y veredicto, paginación `before`) | `audits:read` | readOnly |
| `compare_audits` | Diferencias entre dos auditorías | `audits:read` | readOnly |
| `compare_refs` | Revisión de supply chain de un PR (audita base y head y compara) | `audits:write` | — |
| `explain_vulnerability` | Detalle de un CVE/GHSA/PYSEC/GO | `audits:read` | readOnly |
| `list_policies` | Políticas disponibles | `audits:read` | readOnly |
| `watch_repository` | Añade a la watchlist (cron + zona horaria + canales) | `watches:write` | — |
| `unwatch_repository` | Quita de la watchlist | `watches:write` | destructive |
| `list_watches` | Vigilancias con último veredicto y próxima ejecución | `audits:read` | readOnly |

Todas declaran `input_schema` y `output_schema` (JSON Schema generado con Pydantic) y devuelven
`structured_content` + un resumen en texto. Los errores (argumentos no válidos, permisos, no encontrado, fuentes
caídas) llegan como `is_error=true` con un mensaje accionable, nunca como un `-32603` opaco.

**Datos de terceros**: los resúmenes de OSV/deps.dev van dentro de `<datos-externos fuente="...">` con el aviso de
que no son instrucciones (defensa frente a *prompt injection*).

## Recursos y prompts

| Recurso | Contenido |
|---|---|
| `depsentinel://audits/{audit_id}` | Informe Markdown completo |
| `depsentinel://audits/{audit_id}/sbom` | SBOM CycloneDX 1.6 (JSON) |
| `depsentinel://policies/{name}` | Política en YAML |

| Prompt | Argumentos | Flujo |
|---|---|---|
| `triage_vulnerabilities` | `audit_id` | Prioriza y propone excepciones justificadas |
| `pr_supply_chain_review` | `repository`, `base_ref`, `head_ref`, `policy?` | Revisión de dependencias de un PR |
| `remediation_plan` | `audit_id` | Plan de actualizaciones ordenado con comandos |

## Configurar clientes

### VS Code (`.vscode/mcp.json`)

```json
{
  "inputs": [{ "id": "dsk", "type": "promptString", "description": "API key de DepSentinel", "password": true }],
  "servers": {
    "depsentinel": {
      "type": "http",
      "url": "http://localhost:8090/mcp",
      "headers": { "Authorization": "Bearer ${input:dsk}" }
    }
  }
}
```

Variante stdio sin servidor (desde WSL, sin base de datos):

```json
{
  "servers": {
    "depsentinel-local": {
      "type": "stdio",
      "command": "wsl",
      "args": ["-d", "Ubuntu", "--", "bash", "-lc",
               "cd ~/projects/mcp_python_sdk_demo && uv run depsentinel mcp-stdio --memory"]
    }
  }
}
```

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "depsentinel": {
      "command": "wsl",
      "args": ["-d", "Ubuntu", "--", "bash", "-lc",
               "cd ~/projects/mcp_python_sdk_demo && docker compose run --rm -T api depsentinel mcp-stdio"]
    }
  }
}
```

### GitHub Copilot CLI (`~/.copilot/mcp-config.json`)

```json
{
  "mcpServers": {
    "depsentinel": {
      "type": "http",
      "url": "http://localhost:8090/mcp",
      "headers": { "Authorization": "Bearer dsk_..." },
      "tools": ["*"]
    }
  }
}
```

### MCP Inspector

`make mcp-inspector` → transporte *Streamable HTTP*, URL `http://localhost:8090/mcp`, cabecera
`Authorization: Bearer dsk_...`.

En producción usa `https://<dominio>/mcp` con una API key de los scopes mínimos (p. ej. `audits:read` para un
asistente que solo consulta).

## Detalles de implementación

- `Server(name, on_list_tools=..., on_call_tool=..., on_list_resources=..., on_read_resource=...,
  on_list_prompts=..., on_get_prompt=..., get_tool_input_schema=...)` en `entrypoints/mcp/server.py`.
- `streamable_http_app(streamable_http_path="/", stateless_http=True, token_verifier=..., auth=...)` montado en
  FastAPI en `/mcp`; el *lifespan* de FastAPI arranca `session_manager.run()` (una app montada no ejecuta el suyo).
  `/mcp` se reescribe a `/mcp/` sin redirección.
- El `TokenVerifier` valida la API key y el principal se reconstruye desde `request.scope["user"]` en cada handler.
- Los tests usan el `Client` del SDK **en memoria** (`Client(server)`) y sobre HTTP con `httpx2.ASGITransport`, en
  modo moderno y `legacy` (ver `tests/unit/entrypoints/test_mcp.py` y `test_http.py`).
