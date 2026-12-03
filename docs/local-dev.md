# Desarrollo local (WSL2 + Docker Engine)

## Requisitos

- WSL2 con Ubuntu y **Docker Engine** nativo (no hace falta Docker Desktop) con Compose v2.
- `make`. Opcional: `uv` (>= 0.11) para ejecutar herramientas fuera de contenedores y Node para MCP Inspector.
- El repositorio dentro del sistema de ficheros de WSL (`~/projects/...`), no en `/mnt/c`, por rendimiento.

> Si editas desde Windows, los ficheros pueden quedar con CRLF: `.gitattributes` normaliza al hacer commit y
> `make lf` arregla la copia de trabajo (los scripts `.sh` con CRLF no se ejecutan).

## Puesta en marcha

```bash
make bootstrap   # crea .env, construye la imagen dev, arranca Postgres, migra y crea una API key de admin
make up          # api (recarga en caliente) + scheduler
make ps          # estado
make logs        # logs de api y scheduler
```

| Servicio | URL / puerto (solo 127.0.0.1) |
|---|---|
| API REST + Swagger | http://localhost:8090/docs |
| MCP (Streamable HTTP) | http://localhost:8090/mcp |
| Salud / readiness / métricas | `/healthz`, `/readyz`, `/metrics` |
| Postgres | `localhost:5433` (`depsentinel` / `depsentinel`) |

Los puertos (8090, 5433) se eligieron para convivir con otros stacks locales. `BIND_ADDRESS=0.0.0.0` los expone
en todas las interfaces (solo en redes de confianza). Configuración por defecto en `.env.example`; tus secretos
(p. ej. `GITHUB_TOKEN`, que sube el rate limit de GitHub de 60 a 5000 peticiones/hora) en `.env`.

## Probar la API REST

```bash
export DSK=dsk_...   # la clave que imprimió bootstrap; otra: make seed
H="Authorization: Bearer $DSK"

# 1. Auditar un repositorio (rama por defecto) o una ref concreta
curl -s -X POST localhost:8090/api/v1/audits/repository -H "$H" -H 'content-type: application/json' \
  -d '{"repository":"pallets/flask","ref":"main"}' | jq '{id, verdict, risk, vulnerabilities}'

# 2. Auditar un manifiesto pegado
jq -n --rawfile c samples/manifests/requirements.txt '{filename:"requirements.txt", content:$c}' \
  | curl -s -X POST localhost:8090/api/v1/audits/manifest -H "$H" -H 'content-type: application/json' -d @- \
  | jq '{id, verdict, findings: [.findings[] | {action, title}]}'

ID=...   # id de una auditoría
curl -s localhost:8090/api/v1/audits/$ID/report.md -H "$H"
curl -s localhost:8090/api/v1/audits/$ID/report.pdf -H "$H" -o informe.pdf
curl -s localhost:8090/api/v1/audits/$ID/sbom -H "$H" | jq '.components | length'

# 3. Un paquete y una vulnerabilidad
curl -s localhost:8090/api/v1/packages/pypi/jinja2/versions/2.10 -H "$H" | jq '{verdict, license}'
curl -s localhost:8090/api/v1/packages/npm/@babel/core/versions/7.24.0 -H "$H" | jq .license
curl -s localhost:8090/api/v1/vulnerabilities/CVE-2019-10906 -H "$H" | jq '{id, severity, fixed_versions}'

# 4. Revisión de un PR (dos refs) y comparación de dos auditorías
curl -s -X POST localhost:8090/api/v1/audits/compare-refs -H "$H" -H 'content-type: application/json' \
  -d '{"repository":"pallets/flask","base_ref":"3.0.0","head_ref":"main"}' | jq .diff.updated[:5]

# 5. Políticas
curl -s localhost:8090/api/v1/policies -H "$H" | jq '.items[].name'
curl -s -X PUT localhost:8090/api/v1/policies/acme -H "$H" -H 'content-type: application/yaml' \
  --data-binary @samples/policies/company.yaml | jq .name

# 6. Vigilancia con alerta (webhook.site o cualquier receptor HTTPS público)
curl -s -X POST localhost:8090/api/v1/watches -H "$H" -H 'content-type: application/json' \
  -d '{"repository":"pallets/flask","cron":"0 7 * * 1-5","timezone":"Europe/Madrid",
       "channels":[{"type":"webhook","url":"https://webhook.site/<tu-id>"}]}' | jq '{id, next_run_at}'
curl -s -X POST localhost:8090/api/v1/watches/<id>/run -H "$H" | jq '{alerted, worsened, new_findings}'
```

Errores en formato *Problem Details* (RFC 9457), p. ej. `401` sin API key, `403` sin scope, `404`, `422`, `502`/
`503` si GitHub u OSV fallan (con `Retry-After` cuando hay rate limit).

## Probar MCP

```bash
make mcp-inspector   # abre MCP Inspector (npx); URL http://localhost:8090/mcp,
                     # transporte "Streamable HTTP", cabecera Authorization: Bearer dsk_...
make mcp-stdio       # servidor por stdio dentro del contenedor (para hosts MCP locales)
uv run depsentinel mcp-stdio --memory   # stdio sin base de datos, desde WSL
```

Configuración de VS Code, Claude Desktop y Copilot CLI en [mcp.md](mcp.md). Prueba sugerida en el chat:
*"Audita pallets/flask con la política strict y prepárame un plan de remediación"* (usa `audit_repository` y el
prompt `remediation_plan`).

## Probar la CLI

```bash
uv sync                                     # una vez (o usa: make shell)
uv run depsentinel audit samples/manifests/requirements.txt; echo "código: $?"
uv run depsentinel audit samples/manifests/requirements.txt --fail-on never -f md
uv run depsentinel audit samples/manifests/ --policy-file samples/policies/company.yaml
uv run depsentinel audit pallets/flask --ref main -f html -o flask.html
uv run depsentinel check npm lodash 4.17.15 --json
uv run depsentinel policy show strict
make audit-self                             # DepSentinel audita su propio uv.lock
```

La CLI no necesita servidor ni base de datos (contenedor en memoria). Las auditorías de directorio ignoran
`node_modules`, `vendor`, `.venv`, `fixtures`, `testdata` y carpetas ocultas.

## Tests y calidad

```bash
make test             # unitarios (segundos, sin red)
make test-integration # Postgres real (BD temporal depsentinel_it)
make cov              # unitarios + integración con cobertura de ramas (umbral 90 %)
make test-e2e         # stack completo con GitHub/OSV/deps.dev simulados y receptor de webhooks
make check            # lint + mypy + import-linter + cov (lo mismo que el CI)
```

Tras `make test-e2e`, `make up` vuelve a apuntar a las APIs reales. Ver [testing.md](testing.md).

## "Producción" en local

```bash
make prod-local       # imagen runtime + deploy/compose.prod.yaml + Caddy con TLS interno
curl -k https://localhost:8443/healthz
docker compose -p depsentinel-prod -f deploy/compose.prod.yaml -f deploy/compose.local.yaml \
  --env-file deploy/.env run --rm --no-deps api depsentinel apikey create --name local --scope admin
make prod-local-down
```

`deploy/.env` se genera con secretos aleatorios (no se versiona). Es la misma topología que en el VPS: Caddy,
api con 2 workers, scheduler, migrate, Postgres en red interna, contenedores read-only y no-root.

## Problemas frecuentes

| Síntoma | Causa y solución |
|---|---|
| `rate_limited` / 503 al auditar repos | Sin `GITHUB_TOKEN`: añádelo a `.env` y `make restart`. |
| `421 Misdirected Request` en `/mcp` | El Host no está en `MCP_ALLOWED_HOSTS` (p. ej. accedes por IP de LAN). Añádelo en `.env`. |
| El webhook se rechaza ("IP no pública") | Protección SSRF: usa una URL HTTPS pública, o `WEBHOOK_ALLOW_PRIVATE=true` solo en local. |
| `permission denied` en bind mounts | La imagen dev usa tu UID/GID (`LOCAL_UID`/`LOCAL_GID` del Makefile); reconstruye con `make build`. |
| Puerto 8090/5433 ocupado | Cambia el mapeo en `compose.yaml` o para el otro stack. |
| `container depsentinel-postgres-1 is unhealthy` tras actualizar | El volumen es de Postgres 18 y la imagen ya es la 19: `make clean && make bootstrap` (borra los datos locales). Ver «Postgres 19» en [runbook.md](runbook.md). |
