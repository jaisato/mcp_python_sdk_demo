# Despliegue

## Topología

Un VPS Ubuntu con Docker Compose y Caddy (ver diagrama de contenedores en [architecture.md](architecture.md)):

- **caddy**: TLS automático (Let's Encrypt), HSTS y cabeceras de seguridad, límite de 5 MB por petición,
  `/metrics` no publicado, sin buffer para el SSE de MCP.
- **api**: uvicorn con 2 workers (`--proxy-headers`), REST + MCP en `/mcp`.
- **scheduler**: watchlist. Puede tener varias réplicas (`FOR UPDATE SKIP LOCKED` + lease).
- **migrate**: `depsentinel db upgrade` antes de arrancar api y scheduler.
- **postgres**: solo en la red `internal` (sin salida a Internet).
- **backup**: `pg_dump` diario (03:15) a un bucket S3 compatible con retención.

Todos los contenedores de la app son no-root (UID 10001), `read_only`, sin capabilities y con
`no-new-privileges`. Ficheros en `deploy/`.

## Pipeline

```mermaid
flowchart LR
  pr["PR"] --> ci["CI<br/>lint · tipos · arquitectura · tests · e2e · Trivy · gitleaks · pip-audit · dogfooding"]
  ci --> main["merge a main"]
  main --> rel["Release<br/>imagen GHCR sha-*, main (+ semver con tags)<br/>release-please"]
  rel --> stg["Deploy staging<br/>(automático)"]
  stg -.-> prod["Deploy production<br/>(workflow_dispatch + aprobación)"]
```

- `release.yml`: publica `ghcr.io/jaisato/mcp_python_sdk_demo:{sha-xxxxxxx,main}` (y `X.Y.Z`, `X.Y` con tags),
  con procedencia y SBOM de BuildKit. La atestación de GitHub solo se genera si el repo es público (no existe en
  repos privados de cuenta personal). release-please abre/actualiza la *release PR* con el CHANGELOG.
- `deploy.yml` → `deploy-environment.yml`: copia `compose.prod.yaml`, `Caddyfile`, scripts y backup por SSH y
  ejecuta `deploy.sh <imagen>`; después hace un smoke público a `https://$DOMAIN/readyz`. Si el entorno no tiene
  sus secretos, el job lo anuncia con un *notice* y termina en verde sin hacer nada.
- Production: Actions → Deploy → *Run workflow* → `environment=production` (opcional: imagen exacta, mejor por
  digest). El GitHub Environment `production` debe tener revisores obligatorios.

## Preparar un servidor (una vez)

1. Crear el VPS con `deploy/cloud-init.yaml` (sustituye la clave pública de `deploy`). Instala Docker, ufw
   (22/80/443), fail2ban, actualizaciones automáticas y crea `/opt/depsentinel`.
2. DNS: registro A/AAAA del dominio al VPS.
3. En el servidor, como `deploy`:
   ```bash
   cd /opt/depsentinel
   # copia deploy/.env.prod.example como .env y rellénalo (secretos con: openssl rand -hex 32)
   chmod 600 .env
   # el paquete GHCR es privado mientras el repo lo sea: login con un PAT de solo lectura (read:packages)
   echo "$PAT" | docker login ghcr.io -u jaisato --password-stdin
   ```
4. En GitHub (Settings → Environments), crear `staging` y `production`:
   - Secretos: `SSH_HOST`, `SSH_USER` (`deploy`), `SSH_PRIVATE_KEY`, `SSH_KNOWN_HOSTS` (`ssh-keyscan -H <host>`).
   - Variable: `DOMAIN`.
   - `production`: *Required reviewers* (y opcionalmente restringir a la rama `main`).
5. Settings → Actions → General → *Allow GitHub Actions to create and approve pull requests* (lo necesita
   release-please). Opcional: secreto `RELEASE_PLEASE_TOKEN` (PAT fine-grained o GitHub App) para que el tag que crea
   release-please dispare también la publicación de la imagen semver.
6. Primer despliegue: Actions → Deploy → Run workflow (`staging`), o en el servidor
   `./deploy.sh ghcr.io/jaisato/mcp_python_sdk_demo:sha-xxxxxxx`.
7. Crear la API key de administración:
   ```bash
   docker compose -f compose.prod.yaml run --rm --no-deps api depsentinel apikey create --name admin --scope admin
   ```

## `deploy.sh`

1. Comprueba que se ejecuta en `/opt/depsentinel`, que `.env` existe con permisos `600` y que la referencia de
   imagen es válida.
2. `pull` de api/scheduler/migrate, `run --rm migrate`, `up -d --wait` (healthchecks) y smoke a `/readyz`
   desde dentro del contenedor.
3. Si algo falla, **rollback automático** a la imagen anterior (`.deployed_image`). Las migraciones son
   expand/contract, así que la imagen anterior funciona con el esquema nuevo.
4. Registra cada despliegue en `deploy-history.log`. `rollback.sh [imagen]` vuelve manualmente a la anterior.

## Probar la producción sin VPS

```bash
make prod-local     # imagen runtime + compose.prod.yaml + compose.local.yaml, Caddy con TLS interno
curl -k https://localhost:8443/healthz
curl -k -o /dev/null -w '%{http_code}\n' https://localhost:8443/metrics   # 404: no se publica
make prod-local-down
```

En CI también se validan `compose.prod.yaml` (`docker compose config`), el `Caddyfile` (`caddy validate`), los
scripts (`shellcheck`) y los Dockerfiles (`hadolint`).

## Variables de entorno de producción

Ver `deploy/.env.prod.example`. La app **se niega a arrancar** en `APP_ENV=prod` si `WEBHOOK_SIGNING_SECRET` es el
de ejemplo o tiene menos de 32 caracteres, si `PUBLIC_BASE_URL` no es `https://...` o si
`WEBHOOK_ALLOW_PRIVATE=true`. `MCP_ALLOWED_HOSTS=*` desactiva la comprobación de Host del SDK porque Caddy ya
solo enruta el dominio configurado.
