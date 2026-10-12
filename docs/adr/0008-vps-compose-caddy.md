# ADR 0008 · Producción en un VPS con Docker Compose y Caddy

## Contexto

Producto pequeño (una API, un scheduler, Postgres) con un solo equipo. Se quiere TLS automático, despliegues
reproducibles por imagen, rollback y backups, con coste y complejidad bajos. Mismo patrón que el proyecto
hermano RepoPulse.

## Decisión

- Imagen única multi-stage publicada en **GHCR** (`sha-*`, `main`, semver), no-root y read-only.
- **Docker Compose** en un VPS Ubuntu aprovisionado con `cloud-init` (ufw, fail2ban, actualizaciones automáticas,
  SSH solo con clave). **Caddy** como proxy con ACME, HSTS y `/metrics` oculto.
- GitHub Actions: `staging` automático tras cada imagen de `main`; `production` por `workflow_dispatch` con un
  GitHub Environment con revisores. `deploy.sh` hace pull, migraciones, `up --wait`, smoke y rollback automático.
- Backups `pg_dump` diarios a S3 compatible. `make prod-local` reproduce la topología en local con TLS interno.

## Alternativas

- Kubernetes/PaaS: más capacidad de la necesaria y más operación.
- Despliegue por `git pull` en el servidor: no reproducible ni con rollback por imagen.

## Consecuencias

- Un solo nodo (sin alta disponibilidad); la API y el scheduler escalan con réplicas si hiciera falta.
- Mientras el repositorio sea privado, el servidor necesita `docker login ghcr.io` con un token de solo lectura, y
  no hay atestaciones de GitHub (solo la procedencia/SBOM de BuildKit en la imagen).
