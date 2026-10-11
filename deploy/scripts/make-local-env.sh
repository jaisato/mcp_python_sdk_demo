#!/usr/bin/env bash
# Genera el .env de la "producción local" (make prod-local) con secretos aleatorios.
set -Eeuo pipefail

target="${1:?Uso: make-local-env.sh <fichero>}"
if [[ -e "$target" ]]; then
  echo "Ya existe $target; no se sobrescribe." >&2
  exit 0
fi

rand() {
  python3 -c 'import secrets; print(secrets.token_hex(24))'
}

pg_password="$(rand)"
umask 077
cat > "$target" <<EOF
# Generado por deploy/scripts/make-local-env.sh para 'make prod-local'. NO usar en un servidor real.
APP_ENV=prod
LOG_LEVEL=INFO
LOG_JSON=true
DOMAIN=localhost
PUBLIC_BASE_URL=https://localhost:8443
ACME_EMAIL=ops@example.com
HTTP_PORT=8880
HTTPS_PORT=8443
IMAGE=depsentinel:local
POSTGRES_USER=depsentinel
POSTGRES_PASSWORD=${pg_password}
POSTGRES_DB=depsentinel
DATABASE_URL=postgresql+asyncpg://depsentinel:${pg_password}@postgres:5432/depsentinel
GITHUB_TOKEN=
WEBHOOK_SIGNING_SECRET=$(rand)
WEBHOOK_ALLOW_PRIVATE=false
MCP_ALLOWED_HOSTS=*
LOCAL_PRINCIPAL_SCOPES=audits:read
WATCH_MIN_INTERVAL_MINUTES=15
SCHEDULER_INTERVAL_SECONDS=30
METRICS_TOKEN=$(rand)
EOF
echo "Creado $target"
