#!/usr/bin/env bash
# Restaura un dump de S3. Destructivo: exige CONFIRM_RESTORE=yes y con api/scheduler parados.
#   docker compose -f compose.prod.yaml stop api scheduler
#   docker compose -f compose.prod.yaml exec -e CONFIRM_RESTORE=yes backup restore.sh prod/depsentinel-<fecha>.dump
set -Eeuo pipefail

log() {
  printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

require_env() {
  local name="$1"
  if [[ -z "${!name:-}" ]]; then
    log "Falta la variable $name"
    return 1
  fi
}

main() {
  local object_key="${1:?Uso: restore.sh <clave-s3-del-dump>}"
  if [[ "${CONFIRM_RESTORE:-}" != "yes" ]]; then
    log "Restauración bloqueada: exporta CONFIRM_RESTORE=yes"
    return 1
  fi
  local name
  for name in POSTGRES_USER POSTGRES_PASSWORD POSTGRES_DB BACKUP_S3_ENDPOINT_URL BACKUP_S3_BUCKET \
    BACKUP_S3_ACCESS_KEY_ID BACKUP_S3_SECRET_ACCESS_KEY; do
    require_env "$name"
  done

  export PGHOST="${PGHOST:-postgres}"
  export PGUSER="$POSTGRES_USER"
  export PGPASSWORD="$POSTGRES_PASSWORD"
  export PGDATABASE="$POSTGRES_DB"
  export AWS_ACCESS_KEY_ID="$BACKUP_S3_ACCESS_KEY_ID"
  export AWS_SECRET_ACCESS_KEY="$BACKUP_S3_SECRET_ACCESS_KEY"
  export AWS_DEFAULT_REGION="${BACKUP_S3_REGION:-us-east-1}"

  # dump_file no es local: lo usa el trap EXIT, que se ejecuta ya fuera de main.
  dump_file="$(mktemp /tmp/depsentinel-restore.dump.XXXXXX)"
  trap 'rm -f "$dump_file"' EXIT

  log "Descargando s3://$BACKUP_S3_BUCKET/$object_key"
  aws s3 cp "s3://$BACKUP_S3_BUCKET/$object_key" "$dump_file" --endpoint-url "$BACKUP_S3_ENDPOINT_URL"

  log "Restaurando $PGDATABASE"
  pg_restore --clean --if-exists --no-owner -d "$PGDATABASE" "$dump_file"
  log "Restauración completada; arranca de nuevo api y scheduler"
}

main "$@"
