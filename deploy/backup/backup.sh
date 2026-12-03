#!/usr/bin/env bash
# Backup lógico diario de Postgres (pg_dump -Fc) a un bucket S3 compatible, con retención.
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

  # dump_file no es local: el trap EXIT se ejecuta al salir del script, ya fuera de main, y con "set -u" una
  # variable local daba "unbound variable" (salida 1 tras un backup correcto y el volcado temporal sin borrar).
  local timestamp prefix object_key retention_days cutoff_epoch
  timestamp="$(date -u +%Y%m%dT%H%M%SZ)"
  prefix="${BACKUP_PREFIX:-prod}"
  prefix="${prefix#/}"
  prefix="${prefix%/}"
  # El mktemp de BusyBox (la imagen es Alpine) exige que la plantilla termine en XXXXXX.
  dump_file="$(mktemp "/tmp/depsentinel-${timestamp}.dump.XXXXXX")"
  object_key="${prefix}/depsentinel-${timestamp}.dump"
  retention_days="${BACKUP_RETENTION_DAYS:-14}"
  cutoff_epoch="$(date -u -d "@$(( $(date -u +%s) - retention_days * 86400 ))" +%s)"
  trap 'rm -f "$dump_file"' EXIT

  log "Creando backup lógico de $PGDATABASE"
  pg_dump -Fc -f "$dump_file"

  log "Subiendo a s3://$BACKUP_S3_BUCKET/$object_key"
  aws s3 cp "$dump_file" "s3://$BACKUP_S3_BUCKET/$object_key" --endpoint-url "$BACKUP_S3_ENDPOINT_URL"

  log "Eliminando backups de más de $retention_days días"
  local object_date object_time _size object_path object_epoch
  while read -r object_date object_time _size object_path; do
    [[ -n "${object_path:-}" ]] || continue
    object_epoch="$(date -u -d "${object_date} ${object_time}" +%s)"
    if (( object_epoch < cutoff_epoch )); then
      aws s3 rm "s3://$BACKUP_S3_BUCKET/$object_path" --endpoint-url "$BACKUP_S3_ENDPOINT_URL"
    fi
  done < <(aws s3 ls "s3://$BACKUP_S3_BUCKET/$prefix/" --recursive --endpoint-url "$BACKUP_S3_ENDPOINT_URL" || true)

  if [[ -n "${BACKUP_HEARTBEAT_URL:-}" ]]; then
    curl -fsS --retry 3 "$BACKUP_HEARTBEAT_URL" >/dev/null
  fi
  log "Backup completado"
}

main "$@"
