#!/usr/bin/env bash
# Despliegue en el VPS: pull de la imagen, migraciones, arranque con espera de salud, smoke test y rollback
# automático a la imagen anterior si algo falla.
#
# Las migraciones deben ser compatibles hacia atrás (expand/contract): el rollback vuelve a la imagen anterior,
# pero no degrada la base de datos.
set -Eeuo pipefail

COMPOSE_FILE="compose.prod.yaml"
NEW_IMAGE="${1:?Uso: ./deploy.sh <imagen>}"
WORKDIR="${DEPSENTINEL_DIR:-/opt/depsentinel}"
HISTORY_FILE="deploy-history.log"
STATE_FILE=".deployed_image"
SERVICES=(api scheduler migrate)

log() {
  printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

compose() {
  docker compose -f "$COMPOSE_FILE" "$@"
}

require_runtime_files() {
  if [[ "$(pwd)" != "$WORKDIR" ]]; then
    log "Este script debe ejecutarse desde $WORKDIR"
    return 1
  fi
  if [[ ! -f .env ]]; then
    log "Falta .env con los secretos del servidor"
    return 1
  fi
  local mode
  mode="$(stat -c '%a' .env)"
  if [[ "$mode" != "600" ]]; then
    log ".env debe tener permisos 600; permisos actuales: $mode"
    return 1
  fi
  if ! printf '%s' "$NEW_IMAGE" | grep -Eq '^[a-z0-9.:/_-]+(:[A-Za-z0-9._-]+|@sha256:[a-f0-9]{64})$'; then
    log "Referencia de imagen no válida: $NEW_IMAGE"
    return 1
  fi
}

smoke_check() {
  local attempt
  for attempt in $(seq 1 30); do
    if compose exec -T api curl -fsS http://127.0.0.1:8090/readyz >/dev/null; then
      log "API lista (readyz)"
      return 0
    fi
    log "API aún no lista (${attempt}/30)"
    sleep 2
  done
  return 1
}

start_with() {
  export IMAGE="$1"
  compose pull "${SERVICES[@]}" || return
  compose run --rm migrate || return
  compose up -d --remove-orphans --wait --wait-timeout 180 || return
  smoke_check
}

main() {
  require_runtime_files

  local previous=""
  if [[ -f "$STATE_FILE" ]]; then
    previous="$(<"$STATE_FILE")"
  fi

  log "Desplegando $NEW_IMAGE (anterior: ${previous:-ninguna})"
  if ! start_with "$NEW_IMAGE"; then
    log "El despliegue falló"
    if [[ -n "$previous" ]] && start_with "$previous"; then
      log "Rollback automático a $previous completado"
    else
      log "Rollback no disponible o fallido: revisa 'docker compose -f $COMPOSE_FILE logs'"
    fi
    return 1
  fi

  printf '%s\n' "$NEW_IMAGE" > "$STATE_FILE"
  printf '%s image=%s previous=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$NEW_IMAGE" "${previous:-none}" >> "$HISTORY_FILE"
  docker image prune -f --filter "until=168h" >/dev/null
  log "Despliegue completado"
}

main "$@"
