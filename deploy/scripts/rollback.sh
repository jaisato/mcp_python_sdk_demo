#!/usr/bin/env bash
# Rollback manual: vuelve a la imagen indicada o a la anterior registrada en deploy-history.log.
# No degrada migraciones (expand/contract).
set -Eeuo pipefail

COMPOSE_FILE="compose.prod.yaml"
WORKDIR="${DEPSENTINEL_DIR:-/opt/depsentinel}"
HISTORY_FILE="deploy-history.log"
STATE_FILE=".deployed_image"

log() {
  printf '[%s] %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$*"
}

previous_image() {
  if [[ ! -f "$HISTORY_FILE" ]]; then
    log "No existe $HISTORY_FILE y no se indicó imagen"
    return 1
  fi
  # Último despliegue correcto: su campo previous= es la imagen a la que volver.
  awk '
    / image=/ && !/ rollback=/ { line = $0 }
    END {
      n = split(line, fields, " ")
      for (i = 1; i <= n; i++) {
        if (fields[i] ~ /^previous=/) {
          sub(/^previous=/, "", fields[i])
          if (fields[i] != "" && fields[i] != "none") { print fields[i]; exit 0 }
        }
      }
      exit 1
    }
  ' "$HISTORY_FILE"
}

main() {
  if [[ "$(pwd)" != "$WORKDIR" ]]; then
    log "Este script debe ejecutarse desde $WORKDIR"
    return 1
  fi
  local image="${1:-}"
  if [[ -z "$image" ]]; then
    image="$(previous_image)"
  fi
  log "Volviendo a $image"
  export IMAGE="$image"
  docker compose -f "$COMPOSE_FILE" pull api scheduler
  docker compose -f "$COMPOSE_FILE" up -d --remove-orphans --wait --wait-timeout 180
  docker compose -f "$COMPOSE_FILE" exec -T api curl -fsS http://127.0.0.1:8090/readyz >/dev/null
  printf '%s\n' "$image" > "$STATE_FILE"
  printf '%s image=%s rollback=true\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$image" >> "$HISTORY_FILE"
  log "Rollback completado"
}

main "$@"
