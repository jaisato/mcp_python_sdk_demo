# Runbook de operación

Comandos desde `/opt/depsentinel` en el servidor (`C="docker compose -f compose.prod.yaml"`).

## Salud

| Comprobación | Cómo |
|---|---|
| Liveness | `curl -fsS https://$DOMAIN/healthz` |
| Readiness (Postgres) | `curl -fsS https://$DOMAIN/readyz` (503 si la BD no responde) |
| Contenedores | `$C ps` |
| Logs (JSON) | `$C logs -f --since 15m api scheduler` · filtrar: `... | jq 'select(.level=="error")'` |
| Métricas | dentro del servidor: `$C exec api curl -s localhost:8090/metrics` (con `-H "Authorization: Bearer $METRICS_TOKEN"` si está definido) |
| Último ciclo del scheduler | métrica `depsentinel_scheduler_last_tick_timestamp` o `SCHEDULER_HEARTBEAT_URL` (healthchecks.io) |

## Alertas sugeridas

| Señal | Umbral | Acción |
|---|---|---|
| `/readyz` != 200 | 2 min | Ver "Base de datos no disponible" |
| Sin heartbeat del scheduler | 5 min | `$C logs scheduler`; `$C restart scheduler` |
| `depsentinel_alert_deliveries_total{outcome="failed"}` crece | 3 en 1 h | Ver "Alertas que no llegan" |
| `depsentinel_audits_total{status="degraded"}` crece | > 20 % | Ver "Fuentes externas caídas" |
| `depsentinel_http_requests_total{status=~"5.."}` | > 1 % | Logs de api con `request_id` |

## Incidencias

### Base de datos no disponible
1. `$C ps postgres` y `$C logs --tail 100 postgres`.
2. Espacio en disco: `df -h` (`/var/lib/docker`). Purga imágenes viejas: `docker image prune -f`.
3. `$C restart postgres` y comprobar `/readyz`.

### Fuentes externas caídas o rate limit (auditorías `degraded`, 502/503)
1. Logs: `$C logs api | jq 'select(.msg|test("github|osv|deps.dev"))'`.
2. GitHub `rate_limited`: comprobar `GITHUB_TOKEN` en `.env` (validez y permisos) y reiniciar api/scheduler.
3. OSV/deps.dev caídos: las auditorías siguen (degradadas, nunca `pass`); la caché (`upstream_cache`) amortigua.
   No hace falta intervenir salvo que dure: revisar https://status.osv.dev.

### Alertas que no llegan
1. Historial: `GET /api/v1/watches/{id}/deliveries` (estado y error de cada envío).
2. "IP no pública": el destino resuelve a una IP privada (protección SSRF). Usar un endpoint público.
3. Receptor: verificar la firma con `WEBHOOK_SIGNING_SECRET` (HMAC-SHA256 de `"{timestamp}.{body}"`, cabeceras
   `X-DepSentinel-Timestamp` y `X-DepSentinel-Signature`).
4. Forzar una ejecución: `POST /api/v1/watches/{id}/run`.

### Una vigilancia no se ejecuta
1. `GET /api/v1/watches/{id}`: `enabled`, `next_run_at`, `last_error`.
2. Si el scheduler murió a mitad, el *lease* (`SCHEDULER_LEASE_MINUTES`, 15 por defecto) caduca y otra ejecución la
   retoma. Para liberarla antes:
   `$C exec postgres psql -U depsentinel -c "UPDATE watches SET locked_until = NULL WHERE id = '<id>'"`.
3. `next_run_at: null` con `last_error` «no se puede planificar el cron…»: la expresión guardada ya no se acepta
   (p. ej. tras actualizar croniter). El scheduler la deja sin próxima ejecución y lo registra como error con su id;
   no vuelve a ejecutarse sola. Borrarla y crearla de nuevo con una expresión válida.

### Despliegue fallido
`deploy.sh` ya hace rollback automático. Manual: `./rollback.sh` (a la anterior) o `./rollback.sh <imagen>`.
Historial en `deploy-history.log`.

## Tareas periódicas

### Rotar una API key
```bash
$C run --rm --no-deps api depsentinel apikey create --name ci-2027 --scope audits:read --expires-days 365
$C run --rm --no-deps api depsentinel apikey list
$C run --rm --no-deps api depsentinel apikey revoke <id-antigua>
```

### Rotar `WEBHOOK_SIGNING_SECRET`
Coordinar con los receptores (aceptar ambos secretos durante la ventana), cambiar `.env` y `$C up -d api scheduler`.

### Backups
- Automáticos a las 03:15 (UTC) con retención `BACKUP_RETENTION_DAYS`. Lanzar uno ahora:
  `$C exec backup backup.sh`.
- Restaurar (destructivo):
  ```bash
  $C stop api scheduler
  $C run --rm -e CONFIRM_RESTORE=yes backup restore.sh prod/depsentinel-20261011T031500Z.dump
  $C start api scheduler
  ```
- Probar la restauración al menos trimestralmente en un entorno aparte.

### Purgar la caché de fuentes externas
El scheduler purga las entradas caducadas cada hora. Forzar todo: `TRUNCATE upstream_cache;`.
