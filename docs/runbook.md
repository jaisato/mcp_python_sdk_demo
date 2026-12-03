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
   no vuelve a ejecutarse sola, y activarla (`PATCH` con `enabled: true`) responde 422 con ese motivo. Borrarla y
   crearla de nuevo con una expresión válida.

### Despliegue fallido
`deploy.sh` ya hace rollback automático. Manual: `./rollback.sh` (a la anterior) o `./rollback.sh <imagen>`.
Historial en `deploy-history.log`.

## Cambios de comportamiento al actualizar

### croniter 7.0.0: vigilancias guardadas que cambian de horario
Las expresiones habituales (`0 6 * * *`, `*/15 * * * *`, `0 7 * * 1-5`) dan las mismas fechas que con la 6.2.4,
también en los cambios de hora. Cambian estas, que la 6.2.4 dejaba guardar:

- **Paso que empieza en el máximo del campo** (`59/15 * * * *`, `0 23/6 * * *`, `0 0 31/2 * *`, `0 0 1 12/3 *` o
  `dec/3`, `0 6 * * 6/1` o `sat/1`). La 6.2.4 lo leía como `*/n` (cada 15 minutos, cada 6 horas, días impares,
  trimestral, a diario); la 7 ejecuta solo ese valor (el minuto 59, las 23:00, el día 31, diciembre, los sábados).
  **No da ningún error**: la vigilancia sigue activa con otro horario.
- **Ya no se pueden planificar**: `31/n` en un mes sin día 31 (`0 0 31/5 2 *`) y dígitos o espacios que no son
  ASCII (el dígito arábigo `٥`, un espacio de no separación). El scheduler las ejecuta una vez más y las deja sin
  próxima ejecución (ver «Una vigilancia no se ejecuta», punto 3).
- `0 * * * *` en `Australia/Lord_Howe` deja de ejecutarse a las 02:30 el día del salto de media hora (pasa de la
  01:00 a las 03:00). No requiere nada.

Antes de desplegar en un entorno la primera versión con croniter 7, listar las afectadas en su base de datos
(`$C exec postgres psql -U depsentinel`):

```sql
SELECT id, repository, cron, timezone, created_by
FROM watches, regexp_split_to_array(cron, '\s+') AS f
WHERE cron ~ '[^[:ascii:]]'
   OR f[1] ~ '(^|,)0*59/' OR f[2] ~ '(^|,)0*23/' OR f[3] ~ '(^|,)0*31/'
   OR f[4] ~* '(^|,)(0*12|dec)/' OR f[5] ~* '(^|,)(0*6|sat)/';
```

Sin filas no hay nada que hacer. Cada fila se borra y se crea de nuevo **antes de desplegar** con la expresión que
dice lo que hacía (`*/15 * * * *`, `0 */6 * * *`, `0 6 * * *`...), que da las mismas fechas en las dos versiones.
El cron de una vigilancia no se puede editar, y la nueva parte sin auditoría previa: en su primera ejecución vuelve
a avisar de los hallazgos que bloquean o avisan.

### Postgres 19: un volumen de la 18 no arranca
`compose.yaml`, `deploy/compose.prod.yaml`, la imagen de copias (`deploy/backup`) y el CI usan `postgres:19-alpine`.
La imagen guarda los datos en `/var/lib/postgresql/<versión>/docker`: sobre un volumen creado con la 18, el
contenedor de la 19 sale con código 1 («there appears to be PostgreSQL data in: /var/lib/postgresql/18/docker»),
se reinicia en bucle y Compose lo da por `unhealthy`. No toca los datos: con `postgres:18-alpine` arrancan como antes.

**Desarrollo.** Recrear el volumen (se pierden los datos locales; `make bootstrap` da otra API key):

```bash
make clean && make bootstrap
```

Con `make prod-local`: `make prod-local-down && docker volume rm depsentinel-prod_pgdata`.

**Un servidor con datos.** Volcado con la 18 y restauración en la 19, con parada. Con la versión anterior todavía
desplegada:

```bash
$C stop api scheduler
$C exec -T postgres sh -c 'pg_dump -Fc -U "$POSTGRES_USER" "$POSTGRES_DB"' > depsentinel-pg18.dump
$C exec -T postgres pg_restore --list < depsentinel-pg18.dump | grep -c 'TABLE DATA'   # una por tabla: hoy, 7
$C down                               # para todo; los volúmenes siguen
docker volume rm depsentinel_pgdata   # solo con el volcado comprobado y copiado fuera del servidor
```

Desplegar la versión nueva (Actions → Deploy, o `./deploy.sh <imagen>`): Postgres 19 arranca con el volumen vacío y
`migrate` crea el esquema. Después:

```bash
$C stop api scheduler
$C exec -T postgres sh -c 'pg_restore --clean --if-exists --no-owner -U "$POSTGRES_USER" -d "$POSTGRES_DB"' \
  < depsentinel-pg18.dump
$C run --rm migrate
$C start api scheduler
$C build backup && $C up -d backup    # deploy.sh no reconstruye la imagen de copias: seguiría con pg_dump 18
$C exec backup backup.sh              # primera copia con la 19
```

Si se desplegó sin vaciar el volumen, `deploy.sh` falla en `migrate` («dependency failed to start») y su rollback
tampoco levanta Postgres, porque `compose.prod.yaml` ya pide la 19. Volver a la 18 a mano y empezar por el volcado:
`sed -i 's/postgres:19-alpine/postgres:18-alpine/' compose.prod.yaml && $C up -d --wait postgres`.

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
  $C exec -e CONFIRM_RESTORE=yes backup restore.sh prod/depsentinel-20261011T031500Z.dump
  $C start api scheduler
  ```
- Probar la restauración al menos trimestralmente en un entorno aparte.
- `deploy.sh` no reconstruye la imagen de copias. Tras un cambio en `backup/` (scripts o versión de Postgres):
  `$C build backup && $C up -d backup`.

### Purgar la caché de fuentes externas
El scheduler purga las entradas caducadas cada hora. Forzar todo: `TRUNCATE upstream_cache;`.
