# ADR 0006 · Postgres con el agregado `Audit` como documento JSONB

## Contexto

Una auditoría es un agregado inmutable con cientos de paquetes, vulnerabilidades y hallazgos que siempre se lee
entero (informes, comparaciones). Los listados filtran por objetivo, veredicto y fecha. Las vigilancias necesitan
bloqueo de filas para el scheduler.

## Decisión

- **Postgres 18** con SQLAlchemy 2 async (asyncpg) y **Alembic** (migraciones escritas a mano, probadas
  arriba/abajo/arriba en CI).
- `audits.document` es el agregado serializado (`application/codec.py`, con `schema_version`) y las columnas
  `target_name`, `verdict`, `created_at`, contadores por severidad y riesgo se extraen e indexan para los listados
  (que no cargan el documento).
- Políticas personalizadas como JSONB; vigilancias, API keys y entregas en tablas normales; caché de fuentes
  externas en `upstream_cache` con `expires_at`.
- Implementación en memoria del mismo puerto (`UnitOfWork`) para la CLI y los tests.

## Alternativas

- Modelo totalmente normalizado (paquetes, vulnerabilidades, hallazgos en tablas): muchas filas por auditoría y
  joins para leerla entera, sin consultas que lo justifiquen.
- Redis para la caché: una pieza más; Postgres ya está y la caché tolera su latencia.

## Consecuencias

- Escritura y lectura de una auditoría en una sola fila; listados rápidos por índices.
- Cambios del modelo requieren mantener la compatibilidad del documento (`schema_version`).

## Actualizaciones

- 2026-12: Postgres 19 en desarrollo, CI, producción y la imagen de copias. La decisión no cambia; cómo pasar un
  volumen de la 18 a la 19 está en [runbook.md](../runbook.md) («Postgres 19»).
