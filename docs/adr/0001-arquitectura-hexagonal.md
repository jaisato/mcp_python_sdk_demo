# ADR 0001 · Arquitectura hexagonal verificada en CI

## Contexto

DepSentinel tiene cuatro entrypoints (MCP, REST, CLI, scheduler) y seis integraciones (GitHub, OSV, deps.dev,
Postgres, render, notificaciones). Las reglas de negocio (política, licencias, CVSS, riesgo, comparación) deben ser
idénticas en todos ellos y probarse sin red. La CLI debe funcionar sin servidor ni base de datos.

## Decisión

- Capas `domain` (Python puro) ← `application` (casos de uso + puertos `typing.Protocol`) ← `adapters` y
  `entrypoints`, y un **composition root** único (`bootstrap.py`) con variantes: servidor (Postgres + caché
  compartida), local (memoria) y tests (dobles).
- La autorización (`Principal.require(scope)`) vive en los casos de uso, no en los transportes.
- Cuatro contratos de `import-linter` en `pyproject.toml`, ejecutados en CI (`make arch`): capas, independencia
  entrypoints/adapters, dominio sin dependencias externas y aplicación sin frameworks.
- Layout `src/`, mypy `--strict` en todo el paquete.

## Alternativas

- *Monolito por features con FastAPI en el centro* (como RepoPulse): más rápido de escribir, pero MCP, CLI y
  scheduler acabarían dependiendo de FastAPI y la CLI arrastraría la base de datos.
- *Clean architecture con DTOs por capa*: más ceremonia; los esquemas Pydantic se comparten entre MCP y REST en
  `entrypoints/schemas.py`, y la aplicación devuelve objetos de dominio.

## Consecuencias

- Los casos de uso se prueban con dobles en memoria (`tests/stubs/fakes.py`) en milisegundos.
- La misma regla de permisos se aplica en los cuatro canales; la CLI usa `local_container` sin Postgres.
- Hay algo más de código de mapeo (codec JSON, presentadores) y una regla que cuidar; el CI la hace cumplir.
