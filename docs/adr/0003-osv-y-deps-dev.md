# ADR 0003 · OSV.dev para vulnerabilidades y deps.dev para licencias

## Contexto

Hace falta una base de vulnerabilidades multi-ecosistema (PyPI, npm, Go) consultable por versión exacta, y la
licencia de cada versión, sin coste ni credenciales.

## Decisión

- **OSV.dev**: `POST /v1/querybatch` (hasta 1000 consultas por petición; solo devuelve IDs) y
  `GET /v1/vulns/{id}` en paralelo con concurrencia acotada. Paginación con `next_page_token`. Los avisos que son
  alias entre sí (GHSA, PYSEC, CVE) se fusionan en uno (el GHSA como principal) para no contar dos veces.
  Severidad: CVSS v3.x calculado con la fórmula de FIRST; si no hay, la etiqueta de la fuente; CVSS v4 no se
  calcula. Versiones corregidas solo de rangos `ECOSYSTEM`/`SEMVER` del paquete afectado (los `GIT` dan SHAs).
- **deps.dev**: `GET /v3/systems/{pypi|npm|go}/packages/{nombre}/versions/{versión}`; 404 = licencia desconocida.
  Las versiones de Go necesitan el prefijo `v`. Varias licencias se combinan con `OR` (ver policies.md).
- Ambas detrás de puertos (`VulnerabilitySource`, `LicenseSource`) con **caché** como decorador (memoria en la
  CLI, Postgres en el servidor, TTL configurable) y **reintentos** con backoff y `Retry-After`.
- Si una fuente cae tras los reintentos, la auditoría continúa con la otra y queda **degradada** (nunca `pass`).

## Alternativas

- GitHub Advisory Database (GraphQL): requiere token y no cubre PYSEC/GO; OSV ya agrega GHSA.
- PyPI/npm registries para licencias: un adaptador por ecosistema y metadatos poco normalizados; deps.dev ya
  devuelve SPDX.
- Escaneo local con `pip-audit`/`osv-scanner`: requiere instalar los paquetes o binarios externos.

## Consecuencias

- Datos de calidad sin credenciales; la latencia se controla con lotes, paralelismo y caché.
- Limitaciones documentadas: licencias `non-standard` de deps.dev en PyPI y la interpretación de múltiples
  licencias. Los fixtures de test son respuestas reales grabadas y los tests *live* nocturnos vigilan el contrato.
