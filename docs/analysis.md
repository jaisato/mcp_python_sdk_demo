# Análisis funcional

## Problema

Las dependencias de terceros son la mayor parte del código que ejecuta cualquier servicio. Cada semana se
publican nuevas vulnerabilidades (CVE/GHSA) sobre versiones que ya están en producción, y las licencias de esas
dependencias pueden ser incompatibles con el uso que se hace de ellas. Los equipos necesitan:

1. Saber **ahora** si un repositorio, un PR o un paquete concreto tiene riesgos conocidos.
2. Aplicar **reglas propias** (qué severidad bloquea, qué licencias se aceptan, qué excepciones están aprobadas y
   hasta cuándo) de forma reproducible.
3. Enterarse **cuando aparece un riesgo nuevo** en algo que ya estaba desplegado, sin revisar a mano.
4. Hacerlo desde donde ya trabajan: el asistente IA del editor, el pipeline de CI o una API.

## Actores

| Actor | Objetivo | Canal |
|---|---|---|
| Desarrollador con asistente IA | Preguntar "¿es seguro este repo/PR/paquete?" y obtener un plan de remediación | MCP |
| Pipeline de CI | Romper el build si la política no se cumple | CLI (sin servidor) |
| Responsable de seguridad / compliance | Definir políticas y excepciones, revisar informes y SBOM | REST, MCP |
| Operador | Desplegar, observar, rotar claves y restaurar backups | REST (admin), CLI, runbook |
| Sistema (scheduler) | Re-auditar la watchlist y alertar | Proceso interno |

## Casos de uso

| # | Caso de uso | Entrada | Resultado | Scope |
|---|---|---|---|---|
| CU1 | Auditar un repositorio de GitHub en una ref | `owner/repo`, ref opcional, política | Auditoría persistida: veredicto, riesgo, hallazgos | `audits:write` |
| CU2 | Auditar un manifiesto suelto | nombre de fichero + contenido | Igual que CU1 | `audits:write` |
| CU3 | Consultar un paquete | ecosistema, nombre, versión | CVEs, versiones corregidas, licencia, veredicto | `audits:read` |
| CU4 | Comparar auditorías o refs (revisión de PR) | dos ids, o repo + base + head | CVEs nuevos/resueltos, deps añadidas/quitadas/actualizadas, cambios de licencia | `audits:read` / `audits:write` |
| CU5 | Gestionar políticas | YAML/JSON | Política validada y versionada | `policies:write` |
| CU6 | Watchlist | repo, cron, zona horaria, canales | Re-auditoría periódica; alerta solo si empeora | `watches:write` |
| CU7 | Obtener informe | id de auditoría, formato | MD, HTML, PDF, DOCX, JSON o SBOM CycloneDX | `audits:read` |
| CU8 | Gestionar API keys | nombre, scopes, caducidad | Clave `dsk_...` (secreto visible una vez); revocación | `admin` |

### Flujo principal de CU1

1. Validar `owner/repo` y la ref con la gramática de GitHub (nunca se interpola texto libre en una URL).
2. Resolver la ref a un SHA y listar el árbol del commit.
3. Seleccionar manifiestos soportados (excluyendo `node_modules`, `vendor`, `fixtures`...) respetando los límites.
4. Leer y parsear cada manifiesto. Si en un directorio hay lockfile, el lockfile manda y el manifiesto se ignora.
5. Consultar OSV.dev y deps.dev **en paralelo** para las versiones exactas (con caché).
6. Evaluar la política: vulnerabilidades por severidad, licencias (expresiones SPDX), higiene (sin fijar, sin
   lockfile) y excepciones con caducidad.
7. Calcular veredicto y riesgo, persistir y devolver. Notificar progreso al cliente MCP en cada paso.

Flujos alternativos: ref o repo inexistente (404), rate limit de GitHub (503 con `Retry-After`), una fuente
caída (auditoría **degradada**: nunca `pass`), manifiesto ilegible (aviso y se continúa), límites superados (422).

### Criterio de alerta (CU6)

Se alerta si el veredicto empeora o aparece algún hallazgo nuevo con acción `warn` o `fail` que no estaba en la
ejecución anterior. La identidad de un hallazgo **no incluye la versión**: actualizar de una versión vulnerable a
otra que sigue afectada por el mismo CVE no genera ruido. La primera ejecución fija la línea base (alerta solo si ya
nace con problemas).

## Ecosistemas y formatos (v2.0)

| Ecosistema | Lockfiles | Manifiestos |
|---|---|---|
| PyPI | `uv.lock`, `poetry.lock`, `requirements*.txt` totalmente fijado | `pyproject.toml` (PEP 621/735, Poetry), `requirements*.txt` con rangos |
| npm | `package-lock.json`, `npm-shrinkwrap.json` (v1, v2, v3) | `package.json` |
| Go | `go.mod` (MVS fija versiones exactas; `replace` soportado) | — |

Extensible implementando el puerto `ManifestParsers` (un parser por formato en `adapters/parsers`).

## Requisitos funcionales

- RF1. Auditar repositorio/ref, manifiesto y directorio local (CLI) con la misma lógica.
- RF2. Fusionar avisos que son alias entre sí (GHSA-x = PYSEC-y = CVE-z) para no contar dos veces.
- RF3. Severidad: CVSS v3.x calculado; si no hay, etiqueta de la fuente; desconocida → configurable.
- RF4. Licencias como expresiones SPDX (`AND`, `OR`, `WITH`, `+`) con listas de permitidas y denegadas.
- RF5. Excepciones por CVE (o alias) y/o paquete, con motivo obligatorio y caducidad.
- RF6. Comparación entre auditorías y entre refs.
- RF7. Watchlist con cron + zona horaria IANA, canales webhook (HMAC-SHA256) y Slack, historial de entregas.
- RF8. Informes en 5 formatos + SBOM CycloneDX 1.6 con vulnerabilidades.
- RF9. API keys con scopes, caducidad y revocación; autorización idéntica en MCP, REST y CLI.

## Requisitos no funcionales

| Requisito | Cómo se cumple |
|---|---|
| Rendimiento: ~500 dependencias < 15 s en frío, < 3 s con caché | Consultas por lotes a OSV (`querybatch`), detalle y licencias en paralelo con concurrencia acotada, caché con TTL en Postgres. Medido: 74 paquetes ≈ 4 s en frío contra las APIs reales. |
| Nunca un "verde" falso | Fuente caída → `degraded` y veredicto mínimo `warn`; sin manifiestos → `warn`. CLI: código 4. |
| Seguridad | Validación estricta de entradas, SSRF bloqueado en webhooks, secretos solo como hash, contenedor no-root y read-only, Caddy con HSTS, `/metrics` no público. |
| Datos de terceros no confiables | Escape en Markdown, autoescape + nh3 en HTML, PDF sin recursos externos, texto de OSV delimitado como `<datos-externos>` en las respuestas MCP. |
| Observabilidad | Logs JSON a **stderr** (stdout es del protocolo en stdio), `x-request-id`, métricas Prometheus, `/healthz` y `/readyz`. |
| Escalabilidad | API sin estado (MCP *stateless*), scheduler con `FOR UPDATE SKIP LOCKED` + lease: varias réplicas sin duplicados. |
| Mantenibilidad | Hexagonal + import-linter, mypy estricto, cobertura de ramas >= 90 % (también del diff en PR). |

## Riesgos y mitigaciones

| Riesgo | Mitigación |
|---|---|
| Rate limit de GitHub (60 req/h sin token) | `GITHUB_TOKEN` opcional, error 503 con `Retry-After`, caché de OSV/deps.dev. |
| deps.dev no clasifica algunas licencias de PyPI (`non-standard`) | Política `default` las marca como `info`; `strict` las bloquea. Ver [policies.md](policies.md). |
| deps.dev lista varias licencias sin decir si son alternativas | Se interpretan como alternativas (`OR`); documentado como limitación. |
| SSRF mediante URLs de webhook | Solo HTTPS, todas las IP resueltas deben ser públicas; se revalida en cada envío; sin redirecciones. |
| *Prompt injection* desde avisos de OSV | Delimitación explícita del texto de terceros y aviso en las instrucciones del servidor. |
| Manifiestos gigantes o maliciosos | Límites de tamaño, nº de ficheros y de dependencias; parsers que no ejecutan nada (`tomllib`, `json`, `yaml.safe_load`). |
| Auditorías largas bloquean al cliente | Concurrencia acotada, timeouts y progreso MCP; el trabajo periódico va al scheduler. |

## Fuera de alcance (v2.0)

- Otros ecosistemas (Maven, Cargo, RubyGems, NuGet), análisis de alcanzabilidad o de código propio.
- OAuth 2.1 completo para MCP (se usan API keys como `TokenVerifier`; ver ADR 0007).
- Interfaz web propia (la API tiene Swagger en `/docs`).
- Cifrado en reposo de las URL de webhook (viven en Postgres, que no es accesible desde fuera).
- Colas y workers asíncronos para auditorías bajo demanda (ver ADR 0004).
