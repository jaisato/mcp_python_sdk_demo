# Políticas

Una política decide qué hace DepSentinel con cada hallazgo: **fail** (bloquea), **warn** (avisa), **info** (se
informa sin afectar al veredicto) o **ignore** (no se genera). Se definen en YAML (o JSON por la API) y se validan
de forma estricta: una clave desconocida es un error, con la ruta exacta del campo (`licenses.deny[2]`).

## Políticas integradas

| Nombre | Resumen |
|---|---|
| `default` | Bloquea vulnerabilidades `high`/`critical` y copyleft fuerte (AGPL/GPL/SSPL/CC-BY-NC); avisa de `medium`, dependencias sin fijar y ausencia de lockfile; informa de licencias desconocidas. Excluye dependencias de desarrollo. |
| `strict` | Lista blanca de licencias permisivas; bloquea desde `medium`, licencias desconocidas o no permitidas, dependencias sin fijar y ausencia de lockfile. Incluye dependencias de desarrollo. |

`depsentinel policy show default` o `GET /api/v1/policies/default?format=yaml` muestran su definición. Están
empaquetadas en `src/depsentinel/adapters/policies/builtin/` y son de solo lectura; las personalizadas se guardan en
Postgres (`PUT /api/v1/policies/{nombre}`) o se pasan a la CLI con `--policy-file`.

## Formato

```yaml
name: acme                     # minúsculas, dígitos, '-' y '_' (máx. 63)
description: Política de Acme
vulnerabilities:
  fail_on: high                # critical | high | medium | low | never
  warn_on: medium              # no puede ser más alto que fail_on
  unknown_severity_as: medium  # severidad asumida si el aviso no la publica
licenses:
  allow: [MIT, Apache-2.0, BSD-3-Clause]   # vacío = todo lo no denegado está permitido
  deny: [AGPL-3.0-only, GPL-3.0-only]
  on_denied: fail              # fail | warn | info | ignore
  on_not_allowed: warn         # licencia fuera de 'allow'
  on_unknown: warn             # sin licencia conocida (o LicenseRef-* no permitida)
hygiene:
  unpinned: warn               # dependencia con rango (no auditable)
  missing_lockfile: warn       # directorio sin lockfile
  include_dev: false           # auditar dependencias de desarrollo
ignore_packages:
  - pypi:setuptools            # ecosistema:nombre (pypi, npm, go)
exceptions:
  - id: CVE-2019-10906         # CVE, GHSA, PYSEC, GO... (también encaja con los alias)
    package: pypi:jinja2       # opcional: limita la excepción a un paquete
    reason: Sandbox no usado; plantillas solo internas
    expires: 2026-12-31        # opcional: al caducar, el hallazgo vuelve a contar
  - package: npm:left-pad      # excepción de paquete: cubre todos sus hallazgos (también la licencia)
    reason: Aprobado por legal (TICKET-123)
```

Ejemplo completo en [`samples/policies/company.yaml`](../samples/policies/company.yaml).

## Cómo se evalúa

1. **Vulnerabilidades**: severidad efectiva (CVSS v3.x calculado; si no hay, la etiqueta de la fuente; si no,
   `unknown_severity_as`) comparada con `fail_on` y `warn_on`. Los avisos que son alias (GHSA ↔ PYSEC ↔ CVE) se
   fusionan antes, así que un fallo cuenta una sola vez.
2. **Licencias**: expresión SPDX (`MIT OR Apache-2.0`, `GPL-2.0-only WITH Classpath-exception-2.0`, `(A AND B)`):
   con `OR` cuenta la mejor opción y con `AND` la peor. Comparación sin distinguir mayúsculas y con identificadores
   obsoletos normalizados (`GPL-3.0` → `GPL-3.0-only`).
3. **Higiene**: dependencias sin versión exacta y directorios sin lockfile. Si un directorio tiene lockfile, el
   manifiesto (`package.json`, `pyproject.toml`) se ignora: el lockfile manda.
4. **Excepciones**: la primera que encaja y sigue vigente convierte el hallazgo en `info` con el motivo
   (*exonerado*); si ha caducado, el hallazgo mantiene su acción y el detalle lo indica.

**Veredicto**: `fail` si algún hallazgo es `fail`; `warn` si alguno es `warn`, si la auditoría está degradada
(una fuente externa falló) o si no había nada que auditar; `pass` en otro caso.

**Riesgo (0-100)**: suma ponderada de hallazgos no exonerados (crítica 40, alta 20, media 8, baja 3, licencia
denegada 15, no permitida 5, sin lockfile 4, sin fijar 2, licencia desconocida 1) saturada con
`100·(1 − e^(−x/60))`. Notas: A < 10 ≤ B < 30 ≤ C < 50 ≤ D < 75 ≤ F.

## Formatos soportados

| Fichero | Ecosistema | Tipo | Notas |
|---|---|---|---|
| `requirements*.txt`, `requirements/*.txt` | PyPI | lockfile si todo está fijado (`==`/`===`) | `-r`, opciones, URLs y referencias VCS se ignoran con aviso; nombres con `dev`/`test`/`lint`/`docs`/`ci` se consideran de desarrollo |
| `pyproject.toml` | PyPI | manifiesto | PEP 621, `optional-dependencies`, PEP 735 (`dependency-groups`), `tool.uv.dev-dependencies`, Poetry |
| `uv.lock` | PyPI | lockfile | Recorre el grafo desde el proyecto raíz: directas, transitivas y de desarrollo |
| `poetry.lock` | PyPI | lockfile | `category` (Poetry 1) y `groups` (Poetry 2) |
| `package-lock.json`, `npm-shrinkwrap.json` | npm | lockfile | Formatos v1, v2 y v3; enlaces y versiones no semver se omiten |
| `package.json` | npm | manifiesto | Versiones exactas = fijadas; `file:`, `git`, `workspace:`... no auditables |
| `go.mod` | Go | lockfile | `require` (bloque y línea), `// indirect`, `replace` |

## Limitaciones conocidas

- **deps.dev** devuelve `non-standard` para bastantes paquetes de PyPI cuya licencia no puede clasificar: por eso
  `default` informa de las licencias desconocidas en lugar de avisar.
- Cuando deps.dev lista varias licencias para una versión, se interpretan como **alternativas** (`OR`), que es el
  caso más habitual (licenciamiento múltiple, p. ej. pyphen). Si tu organización necesita la lectura
  conservadora, define una excepción o una lista `deny` específica.
- CVSS v4 no se calcula (requiere las tablas de macrovectores): se usa la etiqueta de severidad de la fuente.
