# ADR 0005 · Informes bajo demanda sin pandoc ni almacenamiento

## Contexto

La demo v1 convertía documentos con pandoc y llevaba LibreOffice en la imagen (sin usarlo). DepSentinel necesita
informes MD, HTML, PDF, DOCX, JSON y SBOM de cada auditoría. El plan inicial contemplaba un adaptador de
almacenamiento para los informes generados.

## Decisión

- Plantillas **Jinja2** para Markdown (filtro de escape propio) y HTML (autoescape + **nh3** como defensa en
  profundidad); **WeasyPrint** genera el PDF desde el mismo HTML con un *url fetcher* que bloquea cualquier recurso
  externo; **python-docx** genera el DOCX; SBOM **CycloneDX 1.6** con componentes (purl, licencias, scope) y
  vulnerabilidades (ratings, CWE, recomendación).
- Los informes se **generan bajo demanda** a partir del documento de la auditoría (determinista e inmutable), sin
  almacenarlos. Por eso no hay adaptador `storage/` (desviación consciente del plan).
- PDF y DOCX se generan en un hilo (`asyncio.to_thread`) para no bloquear el bucle de eventos.

## Consecuencias

- Imagen más pequeña y con menos superficie de ataque (sin pandoc ni LibreOffice); WeasyPrint necesita pango y
  harfbuzz del sistema (instalados en la imagen y en el CI).
- Sin ficheros que caduquen, sincronizar o borrar; el coste es regenerar (milisegundos para MD/HTML, ~1 s PDF).
