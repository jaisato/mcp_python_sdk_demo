# ADR 0004 · Auditorías síncronas y scheduler con `FOR UPDATE SKIP LOCKED`

## Contexto

Una auditoría típica tarda de 1 a 15 s. El cliente (un asistente IA o un pipeline) espera el resultado en la misma
llamada. La watchlist necesita ejecutar re-auditorías periódicas sin duplicarlas si hay varias réplicas.

## Decisión

- Las auditorías bajo demanda son **síncronas**, con límites (tamaño de manifiesto, nº de ficheros y de
  dependencias), timeouts y concurrencia acotada hacia las fuentes, y con **progreso** por notificaciones MCP.
- El **scheduler** es un proceso de la misma imagen (`depsentinel scheduler`) que cada N segundos reclama las
  vigilancias vencidas con `SELECT ... FOR UPDATE SKIP LOCKED` y les pone un *lease* (`locked_until`); al terminar,
  calcula la siguiente ejecución (cron + zona horaria IANA) y libera el lease. Si una réplica muere, el lease
  caduca y otra la retoma.
- Alerta solo si empeora (ver analysis.md), con historial de entregas.

## Alternativas

- Cola (Redis + workers, como RepoPulse con taskiq): necesaria para trabajos largos; aquí añadiría dos servicios
  y un modelo de "auditoría pendiente" que el cliente tendría que sondear.
- Cron del sistema: no coordina réplicas ni conoce las zonas horarias de cada vigilancia.

## Consecuencias

- Menos piezas (sin Redis ni broker) y respuestas inmediatas.
- Escalado horizontal sin duplicados probado en integración con dos sesiones concurrentes.
- Si en el futuro hubiera auditorías de minutos, el puerto `AuditService` permite moverlas a una cola sin tocar
  el dominio.
