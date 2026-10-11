# ADR 0007 · API keys con scopes integradas como `TokenVerifier` del SDK

## Contexto

La API REST y el endpoint MCP HTTP deben estar protegidos con permisos granulares. El SDK de MCP implementa el
lado *resource server* de OAuth 2.1 a través de `TokenVerifier` + `AuthSettings`, pero desplegar un servidor de
autorización completo está fuera del alcance de la v2.

## Decisión

- API keys `dsk_<43 caracteres>` (256 bits de entropía) con **scopes** `audits:read`, `audits:write`,
  `policies:write`, `watches:write` y `admin`, caducidad opcional y revocación. Solo se guarda el **SHA-256**; el
  secreto se muestra una vez.
- En MCP HTTP se usan como **bearer tokens** mediante un `TokenVerifier` propio (`ApiKeyTokenVerifier`) pasado a
  `streamable_http_app(token_verifier=..., auth=AuthSettings(...))`: el middleware del SDK devuelve 401 con
  `WWW-Authenticate` sin token válido, y cada handler reconstruye el `Principal` desde `request.scope["user"]`.
  Se verificó en el spike que el SDK low-level lo admite, así que no hizo falta un middleware ASGI propio.
- En REST, la misma clave con `HTTPBearer`. En stdio y en la CLI, la identidad local (`LOCAL_PRINCIPAL_SCOPES`).
- La comprobación de scope se hace en los casos de uso (ADR 0001).

## Alternativas

- OAuth 2.1 con un IdP externo: el `TokenVerifier` permite cambiar a JWT/introspección más adelante sin tocar
  las herramientas.
- Usuarios y sesiones: innecesario sin interfaz web.

## Consecuencias

- Configuración simple de clientes MCP (cabecera `Authorization`).
- Sin descubrimiento OAuth (`/.well-known/oauth-protected-resource`): los clientes deben configurar la clave a mano.
