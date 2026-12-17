# Plugin APISIX `idira-allowed-scopes`

Autoriza cada ruta de Apache APISIX según el claim `allowed_scopes` que el OAuth2 Server de Idira agrega al JWT
mediante el script Advanced de la aplicación (scopes pedidos ∩ scopes habilitados por los roles del usuario).

- Archivo: `apisix/plugins/idira-allowed-scopes.lua`
- Probado con: Apache APISIX 3.11 (standalone)
- Prioridad: `2580` (corre **después** de `openid-connect`, prioridad `2599`)

> El plugin **no valida la firma** del token. Úsalo siempre en la misma ruta que `openid-connect`
> (`bearer_only` + `use_jwks`), que rechaza con 401 los tokens inválidos o vencidos. Si la ruta no tiene
> `openid-connect`, el plugin responde `500 misconfigured` en lugar de dejar pasar la petición.

## Instalación

1. Copia el archivo en cada nodo de APISIX:
   ```
   /opt/idira/apisix/plugins/idira-allowed-scopes.lua
   ```
2. En `conf/config.yaml`:
   ```yaml
   apisix:
     extra_lua_path: "/opt/idira/?.lua"
   plugins:
     # ... mantener la lista de plugins existente ...
     - openid-connect
     - idira-allowed-scopes
   ```
   La lista `plugins` reemplaza a la lista por defecto: agrega `idira-allowed-scopes` a la que ya uses.
3. Recarga APISIX: `apisix reload` (o reinicia el contenedor).

## Configuración por ruta

```json
{
  "uri": "/api/cuentas/read",
  "upstream": { "type": "roundrobin", "nodes": { "backend:8080": 1 } },
  "plugins": {
    "openid-connect": {
      "client_id": "apisix",
      "client_secret": "no-se-usa",
      "discovery": "https://<tenant>.id.cyberark.cloud/<app-id>/.well-known/openid-configuration",
      "bearer_only": true,
      "use_jwks": true,
      "token_signing_alg_values_expected": "RS256"
    },
    "idira-allowed-scopes": {
      "scopes": ["cuentas:read"],
      "match": "any",
      "audience": "<GUID aud de la app>"
    }
  }
}
```

| Parámetro | Tipo | Por defecto | Descripción |
|---|---|---|---|
| `scopes` | array de string | — (obligatorio) | Scopes que exige la ruta |
| `match` | `any` \| `all` | `any` | `any`: basta uno de los scopes · `all`: deben estar todos |
| `claim` | string | `allowed_scopes` | Claim del JWT con los scopes efectivos (string separado por espacios o arreglo) |
| `audience` | string | — | Si se define, el claim `aud` debe coincidir |
| `forward_headers` | boolean | `true` | Agrega `X-Idira-User` y `X-Idira-Allowed-Scopes` hacia el upstream |
| `require_openid_connect` | boolean | `true` | Rechaza si la ruta no tiene `openid-connect` |

Notas:
- El discovery de la app (`{tenant}/{app-id}/.well-known/openid-configuration`) publica un `issuer` igual al `iss` de los tokens, así que `openid-connect` valida el emisor sin configuración adicional.
- `client_id` y `client_secret` son obligatorios en el esquema de `openid-connect`, pero no se usan en modo `bearer_only` + `use_jwks`.

## Respuestas

| Caso | HTTP | `error` |
|---|---|---|
| Firma inválida, token vencido o emisor distinto | 401 | (lo responde `openid-connect`) |
| Sin token | 401 | `missing_token` |
| Token que no es JWT | 401 | `invalid_token` |
| `aud` distinto al configurado | 401 | `invalid_audience` |
| Scope de la ruta ausente en `allowed_scopes` | 403 | `insufficient_scope` + `WWW-Authenticate: Bearer error="insufficient_scope"` (RFC 6750) |
| Ruta sin `openid-connect` | 500 | `misconfigured` |

Ejemplo de 403:
```json
{
  "error": "insufficient_scope",
  "detail": "Idira no otorgó cuentas:write en el claim allowed_scopes",
  "required_scopes": "cuentas:write",
  "allowed_scopes": "cuentas:read",
  "user": "svc-tercero@empresa",
  "gateway": "apisix",
  "plugin": "idira-allowed-scopes"
}
```

## Recomendaciones de despliegue

- Las APIs deben aceptar tráfico **solo desde APISIX** (red privada, security groups o mTLS) para que no se pueda saltar el gateway.
- Versiona el plugin junto con la configuración de APISIX y pruébalo al actualizar de versión.
- Combínalo con `limit-count` e `ip-restriction` por tercero si se necesita control adicional.
