# Idira OAuth2 Server · Limitar scopes por usuario con roles

Demo de referencia y guía de configuración para **restringir qué scopes puede usar cada usuario o cuenta de servicio**
con tokens emitidos por el **OAuth2 Server de Idira Identity** (antes CyberArk Identity).

> **Respuesta corta:** el OAuth2 Server de Idira **no** limita scopes por usuario de forma nativa. La pestaña *Scope* aplica
> a todos los usuarios con permiso sobre la aplicación. El patrón verificado en esta demo resuelve el requerimiento
> con **roles de Idira + un script en Advanced + validación en la API o en el gateway**, y deja la configuración de negocio en Idira.
> Incluye un plugin para **Apache APISIX** (`idira-allowed-scopes`) verificado contra un tenant real.

![Arquitectura](https://img.shields.io/badge/Idira-OAuth2%20Server-265bff) ![APISIX](https://img.shields.io/badge/Apache-APISIX-facc15) ![Python](https://img.shields.io/badge/Python-Flask-4ade80) ![Docker](https://img.shields.io/badge/Docker-compose-38bdf8)

---

## Contenido

1. [Cómo funciona](#1-cómo-funciona)
2. [Paso a paso en Idira](#2-paso-a-paso-en-idira)
3. [Script Advanced](#3-script-advanced)
4. [Ejecutar la demo](#4-ejecutar-la-demo)
5. [Pruebas](#5-pruebas)
6. [Resultados verificados](#6-resultados-verificados)
7. [Hallazgos y solución de problemas](#7-hallazgos-y-solución-de-problemas)
8. [Recomendaciones para cualquier aplicación](#8-recomendaciones-para-cualquier-aplicación)
9. [Integración con terceros: Apache APISIX](#9-integración-con-terceros-apache-apisix)
10. [Estructura del repositorio](#10-estructura-del-repositorio)

---

## 1. Cómo funciona

```
 Cliente                         Idira Identity (SaaS)                         API del negocio
 ─────────────────────           ─────────────────────────────────────         ──────────────────────────
 Usuario final (navegador)  ①──► App OAuth2 Server                              Flask + Gunicorn (Docker)
   Auth Code + PKCE               ├─ Permissions: solo roles con "Run"   ②
 Cuenta de servicio (M2M)         ├─ Scope: scopes autorizados
   Client Credentials             ├─ Advanced: script → allowed_scopes   ③
                                  └─ Tokens: JwtRS256
                           ◄──④── JWT firmado (scope + allowed_scopes)
                           ───⑤──────────────────────────────────────────► valida firma (JWKS), iss, aud, exp
                                                                             exige scope ∈ allowed_scopes ⑥
                                                                             → 200 / 403
```

| Paso | Qué pasa |
|---|---|
| ① | El cliente pide un token con los scopes que necesita. |
| ② | Idira revisa **Permissions** de la app. Si el usuario no tiene ningún rol con *Run*, responde `access_denied` y **no emite token**. |
| ③ | El **script Advanced** cruza los scopes pedidos (`Scopes.Contains`) con los roles del usuario (`LoginUser.RoleNames`) y agrega el claim `allowed_scopes`. |
| ④ | Idira emite un JWT RS256. El claim estándar `scope` **sigue trayendo todo lo pedido**, porque Idira no permite modificarlo. |
| ⑤ | La API valida firma, `iss`, `aud` y expiración. Un token inválido recibe `401`. |
| ⑥ | La API exige que el scope del endpoint esté en `allowed_scopes`: `200` si está, `403` si no. |

La API no tiene listas de usuarios ni de roles. Su única regla es *"el scope del endpoint debe estar en `allowed_scopes`"*.
Para dar o quitar acceso se cambia la pertenencia al rol en Idira.

---

## 2. Paso a paso en Idira

> Valores de ejemplo: tenant `https://<tenant>.id.cyberark.cloud`, App ID `scopedemo`, scopes `cuentas:read`,
> `cuentas:write`, `clientes:read`. Reemplázalos por los tuyos.

### 2.1 Roles (uno por scope)

**Core Services → Roles → Add Role**

| Rol | Habilita el scope |
|---|---|
| `Cuentas Read` | `cuentas:read` |
| `Cuentas Write` | `cuentas:write` |
| `Clientes Read` | `clientes:read` |

Asigna los usuarios finales (Cloud Directory o AD) y las cuentas de servicio al rol que corresponda.

### 2.2 Cliente confidencial y cuentas de servicio

**Core Services → Users → Add User** (Cloud Directory):

1. Crea la cuenta, por ejemplo `svc-cuentas-read@<sufijo>`.
2. Marca **Is OAuth confidential client**.
3. Define la contraseña: será el `client_secret`.

Necesitas:
- **Un cliente confidencial para la aplicación web** (flujo Authorization Code). Solo identifica a la app; el token queda a nombre del usuario que inicia sesión.
- **Una cuenta de servicio por sistema** (flujo Client Credentials). El token queda a nombre de la cuenta, así que esa cuenta debe tener el rol del scope.

### 2.3 Crear la aplicación OAuth2 Server

**Web Apps → Add Web Apps → Custom → OAuth2 Server → Add → Yes → Close**

| Pestaña | Configuración |
|---|---|
| **Settings** | *Application ID*: `scopedemo`. Forma parte de las URLs `/OAuth2/{Authorize,Token,Keys}/scopedemo`. Nombre y descripción a elección. |
| **General Usage** | *Client ID Type*: **Confidential** con **Must be OAuth Client**.<br>*Enforce PKCE*: recomendado; la demo lo soporta.<br>*Issuer*: dejar el valor por defecto (ver [hallazgos](#7-hallazgos-y-solución-de-problemas)).<br>*Audience*: vacío o un valor propio.<br>*Allowed Redirects*: `http://localhost:9001/callback`, con coincidencia exacta. |
| **Tokens** | *Token Type*: **JwtRS256**.<br>*Auth Methods*: **Auth Code** (usuarios) y **Client Creds** (sistemas).<br>*Token Lifespan*: corto, porque los cambios de rol se aplican al renovar el token. |
| **Scope** | *Authorized scopes*: `cuentas:read`, `cuentas:write`, `clientes:read`. |
| **Permissions** | Quitar **Everybody**. Dar **Run** solo a los roles `Cuentas Read`, `Cuentas Write` y `Clientes Read`. Quien no tiene ninguno no recibe token. |
| **Advanced** | Pegar el [script](#3-script-advanced), pulsar **Test** con un usuario y luego **Save**. |

Pulsa **Save** y verifica que el estado sea **Deployed**.

---

## 3. Script Advanced

**Web Apps → (app) → Advanced → Script to customize JWT token creation**

```js
// === Configuración de negocio: qué rol(es) habilita cada scope ===
var mapa = {
  'cuentas:read':  ['Cuentas Read'],
  'cuentas:write': ['Cuentas Write'],
  'clientes:read': ['Clientes Read']
};

// Roles del usuario o de la cuenta de servicio autenticada
var misRoles = [];
var r = LoginUser.RoleNames;
if (r) { for (var i = 0; i < r.Length; i++) { misRoles.push(r[i]); } }

// Scope efectivo = pedido en la solicitud Y permitido por alguno de sus roles
var otorgados = [];
for (var scope in mapa) {
  if (!Scopes.Contains(scope)) { continue; }
  var rolesOk = mapa[scope];
  for (var k = 0; k < rolesOk.length; k++) {
    if (misRoles.indexOf(rolesOk[k]) >= 0) { otorgados.push(scope); break; }
  }
}

setClaim('allowed_scopes', otorgados.join(' '));
setClaim('groups', misRoles.join(','));   // opcional: útil para auditoría y diagnóstico
```

Token resultante para un usuario que solo tiene el rol `Clientes Read` y pidió los tres scopes:

```json
{
  "iss": "https://<tenant>.id.cyberark.cloud/scopedemo/",
  "aud": "<GUID de la app>",
  "unique_name": "usuario@empresa.com",
  "scope": "cuentas:read cuentas:write clientes:read",
  "allowed_scopes": "clientes:read",
  "groups": "Clientes Read"
}
```

Notas:
- `LoginUser.GroupNames` devuelve grupos de directorio (AD/LDAP). Puedes sumarlos a `misRoles` si mapeas scopes a grupos de AD.
- **No** uses `setClaim('scope', …)`: Idira lanza `OAuthException` y no emite el token.
- Una excepción en el script bloquea la emisión del token. Se podría usar `throw` para **no emitir** tokens que pidan scopes no permitidos, pero no está documentado ni soportado. Valídalo con Soporte de Idira antes de usarlo en producción.

---

## 4. Ejecutar la demo

Requisitos: Docker y Docker Compose.

### 4.1 Inicio rápido

```bash
git clone https://github.com/eguerrero-panw/idira-oauth2-scope-por-usuario.git
cd idira-oauth2-scope-por-usuario
cp env.example .env        # completa los valores de tu tenant (ver tabla)

docker compose up -d --build                     # modo directo: solo la API
docker compose --profile apisix up -d --build    # modo gateway: API + Apache APISIX delante
open http://localhost:9001
```

| Modo | Comando | Servicios | URLs |
|---|---|---|---|
| **Directo** | `docker compose up -d --build` | `scope-api` | API y dashboard: `http://localhost:9001` |
| **Con APISIX** | `docker compose --profile apisix up -d --build` | `scope-api`, `apisix-config`, `apisix` | API: `:9001` · Gateway: `http://localhost:9080` |

Para bajar todo: `docker compose --profile apisix down`.

Sin `.env` el contenedor **igual arranca**: el dashboard funciona y muestra un aviso con las variables que faltan.
La consola y la API necesitan un tenant real.

| Variable | Obligatoria | Valor |
|---|---|---|
| `IDIRA_TENANT_URL` | Sí | `https://<tenant>.id.cyberark.cloud` |
| `IDIRA_APP_ID` | Sí | *Application ID* de la app OAuth2 Server |
| `IDIRA_CLIENT_ID` / `IDIRA_CLIENT_SECRET` | Sí | Usuario *OAuth confidential client* y su contraseña |
| `IDIRA_ISSUER` | Recomendada | `https://<tenant>.id.cyberark.cloud/<app-id>/` (con `/` final). Vacío = no validar |
| `IDIRA_AUDIENCE` | Recomendada | GUID del claim `aud` de un token real. Vacío = no validar |
| `IDIRA_JWKS_URL` | No | Por defecto `{tenant}/OAuth2/Keys/{appId}` |
| `APISIX_PORT` | No | Puerto publicado de APISIX (por defecto `9080`) |
| `PORT` / `REDIRECT_URI` | No | `9001` / `http://localhost:9001/callback`. Si cambias el puerto, actualiza ambos y el *Allowed Redirect* en Idira |
| `FLASK_SECRET_KEY` | Sí, fuera de pruebas | Valor aleatorio |
| `TEST_ACCOUNTS` | No | Cuentas para `test_service_accounts.py`, separadas por coma |

`http://localhost:9001/health` indica si la configuración está completa (`configured`, `missing`).

### 4.2 Endpoints y scopes de la API

`config/endpoints.json` define qué scope exige cada endpoint y qué rol lo habilita. El dashboard usa el rol para generar el script.

```json
{ "path": "/api/cuentas/read", "scope": "cuentas:read", "methods": ["GET"], "role": "Cuentas Read" }
```

Para usar otros nombres sin tocar el repo, crea `config/endpoints.local.json` con la misma estructura. Tiene prioridad y no se versiona.

### 4.3 Páginas

| URL | Contenido |
|---|---|
| `http://localhost:9001/` | Dashboard: arquitectura, flujo, script, resultados y recomendaciones |
| `http://localhost:9001/api-gateway` | Integración con terceros: Apache APISIX + plugin `idira-allowed-scopes` |
| `http://localhost:9001/consola` | Consola de pruebas (Auth Code + PKCE, Client Credentials, pegar token) con destino **Directo** o **A través de APISIX** |
| `http://localhost:9001/health` | Estado y configuración |

### 4.4 Modos de política

| Archivo | Modo | Cuándo usarlo |
|---|---|---|
| `config/policy.idira.json` (por defecto) | La regla vive en Idira; la API solo lee `allowed_scopes`. | **Recomendado.** |
| `config/policy.json` | La API mapea scope → grupos usando el claim `groups`. | Si no puedes modificar el script de Idira. |

```bash
POLICY=policy.json docker compose up -d   # cambiar al modo por grupos
```

Los archivos de política se releen en cada request, así que editarlos no requiere reiniciar.

---

## 5. Pruebas

### 5.1 Cuentas de servicio (Client Credentials)

Cada cuenta de `TEST_ACCOUNTS` debe tener solo el rol del endpoint en la misma posición:

```bash
docker compose exec -e TEST_PW='<password>' scope-api python test_service_accounts.py
```

Muestra para cada cuenta los claims (`iss`, `aud`, `unique_name`, `groups`, `allowed_scopes`) y el resultado de los tres endpoints
comparado con lo esperado: `200` en el propio endpoint y `403` en los demás.

### 5.2 Usuario final (Authorization Code + PKCE)

1. Abre `http://localhost:9001/consola` en una ventana de incógnito.
2. Elige el **destino de las pruebas**:
   - **Directo a la API**: la API valida el JWT y `allowed_scopes`.
   - **A través de Apache APISIX**: la consola llama de verdad a cada ruta del gateway y muestra el código HTTP y la **capa** que respondió (`APISIX` o `API`). Requiere el perfil `apisix`.
3. Pulsa **Iniciar sesión en Idira** y autentícate con un usuario que tenga uno de los roles.
4. La consola muestra la decisión por endpoint y los claims validados. El token siempre lo emite Idira, en ambos modos.

### 5.3 Con curl

```bash
curl -i -H "Authorization: Bearer $TOKEN" http://localhost:9001/api/cuentas/read
```

---

## 6. Resultados verificados

Probado contra un tenant real de Idira, pidiendo siempre los tres scopes:

| Identidad (flujo) | Roles | `/api/cuentas/read` | `/api/cuentas/write` | `/api/clientes` |
|---|---|---|---|---|
| Cuenta de servicio 1 (Client Credentials) | Cuentas Read | ✅ 200 | 🚫 403 | 🚫 403 |
| Cuenta de servicio 2 (Client Credentials) | Cuentas Write | 🚫 403 | ✅ 200 | 🚫 403 |
| Cuenta de servicio 3 (Client Credentials) | Clientes Read | 🚫 403 | 🚫 403 | ✅ 200 |
| Usuario final de AD (Auth Code + PKCE) | Clientes Read | 🚫 403 | 🚫 403 | ✅ 200 |
| Usuario final (Auth Code + PKCE) | los 3 roles | ✅ 200 | ✅ 200 | ✅ 200 |
| Usuario final (Auth Code + PKCE) | ninguno | — sin token (`access_denied`) | — | — |

En todos los casos el claim `scope` traía los tres scopes. La restricción la aplicó `allowed_scopes`.

---

## 7. Hallazgos y solución de problemas

| Síntoma / comportamiento | Causa y solución |
|---|---|
| `iss` del token = `https://<tenant>.id.cyberark.cloud/<appId>/` | No coincide con el campo *Issuer* de General Usage. Configura `IDIRA_ISSUER` con el valor real, incluida la `/` final. |
| `aud` = un GUID | Con *Audience* vacío, Idira usa un GUID de la app. Cópialo en `IDIRA_AUDIENCE` para validarlo. |
| `invalid redirect` al iniciar sesión | El `redirect_uri` no coincide exactamente con un *Allowed Redirect* (esquema, host, puerto y ruta). |
| `auth mode not allowed (public client)` / `auth mode not allowed` | Falta habilitar **Auth Code** o **Client Creds** en *Tokens → Auth Methods*, o el *Client ID Type* no es **Confidential**. |
| `code_challenge and code_challenge_method are required` | *Enforce PKCE* está activo; el cliente debe enviar PKCE S256. La demo ya lo hace. |
| `access_denied: user not allowed access to app` | El usuario no tiene *Run* en **Permissions**. Es el comportamiento esperado para usuarios sin rol. |
| `OAuthException` al emitir el token | El script falló o intentó modificar un claim reservado (`scope`). |
| Token sin `allowed_scopes` | El script de Advanced no está guardado o desplegado. Revisa con **Test**. |
| `LoginUser.RoleNames` en Client Credentials | Funciona: devuelve los roles de la cuenta de servicio. |

---

## 8. Recomendaciones para cualquier aplicación

El patrón no depende de esta demo. Para cualquier API que consuma tokens del OAuth2 Server de Idira:

1. **Modela el acceso con roles en Idira.** Usa un rol por permiso de negocio (scope), con nombres estables. Asigna personas y cuentas de servicio a roles, nunca permisos sueltos.
2. **Restringe Permissions de la app.** Quita *Everybody* y da *Run* solo a los roles del negocio. Así Idira no emite tokens a quien no tiene ningún acceso.
3. **Calcula scopes efectivos en el script Advanced.** Mantén el mapa scope → roles en el script, versionado en un repositorio y probado con **Test** antes de guardar. No intentes modificar `scope`.
4. **Valida siempre en la API o el gateway.**
   - JWT RS256 con JWKS (`/OAuth2/Keys/{appId}`), validando `iss`, `aud` y `exp`.
   - Autoriza con **`allowed_scopes`**, nunca con `scope`. Si un consumidor valida `scope`, la restricción no se aplica.
   - Con Apache APISIX, la regla vive en el gateway: `openid-connect` + `idira-allowed-scopes` (ver [sección 9](#9-integración-con-terceros-apache-apisix)).
5. **Usa el flujo correcto.** Para usuarios, **Authorization Code + PKCE** con el cliente confidencial en el backend. Para sistemas, **Client Credentials** con una cuenta de servicio por sistema. Pide solo los scopes necesarios.
6. **Si el token no debe emitirse en absoluto**, la alternativa nativa es **una app OAuth2 Server por perfil de acceso**, con Permissions restringidos. Son más apps que administrar, pero no hay lógica en scripts ni en la API.
7. **Operación.**
   - Usa tokens de vida corta: quitar un rol surte efecto al renovar el token.
   - Rota las contraseñas de las cuentas de servicio y no las compartas entre sistemas.
   - Audita los cambios en el *Changelog* de la app y en los roles.

---

## 9. Integración con terceros: Apache APISIX

La misma configuración de Idira (roles + script Advanced → `allowed_scopes`) se aplica en **Apache APISIX** para que
las APIs **no tengan que validar nada**: el gateway valida el token y exige el scope de cada ruta. El dashboard incluye
la arquitectura y los resultados en `http://localhost:9001/api-gateway`.

### 9.1 Apache APISIX + plugin `idira-allowed-scopes`

```
Tercero / usuario ──token Idira──► APISIX
                                   ├─ openid-connect (2599): firma, exp, iss  → 401
                                   └─ idira-allowed-scopes (2580): scope ∈ allowed_scopes → 403
                                         │
                                         └──► API (solo tráfico autorizado)
```

- El plugin y su guía de instalación están en [`gateway/plugins/`](gateway/plugins/README.md).
- Idira publica el discovery de cada app en `{tenant}/{app-id}/.well-known/openid-configuration`. Su `issuer` coincide con el `iss` de los tokens y `jwks_uri` apunta a `/OAuth2/Keys/{app-id}`.
- El plugin **no** valida firmas: siempre va junto a `openid-connect` en la misma ruta. Si falta, responde `500 misconfigured`.

Ruta de ejemplo (Admin API):

```json
{
  "uri": "/api/cuentas/read",
  "upstream": { "type": "roundrobin", "nodes": { "<backend>:<puerto>": 1 } },
  "plugins": {
    "openid-connect": {
      "client_id": "apisix", "client_secret": "no-se-usa",
      "discovery": "https://<tenant>.id.cyberark.cloud/<app-id>/.well-known/openid-configuration",
      "bearer_only": true, "use_jwks": true,
      "token_signing_alg_values_expected": "RS256"
    },
    "idira-allowed-scopes": { "scopes": ["cuentas:read"], "match": "any", "audience": "<GUID aud>" }
  }
}
```

### 9.2 Probar APISIX localmente

El perfil `apisix` del `docker-compose.yml` agrega APISIX 3.11 (standalone) delante de la API. Las rutas se generan
desde `.env` y `config/endpoints*.json` dentro de un volumen de Docker.

```bash
docker compose --profile apisix up -d --build
# Gateway: http://localhost:9080   ·   API directa: http://localhost:9001

# Matriz de pruebas a través del gateway
docker compose exec -e TEST_PW='<password>' -e TEST_API_BASE=http://apisix:9080 scope-api python test_service_accounts.py
```

También puedes usar la consola (`/consola`) con el destino **A través de Apache APISIX**, por ejemplo para probar usuarios finales en el navegador.

La salida indica qué capa decidió cada caso: `[APISIX]` para los rechazos del gateway y `[API]` para lo que llegó al backend.

Resultados verificados con tokens reales (APISIX 3.11):

| Caso | Resultado |
|---|---|
| 3 cuentas de servicio × 3 rutas | 9/9: 3 × `200` (API) y 6 × `403` (plugin) |
| Token falsificado con `allowed_scopes` inventado | `401` de `openid-connect` (firma inválida) |
| Sin token | `401` |

---

## 10. Estructura del repositorio

```
├── docker-compose.yml          # modo directo; perfil "apisix" agrega Apache APISIX delante de la API
├── env.example                 # plantilla de .env
├── gateway/
│   ├── render_apisix.py        # genera config.yaml y apisix.yaml de APISIX
│   └── plugins/
│       ├── README.md           # instalación y parámetros del plugin
│       └── apisix/plugins/idira-allowed-scopes.lua
├── config/
│   ├── endpoints.json          # endpoint → scope → rol (genérico)
│   ├── policy.idira.json       # modo recomendado: la API lee allowed_scopes
│   └── policy.json             # modo alternativo: la API mapea scope → grupos
└── app/
    ├── app.py                  # dashboard, consola, OAuth (Auth Code + PKCE, Client Credentials), API
    ├── auth.py                 # validación JWT (JWKS / introspección) y evaluación de política
    ├── test_service_accounts.py
    ├── templates/              # base, dashboard (arquitectura), gateway APISIX, consola
    └── static/                 # estilos Idira
```

Archivos que **no** se versionan: `.env`, `config/*.local.json`.

---

### Referencias

- [Custom OAuth2 Server](https://docs.cyberark.com/manage/latest/en/identity/coreservices/authenticate/oauth2-server/)
- [Authorization code flow](https://docs.cyberark.com/developer/latest/en/developer/oidc/auth-code-flow/)
- [Client credentials flow](https://docs.cyberark.com/developer/latest/en/developer/oauth/client-cred-flow/)
- [Script environment (`LoginUser.RoleNames`, `GroupNames`)](https://docs.cyberark.com/manage/latest/en/identity/applications/appsscriptref/samlscriptenvref/)

> Demo de referencia, sin soporte oficial. Valida la configuración en un tenant de pruebas antes de llevarla a producción.
