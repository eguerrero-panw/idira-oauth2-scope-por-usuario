"""Genera la configuración standalone de Apache APISIX para la demo.

Lee IDIRA_* del entorno (.env) y config/endpoints(.local).json y escribe apisix.yaml en OUT_DIR.
Por cada endpoint crea una ruta con:
  - openid-connect (bearer_only + use_jwks): valida firma, exp e iss con el discovery de la app en Idira
  - idira-allowed-scopes (plugin propio en gateway/plugins): exige el scope de la ruta en allowed_scopes (y valida aud)
"""
import json
import os

TENANT = os.environ.get("IDIRA_TENANT_URL", "").rstrip("/")
APP_ID = os.environ.get("IDIRA_APP_ID", "")
AUDIENCE = os.environ.get("IDIRA_AUDIENCE", "").strip()
CONFIG_DIR = os.environ.get("CONFIG_DIR", "/config")
OUT_DIR = os.environ.get("OUT_DIR", "/out")
UPSTREAM = os.environ.get("APISIX_UPSTREAM", "scope-api:9001")

if not TENANT or not APP_ID or "<" in TENANT + APP_ID:
    raise SystemExit("Faltan IDIRA_TENANT_URL / IDIRA_APP_ID en .env")

DISCOVERY = f"{TENANT}/{APP_ID}/.well-known/openid-configuration"


def endpoints():
    for name in ("endpoints.local.json", "endpoints.json"):
        path = os.path.join(CONFIG_DIR, name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                return json.load(f)["endpoints"]
    raise SystemExit("No se encontró config/endpoints.json")


def route(i, ep):
    scopes_conf = {"scopes": [ep["scope"]], "match": "any", "claim": "allowed_scopes"}
    if AUDIENCE:
        scopes_conf["audience"] = AUDIENCE
    return {
        "id": f"r{i}",
        "uri": ep["path"],
        "methods": ep.get("methods", ["GET"]),
        "upstream": {"type": "roundrobin", "nodes": {UPSTREAM: 1}},
        "plugins": {
            # 1) Valida firma, exp e iss con el discovery de la app en Idira (prioridad 2599)
            "openid-connect": {
                "client_id": "apisix-demo",          # no se usa en bearer_only + use_jwks
                "client_secret": "no-se-usa",
                "discovery": DISCOVERY,
                "bearer_only": True,
                "use_jwks": True,
                "token_signing_alg_values_expected": "RS256",
                "set_userinfo_header": False,
            },
            # 2) Exige el scope de la ruta en allowed_scopes (plugin propio, prioridad 2580)
            "idira-allowed-scopes": scopes_conf,
        },
    }


CONFIG_YAML = """apisix:
  extra_lua_path: "/opt/idira/?.lua"     # carga gateway/plugins/apisix/plugins/*.lua
deployment:
  role: data_plane
  role_data_plane:
    config_provider: yaml
plugins:                                 # en producción: agregar idira-allowed-scopes a la lista existente
  - openid-connect
  - idira-allowed-scopes
  - request-id
  - ip-restriction
  - limit-count
  - cors
  - proxy-rewrite
"""


def main():
    eps = endpoints()
    conf = {"routes": [route(i, ep) for i, ep in enumerate(eps, 1)]}
    os.makedirs(OUT_DIR, exist_ok=True)
    with open(os.path.join(OUT_DIR, "config.yaml"), "w", encoding="utf-8") as f:
        f.write(CONFIG_YAML)
    # JSON es YAML válido; APISIX standalone exige la marca #END al final
    with open(os.path.join(OUT_DIR, "apisix.yaml"), "w", encoding="utf-8") as f:
        f.write(json.dumps(conf, ensure_ascii=False, indent=2) + "\n#END\n")
    print(f"[apisix] {len(eps)} rutas generadas · discovery={DISCOVERY.replace(TENANT, '{tenant}')}", flush=True)
    for ep in eps:
        print(f"[apisix]   {ep['path']} -> exige '{ep['scope']}' en allowed_scopes", flush=True)


if __name__ == "__main__":
    main()
