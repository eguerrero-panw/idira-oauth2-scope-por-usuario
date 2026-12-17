"""Matriz de pruebas Client Credentials: cada cuenta de servicio x cada endpoint.

Cada cuenta de TEST_ACCOUNTS debe tener SOLO el rol del endpoint en la misma posición
de config/endpoints*.json. Resultado esperado: 200 en "su" endpoint y 403 en los demás.

Uso:
    docker compose exec -e TEST_PW='...' scope-api python test_service_accounts.py
Variables:
    TEST_ACCOUNTS  cuentas separadas por coma (p. ej. en .env), en el orden de los endpoints
    TEST_PW        contraseña (si no se pasa, se pide por consola)
"""
import getpass
import json
import os

import jwt
import requests

TENANT = os.environ["IDIRA_TENANT_URL"].rstrip("/")
APP_ID = os.environ["IDIRA_APP_ID"]
TOKEN_URL = f"{TENANT}/OAuth2/Token/{APP_ID}"
# TEST_API_BASE=http://apisix:9080 para probar a través de APISIX
API = os.environ.get("TEST_API_BASE", "http://localhost:9001").rstrip("/")
CONFIG_DIR = os.environ.get("CONFIG_DIR", "/config")


def _endpoints():
    for name in ("endpoints.local.json", "endpoints.json"):
        path = os.path.join(CONFIG_DIR, name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                return [(e["path"], e["scope"]) for e in json.load(f)["endpoints"]]
    raise SystemExit("No se encontró config/endpoints.json")


ENDPOINT_SCOPES = _endpoints()
ENDPOINTS = [p for p, _ in ENDPOINT_SCOPES]
SCOPES = " ".join(s for _, s in ENDPOINT_SCOPES)
ACCOUNTS = [a.strip() for a in os.environ.get("TEST_ACCOUNTS", "").split(",") if a.strip()]
if len(ACCOUNTS) != len(ENDPOINTS):
    raise SystemExit(f"Define TEST_ACCOUNTS con {len(ENDPOINTS)} cuentas separadas por coma (orden: {ENDPOINTS}).")

EXPECTED = {acc: {ep: (200 if i == j else 403) for j, ep in enumerate(ENDPOINTS)} for i, acc in enumerate(ACCOUNTS)}


def get_token(user, password):
    r = requests.post(
        TOKEN_URL,
        data={"grant_type": "client_credentials", "scope": SCOPES},
        auth=(user, password),
        timeout=20,
    )
    try:
        body = r.json()
    except ValueError:
        body = {"raw": r.text[:300]}
    return r.status_code, body


def main():
    password = os.environ.get("TEST_PW")
    if not password:
        try:
            password = getpass.getpass("Contraseña de las cuentas de servicio: ")
        except EOFError:
            raise SystemExit("Sin terminal interactiva: pasa la contraseña con -e TEST_PW='...' en docker compose exec.")
    failures = 0
    for user in ACCOUNTS:
        print(f"\n=== {user} ===")
        status, body = get_token(user, password)
        token = body.get("access_token")
        if status != 200 or not token:
            print(f"  ✗ No se obtuvo token ({status}): {json.dumps(body)[:300]}")
            failures += 1
            continue
        print(f"  token: {'JWT' if token.count('.') == 2 else 'opaco'} · scope otorgado: {body.get('scope')}")
        if token.count(".") == 2:
            c = jwt.decode(token, options={"verify_signature": False})
            print(f"  claims: iss={c.get('iss')} aud={c.get('aud')} unique_name={c.get('unique_name')} sub={c.get('sub')}")
            print(f"  groups: {c.get('groups', '(claim ausente: falta script en Advanced)')}")
            print(f"  scope (claim JWT): {c.get('scope')} · allowed_scopes: {c.get('allowed_scopes', '(ausente)')}")
        for ep in ENDPOINTS:
            r = requests.get(API + ep, headers={"Authorization": f"Bearer {token}"}, timeout=20)
            exp = EXPECTED[user][ep]
            ok = r.status_code == exp
            failures += 0 if ok else 1
            try:
                b = r.json()
            except ValueError:
                b = {}
            detail = b.get("detail") or b.get("decision") or r.text[:100]
            # Quién decidió: el gateway responde con "gateway": "apisix"; la API responde con su propio motivo
            capa = "APISIX" if b.get("gateway") == "apisix" else "API"
            print(f"  {'✓' if ok else '✗'} {ep:22} {r.status_code} (esperado {exp}) [{capa}] – {detail}")
    print(f"\nDestino: {API}")
    print(f"Resultado: {'TODAS LAS PRUEBAS OK' if failures == 0 else f'{failures} fallas'}")


if __name__ == "__main__":
    main()
