"""Validación de tokens emitidos por el OAuth2 Server de Idira y política scope -> usuario."""
import json
import os
from functools import wraps

import jwt
import requests
from flask import g, jsonify, request

TENANT_URL = os.environ.get("IDIRA_TENANT_URL", "").strip().rstrip("/")
APP_ID = os.environ.get("IDIRA_APP_ID", "").strip()
CLIENT_ID = os.environ.get("IDIRA_CLIENT_ID", "")
CLIENT_SECRET = os.environ.get("IDIRA_CLIENT_SECRET", "")
JWKS_URL = os.environ.get("IDIRA_JWKS_URL") or f"{TENANT_URL}/OAuth2/Keys/{APP_ID}"
INTROSPECT_URL = f"{TENANT_URL}/OAuth2/Introspect/{APP_ID}"
EXPECTED_ISSUER = os.environ.get("IDIRA_ISSUER", "").strip()
EXPECTED_AUDIENCE = os.environ.get("IDIRA_AUDIENCE", "").strip()
POLICY_FILE = os.environ.get("POLICY_FILE", "/config/policy.idira.json")


def missing_config():
    """Variables obligatorias que faltan o siguen con el valor de ejemplo de env.example."""
    required = {
        "IDIRA_TENANT_URL": TENANT_URL,
        "IDIRA_APP_ID": APP_ID,
        "IDIRA_CLIENT_ID": CLIENT_ID,
        "IDIRA_CLIENT_SECRET": CLIENT_SECRET,
    }
    return [k for k, v in required.items() if not v or "<" in v]


CONFIGURED = not missing_config()
_jwks_client = jwt.PyJWKClient(JWKS_URL, cache_keys=True) if TENANT_URL and APP_ID else None

if not CONFIGURED:
    print(f"[config] Falta configurar en .env: {', '.join(missing_config())}. "
          "El dashboard funciona; la consola y la API necesitan un tenant real.", flush=True)


class TokenError(Exception):
    pass


def load_policy():
    # Se lee en cada request para poder editar policy.json sin reiniciar el contenedor.
    with open(POLICY_FILE, encoding="utf-8") as f:
        return json.load(f)


def _validate_jwt(token):
    if _jwks_client is None:
        raise TokenError("Configuración incompleta: define IDIRA_TENANT_URL e IDIRA_APP_ID en .env (ver env.example).")
    try:
        signing_key = _jwks_client.get_signing_key_from_jwt(token)
    except Exception as e:  # noqa: BLE001
        raise TokenError(f"No se pudo obtener la llave de firma desde {JWKS_URL}: {e}")

    options = {"verify_aud": bool(EXPECTED_AUDIENCE), "verify_iss": bool(EXPECTED_ISSUER)}
    try:
        return jwt.decode(
            token,
            signing_key.key,
            algorithms=["RS256"],
            audience=EXPECTED_AUDIENCE or None,
            issuer=EXPECTED_ISSUER or None,
            options=options,
            leeway=30,
        )
    except jwt.InvalidIssuerError:
        actual = jwt.decode(token, options={"verify_signature": False}).get("iss")
        raise TokenError(f"Issuer inválido. Esperado '{EXPECTED_ISSUER}', recibido '{actual}'. Ajusta IDIRA_ISSUER.")
    except jwt.InvalidAudienceError:
        actual = jwt.decode(token, options={"verify_signature": False}).get("aud")
        raise TokenError(f"Audience inválido. Esperado '{EXPECTED_AUDIENCE}', recibido '{actual}'. Ajusta IDIRA_AUDIENCE.")
    except jwt.PyJWTError as e:
        raise TokenError(f"Token inválido: {e}")


def _introspect(token):
    """Para tokens opacos: consulta el endpoint de introspección de Idira."""
    r = requests.post(
        INTROSPECT_URL,
        data={"token": token},
        auth=(CLIENT_ID, CLIENT_SECRET),
        timeout=15,
    )
    if r.status_code != 200:
        raise TokenError(f"Introspección falló ({r.status_code}): {r.text[:300]}")
    data = r.json()
    if not data.get("active"):
        raise TokenError("Token inactivo o expirado (introspección).")
    return data


def validate_token(token):
    if token.count(".") == 2:
        return _validate_jwt(token)
    return _introspect(token)


def token_scopes(claims):
    scope = claims.get("scope", "")
    if isinstance(scope, list):
        return scope
    return scope.split()


def evaluate(claims, required_scope):
    """Devuelve (permitido, motivo)."""
    policy = load_policy()
    scopes = token_scopes(claims)
    if required_scope not in scopes:
        return False, f"El token no contiene el scope '{required_scope}' (scopes: {scopes})"

    # Modo "idira": la regla scope<->rol vive en el script Advanced de Idira.
    # La API solo exige que el scope esté en el claim que calcula Idira.
    if policy.get("mode") == "idira":
        claim = policy.get("allowed_scopes_claim", "allowed_scopes")
        granted = token_groups(claims, claim) if claim != "scope" else {s.lower() for s in scopes}
        # el claim puede venir separado por espacios o comas
        granted = {p for g in granted for p in g.split()}
        if required_scope.lower() in granted:
            return True, f"Idira otorgó '{required_scope}' en el claim '{claim}'"
        return False, f"Idira NO otorgó '{required_scope}' (claim '{claim}': {sorted(granted) or 'vacío'})"

    rule = policy.get("scopes", {}).get(required_scope)
    if rule is None:
        if policy.get("default", "deny") == "allow":
            return True, f"Scope '{required_scope}' sin regla en la política; default=allow"
        return False, f"Scope '{required_scope}' sin regla en la política; default=deny"

    claim_name = policy.get("identity_claim", "unique_name")
    identity = str(claims.get(claim_name, "")).lower()

    # 1) Por grupo/rol (claim agregado por el script Advanced de la app en Idira)
    group_claim = policy.get("group_claim", "groups")
    user_groups = token_groups(claims, group_claim)
    allowed_groups = {grp.lower() for grp in rule.get("allowed_groups", [])}
    matched = sorted(allowed_groups & user_groups)
    if matched:
        return True, f"'{identity}' autorizado para '{required_scope}' por grupo {matched}"

    # 2) Por usuario (respaldo / excepciones puntuales)
    allowed = [u.lower() for u in rule.get("allowed_users", [])]
    if "*" in allowed or identity in allowed:
        return True, f"'{identity}' autorizado para '{required_scope}' por usuario"
    return False, (
        f"'{identity}' NO está autorizado para '{required_scope}' "
        f"(grupos en token: {sorted(user_groups) or 'ninguno'}; requeridos: {sorted(allowed_groups) or 'ninguno'})"
    )


def token_groups(claims, claim_name):
    """Acepta el claim como lista JSON o como string separado por comas."""
    value = claims.get(claim_name)
    if not value:
        return set()
    if isinstance(value, str):
        value = value.split(",")
    return {str(v).strip().lower() for v in value if str(v).strip()}


def require_scope(required_scope):
    def decorator(fn):
        @wraps(fn)
        def wrapper(*args, **kwargs):
            header = request.headers.get("Authorization", "")
            if not header.startswith("Bearer "):
                return jsonify(error="missing_token", detail="Falta header Authorization: Bearer <token>"), 401
            try:
                claims = validate_token(header[7:].strip())
            except TokenError as e:
                return jsonify(error="invalid_token", detail=str(e)), 401

            ok, reason = evaluate(claims, required_scope)
            if not ok:
                return jsonify(error="forbidden", required_scope=required_scope, detail=reason), 403
            g.claims = claims
            g.reason = reason
            return fn(*args, **kwargs)

        return wrapper

    return decorator
