"""Demo: API Flask que limita scopes por usuario sobre tokens del OAuth2 Server de Idira.

- /            Dashboard: arquitectura, flujo, resultados verificados y recomendaciones.
- /consola     Consola de pruebas: obtener token (Auth Code + PKCE / Client Credentials) y ver decisiones.
- /api/...     Endpoints protegidos; el mapeo endpoint -> scope está en config/endpoints*.json.
"""
import base64
import hashlib
import json
import os
import secrets
from urllib.parse import urlencode

import jwt
import requests
from flask import Flask, g, jsonify, redirect, render_template, request, session, url_for

from auth import APP_ID, CLIENT_ID, CLIENT_SECRET, TENANT_URL, TokenError, evaluate, load_policy, missing_config, require_scope, validate_token

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

CONFIG_DIR = os.environ.get("CONFIG_DIR", "/config")
REDIRECT_URI = os.environ.get("REDIRECT_URI", "http://localhost:9001/callback")
# APISIX (docker compose --profile apisix): URL interna para la consola y URL publicada para el ejemplo curl
APISIX_URL = os.environ.get("APISIX_URL", "http://apisix:9080").rstrip("/")
APISIX_PUBLIC_URL = os.environ.get("APISIX_PUBLIC_URL", "http://localhost:9080").rstrip("/")
API_PUBLIC_URL = os.environ.get("API_PUBLIC_URL", "http://localhost:9001").rstrip("/")
AUTHORIZE_URL = f"{TENANT_URL}/OAuth2/Authorize/{APP_ID}"
TOKEN_URL = f"{TENANT_URL}/OAuth2/Token/{APP_ID}"


def _load_endpoints():
    """endpoints.local.json (no versionado) tiene prioridad sobre endpoints.json (genérico)."""
    for name in ("endpoints.local.json", "endpoints.json"):
        path = os.path.join(CONFIG_DIR, name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as f:
                return name, json.load(f)["endpoints"]
    raise RuntimeError(f"No se encontró endpoints.json en {CONFIG_DIR}")


ENDPOINTS_FILE, ENDPOINTS = _load_endpoints()
PROTECTED = {e["path"]: e["scope"] for e in ENDPOINTS}
DEFAULT_SCOPES = os.environ.get("DEFAULT_SCOPES") or " ".join(PROTECTED.values())


# ---------------------------------------------------------------- API protegida
def _make_view(endpoint):
    @require_scope(endpoint["scope"])
    def view():
        return jsonify(
            data=endpoint.get("demo_response", "OK (demo)"),
            scope=endpoint["scope"],
            user=g.claims.get("unique_name"),
            decision=g.reason,
        )

    return view


for _ep in ENDPOINTS:
    app.add_url_rule(
        _ep["path"],
        endpoint="api_" + _ep["scope"].replace(":", "_").replace("/", "_"),
        view_func=_make_view(_ep),
        methods=_ep.get("methods", ["GET"]),
    )


@app.context_processor
def inject_config_status():
    return {"missing_config": missing_config()}


@app.get("/health")
def health():
    return jsonify(status="ok", configured=not missing_config(), missing=missing_config(), endpoints=PROTECTED, policy=os.path.basename(os.environ.get("POLICY_FILE", "")))


# ---------------------------------------------------------------- Dashboard
@app.get("/")
def dashboard():
    return render_template(
        "dashboard.html",
        active="dashboard",
        endpoints=ENDPOINTS,
        policy=load_policy(),
        policy_file=os.path.basename(os.environ.get("POLICY_FILE", "")),
    )


@app.get("/api-gateway")
def api_gateway():
    return render_template("api_gateway.html", active="api_gateway", endpoints=ENDPOINTS)


# ---------------------------------------------------------------- Consola de pruebas
def _token_request(data, basic_auth=True):
    """Client Credentials: Idira documenta Authorization Basic.
    Authorization Code: Idira documenta client_id/client_secret en el body (form)."""
    if basic_auth:
        r = requests.post(TOKEN_URL, data=data, auth=(CLIENT_ID, CLIENT_SECRET), timeout=15)
    else:
        data = {**data, "client_id": CLIENT_ID, "client_secret": CLIENT_SECRET}
        r = requests.post(TOKEN_URL, data=data, timeout=15)
    try:
        body = r.json()
    except ValueError:
        body = {"raw": r.text[:500]}
    return r.status_code, body


def _decision_table(token):
    """Evalúa el token contra cada endpoint protegido, sin llamar por HTTP."""
    try:
        claims = validate_token(token)
    except TokenError as e:
        return None, str(e), []
    rows = []
    for path, scope in PROTECTED.items():
        ok, reason = evaluate(claims, scope)
        rows.append({"path": path, "scope": scope, "ok": ok, "reason": reason})
    return claims, None, rows


def _apisix_available():
    try:
        requests.get(APISIX_URL + "/", timeout=2)
        return True
    except requests.RequestException:
        return False


def _apisix_table(token):
    """Llama de verdad a cada ruta a través de APISIX y reporta qué capa respondió."""
    rows = []
    for path, scope in PROTECTED.items():
        try:
            r = requests.get(APISIX_URL + path, headers={"Authorization": f"Bearer {token}"}, timeout=15)
        except requests.RequestException as e:
            return f"No se pudo conectar con APISIX en {APISIX_URL}: {e.__class__.__name__}. Levántalo con: docker compose --profile apisix up -d", []
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code == 200:
            layer, reason = "API", body.get("decision") or "Respuesta del backend"
        elif body.get("gateway") == "apisix":
            layer, reason = "APISIX", body.get("detail") or body.get("error")
        elif r.status_code == 401 and not body:
            layer, reason = "APISIX", "openid-connect rechazó el token (firma, emisor o vigencia)"
        else:
            layer, reason = "API", body.get("detail") or body.get("error") or r.text[:120]
        rows.append({"path": path, "scope": scope, "status": r.status_code, "ok": r.status_code == 200,
                     "layer": layer, "reason": reason})
    return None, rows


@app.post("/consola/modo")
def consola_modo():
    session["modo"] = "apisix" if request.form.get("modo") == "apisix" else "directo"
    return redirect(url_for("consola"))


@app.get("/consola")
def consola():
    token = session.get("access_token")
    modo = session.get("modo", "directo")
    claims, error, rows, gw_error, gw_rows = (None, None, [], None, [])
    if token:
        claims, error, rows = _decision_table(token)
        if modo == "apisix":
            gw_error, gw_rows = _apisix_table(token)
    return render_template(
        "consola.html",
        active="consola",
        token=token,
        claims=claims,
        error=error,
        rows=rows,
        token_error=session.pop("token_error", None),
        default_scopes=DEFAULT_SCOPES,
        policy=load_policy(),
        policy_file=os.path.basename(os.environ.get("POLICY_FILE", "")),
        endpoints_file=ENDPOINTS_FILE,
        tenant=TENANT_URL,
        app_id=APP_ID,
        redirect_uri=REDIRECT_URI,
        first_path=next(iter(PROTECTED)),
        modo=modo,
        gw_rows=gw_rows,
        gw_error=gw_error,
        apisix_up=_apisix_available() if modo == "apisix" else None,
        apisix_url=APISIX_URL,
        curl_base=APISIX_PUBLIC_URL if modo == "apisix" else API_PUBLIC_URL,
    )


@app.post("/login")
def login():
    if missing_config():
        session["token_error"] = {"error": "config_incompleta", "faltan": missing_config()}
        return redirect(url_for("consola"))
    state = secrets.token_urlsafe(16)
    session["oauth_state"] = state
    # PKCE (RFC 7636): Idira lo exige si "Enforce PKCE" está activo o el cliente es público
    verifier = secrets.token_urlsafe(64)
    session["pkce_verifier"] = verifier
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    params = {
        "response_type": "code",
        "client_id": CLIENT_ID,
        "redirect_uri": REDIRECT_URI,
        "scope": request.form.get("scope", DEFAULT_SCOPES),
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    url = f"{AUTHORIZE_URL}?{urlencode(params)}"
    print(f"[login] Redirigiendo a Idira: {url}", flush=True)
    return redirect(url)


@app.get("/callback")
def callback():
    if request.args.get("error"):
        session["token_error"] = {"error": request.args.get("error"), "detail": request.args.get("error_description")}
        return redirect(url_for("consola"))
    if request.args.get("state") != session.pop("oauth_state", None):
        session["token_error"] = {"error": "invalid_state"}
        return redirect(url_for("consola"))
    status, body = _token_request(
        {
            "grant_type": "authorization_code",
            "code": request.args.get("code"),
            "redirect_uri": REDIRECT_URI,
            "code_verifier": session.pop("pkce_verifier", ""),
        },
        basic_auth=False,
    )
    _store_token(status, body)
    return redirect(url_for("consola"))


@app.post("/client-credentials")
def client_credentials():
    if missing_config():
        session["token_error"] = {"error": "config_incompleta", "faltan": missing_config()}
        return redirect(url_for("consola"))
    status, body = _token_request({"grant_type": "client_credentials", "scope": request.form.get("scope", DEFAULT_SCOPES)})
    _store_token(status, body)
    return redirect(url_for("consola"))


@app.post("/paste-token")
def paste_token():
    session["access_token"] = request.form.get("token", "").strip()
    return redirect(url_for("consola"))


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("consola"))


def _store_token(status, body):
    if status == 200 and body.get("access_token"):
        session["access_token"] = body["access_token"]
    else:
        session.pop("access_token", None)
        session["token_error"] = {"status": status, "body": body}


@app.template_filter("unverified")
def unverified(token):
    try:
        return jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError:
        return None


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 9001)), debug=True)
