--
-- idira-allowed-scopes · plugin para Apache APISIX 3.x
--
-- Autoriza cada ruta según el claim `allowed_scopes` que el script Advanced del OAuth2 Server
-- de Idira agrega al JWT (scopes pedidos ∩ scopes habilitados por los roles del usuario).
--
-- IMPORTANTE: este plugin NO valida la firma del token. Debe usarse en la misma ruta junto con
-- `openid-connect` (bearer_only + use_jwks), que tiene mayor prioridad (2599), corre antes y
-- rechaza con 401 cualquier token inválido o vencido. Por seguridad, si la ruta no tiene
-- `openid-connect` habilitado, este plugin rechaza la petición (require_openid_connect = true).
--
-- Ejemplo de configuración en la ruta:
--   "idira-allowed-scopes": {
--     "scopes": ["cuentas:read"],       -- scopes que exige la ruta
--     "match": "any",                   -- any: basta uno · all: deben estar todos
--     "claim": "allowed_scopes",        -- claim calculado por Idira
--     "audience": "<GUID aud>",         -- opcional: valida el claim aud
--     "forward_headers": true           -- agrega X-Idira-User / X-Idira-Allowed-Scopes al upstream
--   }
--
local core   = require("apisix.core")
local cjson  = require("cjson.safe")
local ngx    = ngx
local type   = type
local ipairs = ipairs

local plugin_name = "idira-allowed-scopes"

local schema = {
    type = "object",
    properties = {
        scopes = {
            type = "array", minItems = 1, uniqueItems = true,
            items = { type = "string", minLength = 1, pattern = [[^\S+$]] },
        },
        match = { type = "string", enum = { "any", "all" }, default = "any" },
        claim = { type = "string", minLength = 1, default = "allowed_scopes" },
        audience = { type = "string", minLength = 1 },
        forward_headers = { type = "boolean", default = true },
        require_openid_connect = { type = "boolean", default = true },
    },
    required = { "scopes" },
}

local _M = {
    version  = 0.1,
    priority = 2580,          -- menor que openid-connect (2599): corre después de validar la firma
    name     = plugin_name,
    schema   = schema,
}


function _M.check_schema(conf)
    return core.schema.check(schema, conf)
end


local function deny(status, err, detail, extra)
    local body = { error = err, detail = detail, gateway = "apisix", plugin = plugin_name }
    if extra then
        for k, v in pairs(extra) do body[k] = v end
    end
    if status == 403 then
        -- RFC 6750 §3.1
        ngx.header["WWW-Authenticate"] = 'Bearer error="insufficient_scope", scope="'
                                         .. (extra and extra.required_scopes or "") .. '"'
    end
    return status, body
end


local function bearer_token(ctx)
    local h = core.request.header(ctx, "Authorization")
    if h then
        local t = h:match("^[Bb]earer%s+(%S+)%s*$")
        if t then return t end
    end
    -- openid-connect también acepta X-Access-Token
    return core.request.header(ctx, "X-Access-Token")
end


local function decode_payload(token)
    local p = token:match("^[^.]+%.([^.]+)%.[^.]*$")
    if not p then return nil end
    p = p:gsub("-", "+"):gsub("_", "/")
    local pad = #p % 4
    if pad > 0 then p = p .. string.rep("=", 4 - pad) end
    local raw = ngx.decode_base64(p)
    if not raw then return nil end
    local claims = cjson.decode(raw)
    if type(claims) ~= "table" then return nil end
    return claims
end


-- El claim puede venir como string ("a b c", Idira) o como arreglo JSON
local function claim_set(value)
    local set = {}
    if type(value) == "string" then
        for s in value:gmatch("%S+") do set[s] = true end
    elseif type(value) == "table" then
        for _, s in ipairs(value) do
            if type(s) == "string" then set[s] = true end
        end
    end
    return set
end


local function route_has_oidc(ctx)
    local route = ctx.matched_route and ctx.matched_route.value
    local plugins = route and route.plugins
    return plugins and plugins["openid-connect"] ~= nil
end


function _M.access(conf, ctx)
    if conf.require_openid_connect and not route_has_oidc(ctx) then
        core.log.error(plugin_name, ": la ruta no tiene openid-connect; se rechaza por seguridad")
        return deny(500, "misconfigured", "idira-allowed-scopes requiere openid-connect en la misma ruta")
    end

    local token = bearer_token(ctx)
    if not token then
        return deny(401, "missing_token", "Falta Authorization: Bearer <token>")
    end

    local claims = decode_payload(token)
    if not claims then
        return deny(401, "invalid_token", "El token no es un JWT legible")
    end

    if conf.audience and claims.aud ~= conf.audience then
        return deny(401, "invalid_audience", "El claim aud no corresponde a esta API", { aud = claims.aud })
    end

    local granted = claim_set(claims[conf.claim])
    local required = table.concat(conf.scopes, " ")
    local ok = (conf.match == "all")
    for _, s in ipairs(conf.scopes) do
        if conf.match == "all" then
            if not granted[s] then ok = false break end
        else
            if granted[s] then ok = true break end
        end
    end

    if not ok then
        return deny(403, "insufficient_scope",
            "Idira no otorgó " .. required .. " en el claim " .. conf.claim,
            { required_scopes = required, allowed_scopes = claims[conf.claim] or "",
              user = claims.unique_name or claims.sub })
    end

    if conf.forward_headers then
        core.request.set_header(ctx, "X-Idira-User", claims.unique_name or claims.sub or "")
        local v = claims[conf.claim]
        core.request.set_header(ctx, "X-Idira-Allowed-Scopes",
            type(v) == "table" and table.concat(v, " ") or (v or ""))
    end
end


return _M
