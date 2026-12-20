"""OAuth 2.0 Authorization Server for MCP that delegates user authentication to an upstream IdP.

Hecate exposes the AS endpoints required by the MCP spec (DCR + Auth Code + PKCE)
so that Claude Desktop / mcp-remote / Cursor / VS Code can self-register and run
the standard OAuth flow against /mcp. The actual human-facing consent step is
delegated to the configured IdP (GitHub / Microsoft Entra / generic OIDC) via a
nested OAuth flow:

  MCP client -> Hecate /authorize -> IdP authorize -> IdP callback -> Hecate /idp/callback
              -> Hecate mints auth code -> redirect back to MCP client -> /token (PKCE)
              -> Hecate access token bound to {identity, email, scope, ip}

Tokens carry the resolved upstream identity and a scope string. Read tools accept
any valid token; write tools additionally require the `mcp:write` scope which is
granted only when the user's source IP matches MCP_WRITE_IP_SAFELIST at
authorization time (and is re-checked at request time in `require_write_scope`).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlencode, urlsplit

import structlog
from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from app.core.config import settings
from app.mcp import oauth_providers
from app.mcp.audit import log_oauth_event
from app.mcp.security import RateLimiter
from app.repositories.mcp_oauth_repository import McpOAuthRepository
from app.utils.request import get_security_client_ip

log = structlog.get_logger()

router = APIRouter()

# Short-lived sign-in state stays in memory only: a restart in the middle of a
# sign-in just means signing in again.
_pending_auths: dict[str, dict[str, Any]] = {}  # idp_state -> pending MCP authorize request
_auth_codes: dict[str, dict[str, Any]] = {}  # MCP auth code -> {client_id, redirect_uri, code_challenge, scope, identity, email, ip, expires}
# Registered clients and issued tokens also live in MongoDB (McpOAuthRepository),
# so a restart signs nobody out. These dicts are caches in front of it; tokens are
# keyed by the SHA-256 of their value, never the value itself.
_registered_clients: dict[str, dict[str, Any]] = {}  # client_id -> DCR record
_access_tokens: dict[str, dict[str, Any]] = {}  # sha256(access_token) -> {client_id, scope, identity, email, ip, expires}
_refresh_tokens: dict[str, dict[str, Any]] = {}  # sha256(refresh_token) -> same fields as an access token

_PENDING_TTL = 600  # 10 minutes for the entire IdP round-trip
_AUTH_CODE_TTL = 300
# Registration is open by design, so the store it fills has to stay bounded.
_CLIENT_TTL = 30 * 24 * 3600
_MAX_REGISTERED_CLIENTS = 5000
_MAX_REDIRECT_URIS = 10
_MAX_REDIRECT_URI_LENGTH = 2048
_MAX_CLIENT_NAME_LENGTH = 200
_registration_limiter = RateLimiter(60)
# Authorize is anonymous too, and every call holds a pending entry for ten minutes
# and writes an audit row, so it gets the same treatment.
_authorize_limiter = RateLimiter(30)
_MAX_PENDING_AUTHS = 2000
_MAX_STATE_LENGTH = 512
# An S256 challenge is the unpadded base64url of a SHA-256 digest: always 43 characters.
_S256_CHALLENGE = re.compile(r"[A-Za-z0-9_-]{43}")
# A cached token is checked against the database again after this long, so a
# token revoked there (CLI `mcp-revoke-tokens`) stops working within a minute.
_RECHECK_SECONDS = 60
# A replaced refresh token keeps working this long, for a client whose refresh
# answer got lost on the way (a proxy timeout, a restart mid-request).
_REFRESH_REUSE_GRACE = 60


def _access_token_ttl() -> int:
    return max(1, settings.mcp_access_token_ttl_hours) * 3600


def _refresh_token_ttl() -> int:
    return max(0, settings.mcp_refresh_token_ttl_days) * 86400


def _grant_types() -> list[str]:
    return ["authorization_code", "refresh_token"] if _refresh_token_ttl() else ["authorization_code"]


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


# ---------- Persistence (best effort: without MongoDB the caches still work) ----------

_store: McpOAuthRepository | None = None
_UNAVAILABLE = object()


async def _get_store() -> McpOAuthRepository | None:
    global _store
    if _store is None:
        try:
            _store = await McpOAuthRepository.create()
        except Exception as exc:  # noqa: BLE001 - fall back to memory, as before
            log.warning("mcp.oauth.store_unavailable", error=str(exc))
            return None
    return _store


def _to_document(kind: str, record: dict[str, Any]) -> dict[str, Any]:
    doc = {k: v for k, v in record.items() if not k.startswith("_")}
    doc["kind"] = kind
    doc["expires_at"] = datetime.fromtimestamp(record["expires"], tz=UTC)
    return doc


def _from_document(doc: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in doc.items() if k not in ("_id", "kind", "expires_at")}


async def _store_put(kind: str, key: str, record: dict[str, Any]) -> None:
    store = await _get_store()
    if store is None:
        return
    try:
        await store.put(f"{kind}:{key}", _to_document(kind, record))
    except Exception as exc:  # noqa: BLE001
        log.warning("mcp.oauth.store_write_failed", kind=kind, error=str(exc))


async def _store_get(kind: str, key: str) -> Any:
    """The stored record, None when there is none, or _UNAVAILABLE when the store cannot answer."""
    store = await _get_store()
    if store is None:
        return _UNAVAILABLE
    try:
        doc = await store.get(f"{kind}:{key}")
    except Exception as exc:  # noqa: BLE001
        log.warning("mcp.oauth.store_read_failed", kind=kind, error=str(exc))
        return _UNAVAILABLE
    return _from_document(doc) if doc else None


async def _store_delete(kind: str, key: str) -> None:
    store = await _get_store()
    if store is None:
        return
    try:
        await store.delete(f"{kind}:{key}")
    except Exception as exc:  # noqa: BLE001
        log.warning("mcp.oauth.store_delete_failed", kind=kind, error=str(exc))


async def _store_set_expiry(kind: str, key: str, expires: float) -> None:
    store = await _get_store()
    if store is None:
        return
    try:
        await store.set_fields(
            f"{kind}:{key}",
            {"expires": expires, "expires_at": datetime.fromtimestamp(expires, tz=UTC)},
        )
    except Exception as exc:  # noqa: BLE001
        log.warning("mcp.oauth.store_write_failed", kind=kind, error=str(exc))


async def load_registered_clients() -> int:
    """Fill the client cache from MongoDB at startup, so known clients can sign in again."""
    store = await _get_store()
    if store is None:
        return 0
    try:
        docs = await store.list_kind("client", _MAX_REGISTERED_CLIENTS)
    except Exception as exc:  # noqa: BLE001
        log.warning("mcp.oauth.store_read_failed", kind="client", error=str(exc))
        return 0
    now = time.time()
    for doc in docs:
        record = _from_document(doc)
        if record.get("client_id") and record.get("expires", 0) >= now:
            _registered_clients[record["client_id"]] = record
    log.info("mcp.oauth.clients_loaded", count=len(_registered_clients))
    return len(_registered_clients)


async def _find_client(client_id: str) -> dict[str, Any] | None:
    client = _registered_clients.get(client_id)
    if client is None:
        stored = await _store_get("client", client_id)
        if isinstance(stored, dict) and stored.get("expires", 0) >= time.time():
            client = stored
            _registered_clients[client_id] = client
    return client


async def _touch_client(client_id: str) -> None:
    client = await _find_client(client_id)
    if client is None:
        return
    client["expires"] = time.time() + _CLIENT_TTL
    await _store_set_expiry("client", client_id, client["expires"])


async def _lookup_token(kind: str, cache: dict[str, dict[str, Any]], token: str) -> dict[str, Any] | None:
    key = _hash(token)
    now = time.time()
    data = cache.get(key)
    if data is None or now - data.get("_checked", 0) > _RECHECK_SECONDS:
        stored = await _store_get(kind, key)
        if stored is None:
            cache.pop(key, None)
            data = None
        elif stored is not _UNAVAILABLE:
            data = {**stored, "_checked": now}
            cache[key] = data
    if data is None:
        return None
    if data["expires"] < now:
        cache.pop(key, None)
        await _store_delete(kind, key)
        return None
    return data


async def revoke_all_tokens() -> int:
    """Delete every issued access and refresh token (clients stay registered)."""
    _access_tokens.clear()
    _refresh_tokens.clear()
    store = await _get_store()
    if store is None:
        return 0
    return await store.delete_kinds(["access", "refresh"])


@dataclass
class TokenInfo:
    identity: str
    email: str
    scope: str
    client_id: str
    issued_at_ip: str


def _base_url(request: Request) -> str:
    if settings.mcp_public_url:
        return settings.mcp_public_url.rstrip("/")
    proto = request.headers.get("x-forwarded-proto", request.url.scheme)
    host = request.headers.get("x-forwarded-host") or request.headers.get("host", request.url.netloc)
    return f"{proto}://{host}"


def _client_ip(request: Request) -> str:
    """Resolve the client IP used for the ``mcp:write`` IP safelist decision.

    Delegates to :func:`get_security_client_ip`, which only honours a forwarded
    header when the direct peer is a configured trusted proxy and then takes the
    right-most (proxy-observed) hop — so a client cannot forge a safelisted
    source address by prepending ``X-Forwarded-For``.
    """
    return get_security_client_ip(request)


def _cleanup_expired() -> None:
    now = time.time()
    for store in (_pending_auths, _auth_codes, _access_tokens, _refresh_tokens, _registered_clients):
        expired = [k for k, v in store.items() if v.get("expires", 0) < now]
        for k in expired:
            del store[k]


def _ip_in_safelist(ip_str: str, safelist_csv: str) -> bool:
    """Check if an IP is in a CSV of IPs/CIDRs. Returns False on parse error or empty list."""
    import ipaddress

    if not ip_str or not safelist_csv:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    for entry in safelist_csv.split(","):
        entry = entry.strip()
        if not entry:
            continue
        try:
            if "/" in entry:
                if ip in ipaddress.ip_network(entry, strict=False):
                    return True
            else:
                if ip == ipaddress.ip_address(entry):
                    return True
        except ValueError:
            log.warning("mcp.oauth.bad_safelist_entry", entry=entry)
            continue
    return False


_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1"}


def _redirect_uri_allowed(redirect_uri: str) -> bool:
    """Check a client redirect_uri against MCP_ALLOWED_REDIRECT_HOSTS.

    Dynamic client registration is open, so without this an attacker could
    register a client whose redirect_uri points at their own server and phish
    a victim into a login that hands them a token bound to the victim's
    identity. Loopback redirects are safe to allow because nobody else can
    listen on the victim's machine. Plain ``http`` is only accepted for those.
    """
    allowed_raw = (settings.mcp_allowed_redirect_hosts or "").strip()
    try:
        parts = urlsplit(redirect_uri)
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    if not parts.scheme or not host or parts.username or parts.password or parts.fragment:
        return False
    if parts.scheme.lower() == "http" and host not in _LOOPBACK_HOSTS:
        return False
    if allowed_raw == "*":
        return True
    for entry in allowed_raw.split(","):
        entry = entry.strip().lower()
        if not entry:
            continue
        if entry.startswith("*."):
            if host.endswith(entry[1:]):
                return True
        elif host == entry:
            return True
    return False


def _user_allowed(identity: str, email: str) -> bool:
    """Check identity/email against MCP_ALLOWED_USERS. Empty list = allow all."""
    raw = (settings.mcp_allowed_users or "").strip()
    if not raw:
        return True
    allowed = {item.strip().lower() for item in raw.split(",") if item.strip()}
    return identity.lower() in allowed or (email and email.lower() in allowed)


# ---------- OAuth Metadata (RFC 8414) ----------

def _as_metadata(request: Request) -> dict[str, Any]:
    base = _base_url(request)
    return {
        "issuer": base,
        "authorization_endpoint": f"{base}/mcp/oauth/authorize",
        "token_endpoint": f"{base}/mcp/oauth/token",
        "registration_endpoint": f"{base}/mcp/oauth/register",
        "response_types_supported": ["code"],
        "grant_types_supported": _grant_types(),
        "token_endpoint_auth_methods_supported": ["client_secret_post", "none"],
        "code_challenge_methods_supported": ["S256"],
        "scopes_supported": ["mcp:read", "mcp:write"],
    }


@router.get("/.well-known/oauth-authorization-server")
async def oauth_metadata(request: Request) -> JSONResponse:
    return JSONResponse(_as_metadata(request))


# Path-suffixed variant per RFC 8414 §3 / RFC 9728 §3.1 — clients that resolve
# the AS via the resource URL will append the resource path.
@router.get("/.well-known/oauth-authorization-server/mcp")
async def oauth_metadata_suffixed(request: Request) -> JSONResponse:
    return JSONResponse(_as_metadata(request))


# ---------- Protected Resource Metadata (RFC 9728) ----------

def _prm_metadata(request: Request) -> dict[str, Any]:
    base = _base_url(request)
    return {
        "resource": f"{base}/mcp",
        "authorization_servers": [base],
        "bearer_methods_supported": ["header"],
        "scopes_supported": ["mcp:read", "mcp:write"],
    }


@router.get("/.well-known/oauth-protected-resource")
async def protected_resource_metadata(request: Request) -> JSONResponse:
    return JSONResponse(_prm_metadata(request))


# Path-suffixed variant per RFC 9728 §3.1 — for resource https://host/mcp the
# canonical metadata URL is https://host/.well-known/oauth-protected-resource/mcp.
# Latest Anthropic / Claude MCP clients fetch this form.
@router.get("/.well-known/oauth-protected-resource/mcp")
async def protected_resource_metadata_suffixed(request: Request) -> JSONResponse:
    return JSONResponse(_prm_metadata(request))


# ---------- Dynamic Client Registration (RFC 7591) ----------

@router.post("/mcp/oauth/register")
async def register_client(request: Request) -> JSONResponse:
    _cleanup_expired()
    if not _registration_limiter.check(_client_ip(request)):
        return JSONResponse({"error": "temporarily_unavailable"}, status_code=429)
    try:
        body = await request.json()
    except Exception:
        return JSONResponse({"error": "invalid_request"}, status_code=400)
    if not isinstance(body, dict):
        return JSONResponse({"error": "invalid_request"}, status_code=400)

    redirect_uris = body.get("redirect_uris", [])
    if (
        not redirect_uris
        or not isinstance(redirect_uris, list)
        or len(redirect_uris) > _MAX_REDIRECT_URIS
        or any(isinstance(u, str) and len(u) > _MAX_REDIRECT_URI_LENGTH for u in redirect_uris)
    ):
        return JSONResponse(
            {"error": "invalid_request", "error_description": "redirect_uris required"},
            status_code=400,
        )
    rejected = [u for u in redirect_uris if not isinstance(u, str) or not _redirect_uri_allowed(u)]
    if rejected:
        log.warning("mcp.oauth.redirect_uri_rejected", redirect_uris=rejected)
        return JSONResponse(
            {
                "error": "invalid_redirect_uri",
                "error_description": "redirect_uri host is not in MCP_ALLOWED_REDIRECT_HOSTS",
            },
            status_code=400,
        )

    client_name = str(body.get("client_name", "MCP Client"))[:_MAX_CLIENT_NAME_LENGTH]
    if len(_registered_clients) >= _MAX_REGISTERED_CLIENTS:
        oldest = min(_registered_clients, key=lambda k: _registered_clients[k]["created_at"])
        del _registered_clients[oldest]
        await _store_delete("client", oldest)

    client_id = secrets.token_urlsafe(24)
    client_secret = secrets.token_urlsafe(32)
    # The secret is handed out because clients expect one; PKCE is what binds a
    # code to its client, so only a hash is kept.
    record = {
        "client_id": client_id,
        "client_secret_hash": _hash(client_secret),
        "redirect_uris": redirect_uris,
        "client_name": client_name,
        "created_at": time.time(),
        "expires": time.time() + _CLIENT_TTL,
    }
    _registered_clients[client_id] = record
    await _store_put("client", client_id, record)
    log.info("mcp.oauth.client_registered", client_id=client_id, name=client_name)
    return JSONResponse(
        {
            "client_id": client_id,
            "client_secret": client_secret,
            "client_name": client_name,
            "redirect_uris": redirect_uris,
            "grant_types": _grant_types(),
            "response_types": ["code"],
            "token_endpoint_auth_method": "client_secret_post",
        },
        status_code=201,
    )


# ---------- Authorization Endpoint ----------

@router.get("/mcp/oauth/authorize")
async def authorize(request: Request) -> Any:
    """Stash the MCP client request and redirect the user to the IdP."""
    _cleanup_expired()
    if not _authorize_limiter.check(_client_ip(request)):
        return HTMLResponse("<h1>Error: Too many authorization requests</h1>", status_code=429)
    params = request.query_params
    client_id = params.get("client_id", "")
    redirect_uri = params.get("redirect_uri", "")
    state = params.get("state", "")
    code_challenge = params.get("code_challenge", "")
    code_challenge_method = params.get("code_challenge_method", "")

    # The client MUST be registered (via DCR) and the redirect_uri MUST exactly
    # match one it registered. Previously an empty/unknown client_id skipped
    # redirect_uri validation entirely, so an attacker-crafted authorize link
    # with redirect_uri=https://evil/ would receive the victim's auth code.
    client = await _find_client(client_id) if client_id else None
    if client:
        await _touch_client(client_id)
    if client is None:
        return HTMLResponse("<h1>Error: Unknown or missing client_id</h1>", status_code=400)
    # Re-checked here too, so tightening the allowlist also covers clients
    # that registered before the change.
    if (
        not redirect_uri
        or redirect_uri not in client["redirect_uris"]
        or not _redirect_uri_allowed(redirect_uri)
    ):
        return HTMLResponse("<h1>Error: Invalid redirect_uri</h1>", status_code=400)

    # PKCE is mandatory (S256). Without it, an intercepted auth code could be
    # redeemed at the token endpoint by anyone holding the code.
    if not code_challenge:
        return HTMLResponse("<h1>Error: code_challenge required (PKCE S256)</h1>", status_code=400)
    if code_challenge_method and code_challenge_method != "S256":
        return HTMLResponse("<h1>Error: Only S256 code challenge method is supported</h1>", status_code=400)
    if not _S256_CHALLENGE.fullmatch(code_challenge):
        return HTMLResponse("<h1>Error: Malformed code_challenge</h1>", status_code=400)
    if len(state) > _MAX_STATE_LENGTH:
        return HTMLResponse("<h1>Error: state is too long</h1>", status_code=400)
    if len(_pending_auths) >= _MAX_PENDING_AUTHS:
        log.warning("mcp.oauth.pending_store_full", size=len(_pending_auths))
        return HTMLResponse("<h1>Error: Too many pending sign-ins, try again shortly</h1>", status_code=503)

    try:
        provider = oauth_providers.get_provider()
    except oauth_providers.ProviderError as exc:
        log.error("mcp.oauth.provider_unavailable", error=str(exc))
        return HTMLResponse(f"<h1>MCP OAuth not configured: {exc}</h1>", status_code=500)

    idp_state = secrets.token_urlsafe(32)
    callback_url = f"{_base_url(request)}/mcp/oauth/idp/callback"
    _pending_auths[idp_state] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "mcp_state": state,
        "code_challenge": code_challenge,
        "code_challenge_method": code_challenge_method,
        "expires": time.time() + _PENDING_TTL,
    }

    client_ip = _client_ip(request)
    await log_oauth_event(
        event="authorize_initiated",
        provider=provider.name,
        client_ip=client_ip,
        mcp_client_id=client_id,
    )

    try:
        idp_url = await oauth_providers.resolve_authorize_url(idp_state, callback_url)
    except Exception as exc:
        log.error("mcp.oauth.authorize_url_failed", error=str(exc))
        del _pending_auths[idp_state]
        return HTMLResponse(f"<h1>OAuth provider error: {exc}</h1>", status_code=502)

    return RedirectResponse(url=idp_url, status_code=302)


# ---------- IdP Callback ----------

@router.get("/mcp/oauth/idp/callback")
async def idp_callback(request: Request) -> Any:
    """Receive the IdP redirect, exchange code, fetch user, mint MCP auth code."""
    _cleanup_expired()
    params = request.query_params
    idp_state = params.get("state", "")
    idp_code = params.get("code", "")
    idp_error = params.get("error", "")

    pending = _pending_auths.pop(idp_state, None)
    if pending is None:
        log.warning("mcp.oauth.callback_unknown_state")
        return HTMLResponse("<h1>Error: Unknown or expired authorization state</h1>", status_code=400)

    client_ip = _client_ip(request)
    provider = oauth_providers.get_provider()

    if idp_error or not idp_code:
        await log_oauth_event(
            event="authorize_denied",
            provider=provider.name,
            client_ip=client_ip,
            reason=f"idp_error:{idp_error or 'no_code'}",
            mcp_client_id=pending["client_id"],
        )
        return _redirect_with_error(pending, "access_denied", idp_error or "no_code")

    callback_url = f"{_base_url(request)}/mcp/oauth/idp/callback"
    try:
        idp_token = await provider.exchange_code(idp_code, callback_url)
        user = await provider.fetch_user(idp_token)
    except oauth_providers.ProviderError as exc:
        log.warning("mcp.oauth.callback_provider_error", error=str(exc))
        await log_oauth_event(
            event="authorize_denied",
            provider=provider.name,
            client_ip=client_ip,
            reason=f"provider_error:{exc}",
            mcp_client_id=pending["client_id"],
        )
        return _redirect_with_error(pending, "server_error", "idp_exchange_failed")

    if not _user_allowed(user.identity, user.email):
        await log_oauth_event(
            event="authorize_denied",
            provider=provider.name,
            identity=user.identity,
            email=user.email,
            client_ip=client_ip,
            reason="user_not_allowlisted",
            mcp_client_id=pending["client_id"],
        )
        return _redirect_with_error(pending, "access_denied", "user_not_allowlisted")

    scope = "mcp:read"
    if _ip_in_safelist(client_ip, settings.mcp_write_ip_safelist):
        scope = "mcp:read mcp:write"

    code = secrets.token_urlsafe(32)
    _auth_codes[code] = {
        "client_id": pending["client_id"],
        "redirect_uri": pending["redirect_uri"],
        "code_challenge": pending["code_challenge"],
        "code_challenge_method": pending["code_challenge_method"],
        "scope": scope,
        "identity": user.identity,
        "email": user.email,
        "ip": client_ip,
        "expires": time.time() + _AUTH_CODE_TTL,
    }

    await log_oauth_event(
        event="authorize_success",
        provider=provider.name,
        identity=user.identity,
        email=user.email,
        client_ip=client_ip,
        granted_scope=scope,
        mcp_client_id=pending["client_id"],
    )

    redirect_uri = pending["redirect_uri"]
    redirect_params = {"code": code}
    if pending["mcp_state"]:
        redirect_params["state"] = pending["mcp_state"]
    separator = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(
        url=f"{redirect_uri}{separator}{urlencode(redirect_params)}",
        status_code=302,
    )


def _redirect_with_error(pending: dict[str, Any], error: str, description: str) -> RedirectResponse:
    redirect_uri = pending["redirect_uri"]
    if not redirect_uri:
        return HTMLResponse(  # type: ignore[return-value]
            f"<h1>Authorization failed: {error}</h1><p>{description}</p>",
            status_code=400,
        )
    params = {"error": error, "error_description": description}
    if pending.get("mcp_state"):
        params["state"] = pending["mcp_state"]
    separator = "&" if "?" in redirect_uri else "?"
    return RedirectResponse(url=f"{redirect_uri}{separator}{urlencode(params)}", status_code=302)


# ---------- Token Endpoint ----------

@router.post("/mcp/oauth/token")
async def token_exchange(request: Request) -> JSONResponse:
    _cleanup_expired()
    content_type = request.headers.get("content-type", "")
    if "application/json" in content_type:
        try:
            body = await request.json()
        except Exception:
            return JSONResponse({"error": "invalid_request"}, status_code=400)
    else:
        form = await request.form()
        body = dict(form)

    grant_type = body.get("grant_type", "")
    client_id = body.get("client_id", "")

    if grant_type == "refresh_token" and _refresh_token_ttl():
        return await _refresh_grant(str(body.get("refresh_token", "")), str(client_id))
    if grant_type != "authorization_code":
        return JSONResponse(
            {"error": "unsupported_grant_type", "error_description": "Only authorization_code and refresh_token are supported"},
            status_code=400,
        )

    code = body.get("code", "")
    redirect_uri = body.get("redirect_uri", "")
    code_verifier = body.get("code_verifier", "")

    if not code or code not in _auth_codes:
        return JSONResponse(
            {"error": "invalid_grant", "error_description": "Invalid or expired authorization code"},
            status_code=400,
        )

    auth_code = _auth_codes.pop(code)

    if auth_code["expires"] < time.time():
        return JSONResponse(
            {"error": "invalid_grant", "error_description": "Authorization code expired"},
            status_code=400,
        )

    if client_id and auth_code["client_id"] and client_id != auth_code["client_id"]:
        return JSONResponse(
            {"error": "invalid_grant", "error_description": "Client ID mismatch"},
            status_code=400,
        )

    if redirect_uri and auth_code["redirect_uri"] and redirect_uri != auth_code["redirect_uri"]:
        return JSONResponse(
            {"error": "invalid_grant", "error_description": "Redirect URI mismatch"},
            status_code=400,
        )

    if auth_code.get("code_challenge"):
        if not code_verifier:
            return JSONResponse(
                {"error": "invalid_grant", "error_description": "code_verifier required for PKCE"},
                status_code=400,
            )
        expected = base64.urlsafe_b64encode(
            hashlib.sha256(code_verifier.encode("ascii")).digest()
        ).rstrip(b"=").decode("ascii")
        if not hmac.compare_digest(expected, auth_code["code_challenge"]):
            log.warning("mcp.oauth.pkce_failed", client_id=client_id)
            return JSONResponse(
                {"error": "invalid_grant", "error_description": "PKCE verification failed"},
                status_code=400,
            )

    grant = {
        "client_id": client_id or auth_code["client_id"],
        "scope": auth_code["scope"],
        "identity": auth_code["identity"],
        "email": auth_code["email"],
        "ip": auth_code["ip"],
        "auth_time": time.time(),
    }
    response = await _issue_tokens(grant)

    await log_oauth_event(
        event="token_issued",
        provider=oauth_providers.get_provider().name,
        identity=grant["identity"],
        email=grant["email"],
        client_ip=grant["ip"],
        granted_scope=grant["scope"],
        mcp_client_id=grant["client_id"],
    )
    return response


async def _issue_tokens(grant: dict[str, Any]) -> JSONResponse:
    """Mint an access token (and a refresh token, unless switched off) for one grant."""
    now = time.time()
    access_token = secrets.token_urlsafe(48)
    access = {**grant, "expires": now + _access_token_ttl()}
    access_key = _hash(access_token)
    _access_tokens[access_key] = {**access, "_checked": now}
    await _store_put("access", access_key, access)

    body: dict[str, Any] = {
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": _access_token_ttl(),
        "scope": grant["scope"],
    }
    if _refresh_token_ttl():
        refresh_token = secrets.token_urlsafe(48)
        refresh = {**grant, "expires": now + _refresh_token_ttl()}
        refresh_key = _hash(refresh_token)
        _refresh_tokens[refresh_key] = {**refresh, "_checked": now}
        await _store_put("refresh", refresh_key, refresh)
        body["refresh_token"] = refresh_token
    return JSONResponse(body, headers={"Cache-Control": "no-store"})


async def _refresh_grant(refresh_token: str, client_id: str) -> JSONResponse:
    """Swap a refresh token for a new access and refresh token (the old one is replaced)."""
    invalid = JSONResponse(
        {"error": "invalid_grant", "error_description": "Invalid or expired refresh token"},
        status_code=400,
    )
    if not refresh_token:
        return invalid
    data = await _lookup_token("refresh", _refresh_tokens, refresh_token)
    if data is None:
        return invalid
    if client_id and data["client_id"] and client_id != data["client_id"]:
        return JSONResponse(
            {"error": "invalid_grant", "error_description": "Client ID mismatch"},
            status_code=400,
        )
    provider_name = oauth_providers.get_provider().name
    if not _user_allowed(data["identity"], data["email"]):
        await _drop_token("refresh", _refresh_tokens, refresh_token)
        await log_oauth_event(
            event="authorize_denied",
            provider=provider_name,
            identity=data["identity"],
            email=data["email"],
            reason="user_not_allowlisted",
            mcp_client_id=data["client_id"],
        )
        return invalid

    # Rotation: the old token keeps working for a short grace period only, in
    # case the client never got this answer, then it lapses.
    key = _hash(refresh_token)
    grace_until = min(data["expires"], time.time() + _REFRESH_REUSE_GRACE)
    if grace_until < data["expires"]:
        data["expires"] = grace_until
        await _store_set_expiry("refresh", key, grace_until)

    grant = {k: data[k] for k in ("client_id", "scope", "identity", "email", "ip") if k in data}
    grant["auth_time"] = data.get("auth_time", time.time())
    response = await _issue_tokens(grant)
    await _touch_client(grant["client_id"])

    await log_oauth_event(
        event="token_refreshed",
        provider=provider_name,
        identity=grant["identity"],
        email=grant["email"],
        client_ip=grant.get("ip"),
        granted_scope=grant["scope"],
        mcp_client_id=grant["client_id"],
    )
    return response


async def _drop_token(kind: str, cache: dict[str, dict[str, Any]], token: str) -> None:
    key = _hash(token)
    cache.pop(key, None)
    await _store_delete(kind, key)


# ---------- Token Validation (used by auth middleware) ----------

async def get_oauth_token_info(token: str) -> TokenInfo | None:
    """Look up an OAuth access token. Returns None if missing, expired or no longer allowed."""
    data = await _lookup_token("access", _access_tokens, token)
    if data is None:
        return None
    # Tokens now outlive restarts, so a user taken off MCP_ALLOWED_USERS has to
    # lose access on their next request, not when the token runs out.
    if not _user_allowed(data["identity"], data["email"]):
        await _drop_token("access", _access_tokens, token)
        return None
    return TokenInfo(
        identity=data["identity"],
        email=data["email"],
        scope=data["scope"],
        client_id=data["client_id"],
        issued_at_ip=data["ip"],
    )


def get_dcr_client_name(client_id: str | None) -> str | None:
    """Return the registered `client_name` for a DCR client, or None."""
    if not client_id:
        return None
    record = _registered_clients.get(client_id)
    if not record:
        return None
    name = record.get("client_name")
    return str(name) if name else None
