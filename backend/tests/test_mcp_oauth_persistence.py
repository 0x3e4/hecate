"""MCP sign-ins outlive a restart, and refresh tokens keep a client signed in."""
from __future__ import annotations

import asyncio
import base64
import hashlib
import time

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.core.config import settings
from app.mcp import oauth
from app.mcp.security import RateLimiter

REDIRECT = "http://localhost:1234/callback"
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()


@pytest.fixture(autouse=True)
def setup(monkeypatch: pytest.MonkeyPatch) -> None:
    class Provider:
        name = "test"

    async def no_audit(**_kwargs: object) -> None:
        return None

    monkeypatch.setattr(oauth, "_registration_limiter", RateLimiter(10_000))
    monkeypatch.setattr(oauth.oauth_providers, "get_provider", lambda: Provider())
    monkeypatch.setattr(oauth, "log_oauth_event", no_audit)
    monkeypatch.setattr(settings, "mcp_allowed_redirect_hosts", "localhost")
    monkeypatch.setattr(settings, "mcp_allowed_users", "")
    monkeypatch.setattr(settings, "mcp_access_token_ttl_hours", 24)
    monkeypatch.setattr(settings, "mcp_refresh_token_ttl_days", 30)
    oauth._registered_clients.clear()
    oauth._auth_codes.clear()


@pytest.fixture
def client() -> TestClient:
    app = FastAPI()
    app.include_router(oauth.router)
    return TestClient(app)


def _restart() -> None:
    """What a backend restart leaves behind: nothing in memory."""
    oauth._registered_clients.clear()
    oauth._access_tokens.clear()
    oauth._refresh_tokens.clear()


def _info(token: str) -> oauth.TokenInfo | None:
    return asyncio.run(oauth.get_oauth_token_info(token))


def _sign_in(client: TestClient) -> tuple[str, dict]:
    client_id = client.post("/mcp/oauth/register", json={"redirect_uris": [REDIRECT]}).json()["client_id"]
    oauth._auth_codes["code"] = {
        "client_id": client_id,
        "redirect_uri": REDIRECT,
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "scope": "mcp:read",
        "identity": "alice",
        "email": "alice@example.org",
        "ip": "203.0.113.5",
        "expires": time.time() + 60,
    }
    response = client.post(
        "/mcp/oauth/token",
        data={
            "grant_type": "authorization_code",
            "code": "code",
            "redirect_uri": REDIRECT,
            "code_verifier": VERIFIER,
            "client_id": client_id,
        },
    )
    assert response.status_code == 200, response.text
    return client_id, response.json()


def _refresh(client: TestClient, token: str, client_id: str = "") -> object:
    data = {"grant_type": "refresh_token", "refresh_token": token}
    if client_id:
        data["client_id"] = client_id
    return client.post("/mcp/oauth/token", data=data)


def test_sign_in_returns_a_refresh_token(client: TestClient) -> None:
    _, tokens = _sign_in(client)
    assert tokens["refresh_token"]
    assert tokens["expires_in"] == 24 * 3600
    assert _info(tokens["access_token"]).identity == "alice"


def test_tokens_and_clients_survive_a_restart(client: TestClient) -> None:
    client_id, tokens = _sign_in(client)
    _restart()

    assert _info(tokens["access_token"]).identity == "alice"
    assert asyncio.run(oauth.load_registered_clients()) == 1
    assert client_id in oauth._registered_clients
    assert _refresh(client, tokens["refresh_token"], client_id).status_code == 200


def test_a_client_unknown_in_memory_is_read_from_the_store(client: TestClient) -> None:
    client_id, _ = _sign_in(client)
    _restart()
    assert asyncio.run(oauth._find_client(client_id))["client_id"] == client_id


def test_the_store_holds_no_token_or_secret(client: TestClient) -> None:
    _, tokens = _sign_in(client)
    stored = repr(oauth._store.collection.docs)
    assert tokens["access_token"] not in stored
    assert tokens["refresh_token"] not in stored
    assert "client_secret'" not in stored


def test_refresh_rotates_the_token(client: TestClient) -> None:
    client_id, tokens = _sign_in(client)
    response = _refresh(client, tokens["refresh_token"], client_id)
    assert response.status_code == 200
    fresh = response.json()
    assert fresh["refresh_token"] != tokens["refresh_token"]
    assert _info(fresh["access_token"]).scope == "mcp:read"

    # The old one works for the grace period only.
    key = oauth._hash(tokens["refresh_token"])
    stored = asyncio.run(oauth._store.get(f"refresh:{key}"))
    assert stored["expires"] <= time.time() + oauth._REFRESH_REUSE_GRACE
    oauth._refresh_tokens[key]["expires"] = time.time() - 1
    asyncio.run(oauth._store_set_expiry("refresh", key, time.time() - 1))
    assert _refresh(client, tokens["refresh_token"], client_id).status_code == 400
    assert _refresh(client, fresh["refresh_token"], client_id).status_code == 200


def test_refresh_needs_the_same_client(client: TestClient) -> None:
    _, tokens = _sign_in(client)
    assert _refresh(client, tokens["refresh_token"], "someone-else").status_code == 400
    assert _refresh(client, "not-a-token").status_code == 400


def test_a_user_taken_off_the_allowlist_loses_access(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    _, tokens = _sign_in(client)
    monkeypatch.setattr(settings, "mcp_allowed_users", "bob")
    assert _info(tokens["access_token"]) is None
    assert _refresh(client, tokens["refresh_token"]).status_code == 400


def test_revoked_tokens_stop_working(client: TestClient) -> None:
    _, tokens = _sign_in(client)
    assert asyncio.run(oauth.revoke_all_tokens()) == 2
    assert _info(tokens["access_token"]) is None
    assert _refresh(client, tokens["refresh_token"]).status_code == 400


def test_a_revocation_elsewhere_reaches_the_cache(client: TestClient) -> None:
    _, tokens = _sign_in(client)
    asyncio.run(oauth._store.delete_kinds(["access", "refresh"]))
    assert _info(tokens["access_token"]) is not None  # still cached
    oauth._access_tokens[oauth._hash(tokens["access_token"])]["_checked"] = 0
    assert _info(tokens["access_token"]) is None


def test_refresh_tokens_can_be_switched_off(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "mcp_refresh_token_ttl_days", 0)
    _, tokens = _sign_in(client)
    assert "refresh_token" not in tokens
    assert client.get("/.well-known/oauth-authorization-server").json()["grant_types_supported"] == ["authorization_code"]
    assert _refresh(client, "anything").json()["error"] == "unsupported_grant_type"


def test_metadata_and_registration_offer_refresh(client: TestClient) -> None:
    assert "refresh_token" in client.get("/.well-known/oauth-authorization-server").json()["grant_types_supported"]
    registered = client.post("/mcp/oauth/register", json={"redirect_uris": [REDIRECT]}).json()
    assert registered["grant_types"] == ["authorization_code", "refresh_token"]


def test_expired_access_tokens_are_refused(client: TestClient) -> None:
    _, tokens = _sign_in(client)
    oauth._access_tokens[oauth._hash(tokens["access_token"])]["expires"] = time.time() - 1
    assert _info(tokens["access_token"]) is None
