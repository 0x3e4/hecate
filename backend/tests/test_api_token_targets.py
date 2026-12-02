"""API tokens limited to target patterns (GitHub issue #3).

A pipeline or cluster pushes with its own token, and that token reaches only
the targets its patterns name: ``k8s:prod/*`` cannot write ``k8s:staging/web``
or a repository target, and it runs no checks, which write into no target.
"""
from __future__ import annotations

import time
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import api_tokens
from app.core import auth_throttle, write_auth
from app.core.config import settings
from app.core.write_auth import (
    require_source_archive_upload,
    require_target_write_sbom_import,
    require_token_admin,
    verify_sca_api_key,
)
from app.schemas.api_token import ApiTokenCreateRequest
from app.services.api_token_service import ApiTokenService, get_api_token_service, target_allowed
from app.services.audit_service import get_audit_service
from app.services.scan_service import get_scan_service

from tests.test_api_tokens import FakeAudit, FakeRepo

PASSWORD = "admin-password"
ADMIN = {"X-System-Password": PASSWORD}


# --- matching ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("patterns", "target", "allowed"),
    [
        (None, "anything", True),
        (None, None, True),
        ([], None, True),
        (["k8s:prod/*"], "k8s:prod/shop/web/nginx", True),
        (["k8s:prod/*"], "k8s:staging/shop/web", False),
        (["k8s:prod/*"], "k8s:prod", False),
        (["K8S:Prod/*"], "k8s:prod/x", True),
        (["ghcr.io/acme/web-?"], "ghcr.io/acme/web-1", True),
        (["ghcr.io/acme/web-?"], "ghcr.io/acme/web-12", False),
        (["sbom-import-node-*", "k8s:prod/*"], "sbom-import-node-07", True),
        (["https://github.com/acme/api"], "https://github.com/acme/api", True),
        (["https://github.com/acme/api"], "https://github.com/acme/api-old", False),
        (["*"], "x", True),
        # A check writes into no target, so no pattern covers it.
        (["*"], None, False),
        (["k8s:prod/*"], "", False),
    ],
)
def test_patterns_match_the_whole_target_id(patterns: list[str] | None, target: str | None, allowed: bool) -> None:
    assert target_allowed(patterns, target) is allowed


def test_matching_stays_fast_on_hostile_ids() -> None:
    started = time.perf_counter()
    assert not target_allowed(["*a*a*a*a*a*a*a*a*b"], "a" * 5000)
    assert time.perf_counter() - started < 1


# --- creating ---------------------------------------------------------------------------


def test_patterns_are_trimmed_and_blanks_dropped() -> None:
    request = ApiTokenCreateRequest(name="x", scopes=["sbom:import"], targets=[" k8s:prod/* ", "", "k8s:prod/*", "  "])
    assert request.targets == ["k8s:prod/*"]
    assert ApiTokenCreateRequest(name="x", scopes=["scan:submit"], targets=["  "]).targets is None


@pytest.fixture
def admin_client(monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, FakeAudit]:
    service = ApiTokenService(FakeRepo())  # type: ignore[arg-type]
    audit = FakeAudit()

    async def get_service() -> ApiTokenService:
        return service

    monkeypatch.setattr(write_auth, "get_api_token_service", get_service)
    monkeypatch.setattr(settings, "system_password", PASSWORD)
    monkeypatch.setattr(auth_throttle, "_throttle", auth_throttle.AuthThrottle())
    app = FastAPI()
    app.include_router(api_tokens.router, prefix="/api-tokens", dependencies=[Depends(require_token_admin)])
    app.dependency_overrides[get_api_token_service] = get_service
    app.dependency_overrides[get_audit_service] = lambda: audit
    return TestClient(app), audit


@pytest.mark.parametrize(
    "body",
    [
        # Patterns limit the target-writing scopes; on the others they would promise nothing.
        {"name": "x", "scopes": ["inventory:report"], "targets": ["k8s:prod/*"]},
        {"name": "x", "scopes": ["sbom:import"], "targets": ["x" * 201]},
        {"name": "x", "scopes": ["sbom:import"], "targets": [f"t{i}" for i in range(21)]},
    ],
)
def test_invalid_patterns_are_refused(admin_client, body: dict[str, Any]) -> None:
    client, _ = admin_client
    assert client.post("/api-tokens", json=body, headers=ADMIN).status_code == 422


def test_patterns_show_in_the_list_and_the_audit(admin_client) -> None:
    client, audit = admin_client
    created = client.post(
        "/api-tokens", json={"name": "prod", "scopes": ["sbom:import"], "targets": ["k8s:prod/*"]}, headers=ADMIN
    ).json()
    assert created["targets"] == ["k8s:prod/*"]
    plain = client.post("/api-tokens", json={"name": "any", "scopes": ["scan:submit"]}, headers=ADMIN).json()
    assert plain["targets"] is None
    listed = {item["name"]: item["targets"] for item in client.get("/api-tokens", headers=ADMIN).json()["items"]}
    assert listed == {"prod": ["k8s:prod/*"], "any": None}
    assert client.delete(f"/api-tokens/{created['id']}", headers=ADMIN).status_code == 204
    assert [event[1]["result"]["targets"] for event in audit.events] == [["k8s:prod/*"], None, ["k8s:prod/*"]]


# --- the gates --------------------------------------------------------------------------


@pytest.fixture
def gates(monkeypatch: pytest.MonkeyPatch) -> tuple[TestClient, ApiTokenService]:
    tokens = ApiTokenService(FakeRepo())  # type: ignore[arg-type]

    async def get_tokens() -> ApiTokenService:
        return tokens

    targets = {
        "k8s:prod/shop/web": {"_id": "k8s:prod/shop/web", "type": "sbom-import"},
        "k8s:prod/repo": {"_id": "k8s:prod/repo", "type": "source_repo"},
    }

    async def get_target(target_id: str) -> dict[str, Any] | None:
        return targets.get(target_id)

    monkeypatch.setattr(write_auth, "get_api_token_service", get_tokens)
    monkeypatch.setattr(settings, "system_password", PASSWORD)
    monkeypatch.setattr(settings, "sca_api_key", "ci-key")
    monkeypatch.setattr(auth_throttle, "_throttle", auth_throttle.AuthThrottle())
    app = FastAPI()
    app.dependency_overrides[get_scan_service] = lambda: SimpleNamespace(target_repo=SimpleNamespace(get=get_target))

    @app.post("/scans", dependencies=[Depends(verify_sca_api_key)])
    async def submit() -> dict[str, bool]:
        return {"ok": True}

    @app.post("/import-sbom", dependencies=[Depends(require_target_write_sbom_import)])
    async def imported() -> dict[str, bool]:
        return {"ok": True}

    @app.post("/upload")
    async def upload(_: bool = Depends(require_source_archive_upload)) -> dict[str, bool]:
        return {"ok": True}

    return TestClient(app), tokens


async def _key(tokens: ApiTokenService, scope: str, targets: list[str] | None) -> dict[str, str]:
    created = await tokens.create_token(ApiTokenCreateRequest(name="pipeline", scopes=[scope], targets=targets))
    return {"X-API-Key": created.token}


def _sbom(name: str = "web-01") -> dict[str, Any]:
    return {"bomFormat": "CycloneDX", "specVersion": "1.5", "metadata": {"component": {"name": name}}, "components": []}


async def test_a_scan_token_writes_only_its_targets(gates) -> None:
    client, tokens = gates
    key = await _key(tokens, "scan:submit", ["ghcr.io/acme/*", "https://github.com/acme/api"])

    def scan(**body: Any) -> int:
        return client.post("/scans", json=body, headers=key).status_code

    # The tag is cut off the way submit_scan cuts it, so the pattern names the image.
    assert scan(target="ghcr.io/acme/web:1.4.2", type="container_image") == 200
    assert scan(target="https://github.com/acme/api", type="source_repo") == 200
    assert scan(target="ghcr.io/other/web:1", type="container_image") == 403
    assert scan(target="https://github.com/acme/api-old", type="source_repo") == 403
    # Checks write into no target.
    assert scan(target="ghcr.io/acme/web:1", type="container_image", check=True) == 403
    assert scan(target="ghcr.io/acme/web:1", type="container_image", oneTime=True) == 403
    assert scan(target="ghcr.io/acme/web", type="source_repo", sourceArchiveBase64="UEsF") == 403


async def test_unlimited_tokens_and_the_ci_key_keep_working(gates) -> None:
    client, tokens = gates
    key = await _key(tokens, "scan:submit", None)
    body = {"target": "ghcr.io/other/web:1", "type": "container_image", "check": True}
    assert client.post("/scans", json=body, headers=key).status_code == 200
    assert client.post("/scans", json=body, headers={"X-API-Key": "ci-key"}).status_code == 200
    assert client.post("/upload", headers=key).status_code == 200


async def test_a_limited_token_uploads_no_source_archive(gates) -> None:
    client, tokens = gates
    # An upload always runs as a check.
    assert client.post("/upload", headers=await _key(tokens, "scan:submit", ["*"])).status_code == 403


async def test_an_sbom_token_imports_only_into_its_targets(gates) -> None:
    client, tokens = gates
    key = await _key(tokens, "sbom:import", ["k8s:prod/*"])

    def push(**body: Any) -> int:
        return client.post("/import-sbom", json={"sbom": _sbom(), **body}, headers=key).status_code

    assert push(targetId="k8s:prod/shop/web") == 200
    # A new target is fine when the patterns name it.
    assert push(targetId="k8s:prod/shop/api") == 200
    assert push(targetId="k8s:staging/shop/web") == 403
    # Without an id the SBOM names the target (sbom-import-web-01), which the patterns do not cover.
    assert push() == 403
    assert push(targetId="k8s:prod/shop/web", check=True) == 403
    # The patterns never widen what the scope allows: a repository target stays closed.
    assert push(targetId="k8s:prod/repo") == 403


async def test_a_refused_target_does_not_count_as_a_guess(gates) -> None:
    client, tokens = gates
    key = await _key(tokens, "sbom:import", ["k8s:prod/*"])
    for _ in range(auth_throttle._MAX_ATTEMPTS + 2):
        assert client.post("/import-sbom", json={"sbom": _sbom(), "targetId": "k8s:dev/x"}, headers=key).status_code == 403
    assert client.post("/import-sbom", json={"sbom": _sbom(), "targetId": "k8s:prod/x"}, headers=key).status_code == 200
