"""Shared test setup.

Scan imports, target listings and target deletes call the inventory system
service. Without a database it would try MongoDB and wait out the driver's
30 s server selection; every test gets an in-memory one instead (tests that
need their own set ``inventory_system_service._service`` themselves).
"""
from __future__ import annotations

import pytest

from app.repositories.csaf_repository import CsafDocumentRepository, CsafSourceRepository
from app.repositories.followed_service_repository import FollowedServiceRepository, ServiceEventRepository
from app.repositories.inventory_repository import InventoryRepository
from app.repositories.inventory_system_repository import InventorySystemRepository
from app.repositories.scan_target_repository import ScanTargetRepository
from app.services import csaf_service, followed_service_service, inventory_system_service
from app.services.followed_service_service import FollowedServiceService
from app.services.inventory_system_service import InventorySystemService

from tests.fake_mongo import FakeCollection


@pytest.fixture(autouse=True)
def _in_memory_inventory_systems(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        inventory_system_service,
        "_service",
        InventorySystemService(
            InventorySystemRepository(FakeCollection(unique=("name_key",))),
            ScanTargetRepository(FakeCollection()),
            InventoryRepository(FakeCollection()),
        ),
    )


@pytest.fixture(autouse=True)
def _in_memory_followed_services(monkeypatch: pytest.MonkeyPatch) -> None:
    """Inventory backups list followed services; without this they would wait for MongoDB."""
    monkeypatch.setattr(
        followed_service_service,
        "_service",
        FollowedServiceService(
            FollowedServiceRepository(FakeCollection(unique=("name_key",))),
            ServiceEventRepository(FakeCollection()),
        ),
    )


@pytest.fixture(autouse=True)
def _in_memory_csaf(monkeypatch: pytest.MonkeyPatch) -> None:
    """Inventory matching asks CSAF for vendor statements; without this it would wait for MongoDB."""
    csaf_service.invalidate_hits()
    monkeypatch.setattr(
        csaf_service,
        "_service",
        csaf_service.CsafService(
            CsafSourceRepository(FakeCollection(unique=("name_key",))),
            CsafDocumentRepository(FakeCollection(), FakeCollection()),
        ),
    )


@pytest.fixture(autouse=True)
def _in_memory_mcp_oauth(monkeypatch: pytest.MonkeyPatch) -> None:
    """MCP OAuth keeps clients and tokens in MongoDB; give every test its own empty store."""
    from app.mcp import oauth
    from app.repositories.mcp_oauth_repository import McpOAuthRepository

    monkeypatch.setattr(oauth, "_store", McpOAuthRepository(FakeCollection()))
    oauth._access_tokens.clear()
    oauth._refresh_tokens.clear()
