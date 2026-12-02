"""Only my stack on the vulnerability list (app/services/stack_index.py).

A vulnerability is in the stack through a finding of a latest scan, a version-checked
SBOM package or a matching inventory product; the list filters OpenSearch on the
document ids of that set.
"""
from __future__ import annotations

from typing import Any

import pytest

from app.schemas.inventory import InventoryItemCreateRequest
from app.schemas.vulnerability import VulnerabilityQuery
from app.services import inventory_service as inventory_module
from app.services import scan_service as scan_service_module
from app.services import stack_index
from app.services.inventory_service import InventoryService, _inventory_cache
from app.services.vulnerability_service import VulnerabilityService
from tests.fake_mongo import FakeCollection
from tests.test_inventory_history import FakeHistoryRepo, FakeInventoryRepo
from tests.test_sbom_version_hits import SCAN_NEW, _component, _service


@pytest.fixture(autouse=True)
def _fresh_caches(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(scan_service_module, "_coverage_state", None)
    monkeypatch.setattr(scan_service_module, "_coverage_state_at", 0.0)
    stack_index.invalidate_stack_index()
    _inventory_cache.invalidate()


def _filters(body: dict[str, Any]) -> list[dict[str, Any]]:
    return body["query"]["bool"]["filter"]


def test_the_query_filters_on_the_stack_ids() -> None:
    service = VulnerabilityService()
    body = service._build_query(VulnerabilityQuery(onlyMyStack=True), stack_ids=frozenset({"CVE-2", "CVE-1"}))
    assert {"terms": {"vuln_id": ["CVE-1", "CVE-2"]}} in _filters(body)
    # An empty stack lists nothing, rather than everything.
    empty = service._build_query(VulnerabilityQuery(onlyMyStack=True), stack_ids=frozenset())
    assert {"bool": {"must_not": {"match_all": {}}}} in _filters(empty)
    # Without the flag the ids are not used.
    plain = service._build_query(VulnerabilityQuery(), stack_ids=frozenset({"CVE-1"}))
    assert not any("terms" in f and "vuln_id" in f["terms"] for f in _filters(plain))


async def test_alias_ids_resolve_to_their_document() -> None:
    vulns = FakeCollection([
        {"_id": "CVE-2026-1", "aliases": ["GHSA-aaaa-bbbb-cccc"]},
        {"_id": "MAL-2026-7", "aliases": []},
    ])
    resolved = await stack_index._resolve({"GHSA-aaaa-bbbb-cccc", "MAL-2026-7", "OSV-unknown"}, vulns)
    assert resolved == {"CVE-2026-1", "MAL-2026-7", "OSV-unknown"}


NODE_DOC = {
    "_id": "CVE-2026-48933",
    "product_slugs": ["node"],
    "impactedProducts": [
        {"vendor": {"slug": "nodejs", "name": "Node.js"}, "product": {"slug": "node", "name": "Node"},
         "versions": [">= 22.0.0, < 22.22.4"]},
    ],
}


async def test_sbom_packages_at_an_affected_version_are_in_the_stack() -> None:
    other = {**NODE_DOC, "_id": "CVE-2026-1", "impactedProducts": [
        {**NODE_DOC["impactedProducts"][0], "versions": ["< 20.0.0"]},
    ]}
    rejected = {**NODE_DOC, "_id": "CVE-2026-2", "rejected": True}
    svc, _ = _service([_component("node", "22.22.3", SCAN_NEW)])
    ids = await svc.sbom_vulnerability_ids(FakeCollection([NODE_DOC, other, rejected]))
    assert ids == {"CVE-2026-48933"}


async def test_inventory_items_bring_their_matching_vulnerabilities(monkeypatch: pytest.MonkeyPatch) -> None:
    vulns = FakeCollection([
        {"_id": "CVE-2026-10", "vendor_slugs": ["f5"], "product_slugs": ["nginx"], "impactedProducts": [
            {"vendor": {"slug": "f5"}, "product": {"slug": "nginx"}, "versions": ["< 1.25.0"]}]},
        {"_id": "CVE-2026-11", "vendor_slugs": ["f5"], "product_slugs": ["nginx"], "impactedProducts": [
            {"vendor": {"slug": "f5"}, "product": {"slug": "nginx"}, "versions": ["< 1.20.0"]}]},
    ])

    class _VulnRepo:
        collection = vulns

        @classmethod
        async def create(cls) -> "_VulnRepo":
            return cls()

    monkeypatch.setattr(inventory_module, "VulnerabilityRepository", _VulnRepo)
    service = InventoryService(FakeInventoryRepo(), FakeHistoryRepo())  # type: ignore[arg-type]

    async def no_eol(*_: Any) -> None:
        return None

    monkeypatch.setattr(service, "_auto_resolve_eol", no_eol)
    await service.create_item(InventoryItemCreateRequest(name="nginx", vendorSlug="f5", productSlug="nginx", version="1.24.0"))
    assert await service.stack_vulnerability_ids() == {"CVE-2026-10"}


async def test_the_index_unites_the_parts_caches_and_survives_a_failing_one(monkeypatch: pytest.MonkeyPatch) -> None:
    calls = {"n": 0}

    async def findings() -> set[str]:
        calls["n"] += 1
        return {"GHSA-x"}

    async def sbom() -> set[str]:
        raise RuntimeError("mongo down")

    async def inventory() -> set[str]:
        return {"CVE-2026-3"}

    async def resolve(ids: set[str], collection: Any = None) -> set[str]:
        return {"CVE-2026-9" if i == "GHSA-x" else i for i in ids}

    monkeypatch.setattr(stack_index.settings, "sca_enabled", True)
    monkeypatch.setattr(stack_index, "_finding_ids", findings)
    monkeypatch.setattr(stack_index, "_sbom_ids", sbom)
    monkeypatch.setattr(stack_index, "_inventory_ids", inventory)
    monkeypatch.setattr(stack_index, "_resolve", resolve)
    assert await stack_index.stack_vulnerability_ids() == {"CVE-2026-9", "CVE-2026-3"}
    await stack_index.stack_vulnerability_ids()
    assert calls["n"] == 1  # cached
    # An inventory write drops the cache.
    _inventory_cache.invalidate()
    await stack_index.stack_vulnerability_ids()
    assert calls["n"] == 2


def test_the_list_route_passes_only_my_stack() -> None:
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    from app.api.v1 import vulnerabilities as vuln_api
    from app.schemas.vulnerability import PagedVulnerabilityResponse
    from app.services.vulnerability_service import get_vulnerability_service

    seen: list[bool] = []

    class _Service:
        async def search_paginated(self, query: VulnerabilityQuery, *, limit: int, offset: int) -> PagedVulnerabilityResponse:
            seen.append(query.only_my_stack)
            return PagedVulnerabilityResponse(total=0, items=[])

    app = FastAPI()
    app.include_router(vuln_api.router, prefix="/vulnerabilities")
    app.dependency_overrides[get_vulnerability_service] = lambda: _Service()
    http = TestClient(app)
    assert http.get("/vulnerabilities", params={"onlyMyStack": "true"}).status_code == 200
    assert http.get("/vulnerabilities").status_code == 200
    assert seen == [True, False]
