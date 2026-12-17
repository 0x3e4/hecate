"""EPSS in search results (issue #5).

The index stores the score as ``epssScore`` (``opensearch_document`` dumps by
alias); the search previews read ``epss_score`` and always returned null
while the detail page showed the value.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from app.models.vulnerability import VulnerabilityDocument
from app.schemas.vulnerability import VulnerabilityQuery
from app.services import vulnerability_service as vs
from app.services.vulnerability_service import VulnerabilityService


def _indexed_source() -> dict[str, Any]:
    doc = VulnerabilityDocument(
        vuln_id="CVE-2021-44228",
        title="Log4Shell",
        summary="Apache Log4j2 JNDI features do not protect against attacker-controlled LDAP endpoints.",
        epss_score=0.94358,
        ingested_at=datetime(2026, 12, 1, tzinfo=UTC),
    )
    return doc.opensearch_document()


def test_the_index_stores_the_camel_case_key() -> None:
    source = _indexed_source()
    assert source.get("epssScore") == 0.94358
    assert "epss_score" not in source


@pytest.fixture
def one_hit(monkeypatch: pytest.MonkeyPatch) -> None:
    source = _indexed_source()

    async def search(_index: str, _body: dict[str, Any], **_kw: Any) -> dict[str, Any]:
        return {"hits": {"hits": [{"_source": source}], "total": {"value": 1}}}

    async def no_catalog(**_kwargs: Any) -> tuple[list[str], list[str], list[str]]:
        return [], [], []

    monkeypatch.setattr(vs, "async_search", search)
    monkeypatch.setattr(vs, "_resolve_catalog_filters", no_catalog)


async def test_search_carries_epss(one_hit: None) -> None:
    service = VulnerabilityService.__new__(VulnerabilityService)
    previews = await service.search(VulnerabilityQuery(searchTerm="CVE-2021-44228"))
    assert [p.epss_score for p in previews] == [0.9436]


async def test_the_paged_list_carries_epss(one_hit: None) -> None:
    service = VulnerabilityService.__new__(VulnerabilityService)
    page = await service.search_paginated(VulnerabilityQuery(searchTerm="CVE-2021-44228"), limit=10, offset=0)
    assert [p.epss_score for p in page.items] == [0.9436]


def test_a_legacy_snake_case_key_still_reads() -> None:
    service = VulnerabilityService.__new__(VulnerabilityService)
    source = {"vuln_id": "CVE-2020-0001", "title": "", "summary": "", "epss_score": 0.5}
    assert service._build_preview_from_hit({"_source": source}).epss_score == 0.5
