"""CSAF sources: parsing real documents, vers ranges, matching, reading a source.

Fixtures are real TLP:WHITE answers of 2026-12-19, trimmed: Siemens SSA-579716
(vers ranges, the release line in the product name), Cisco's nginx advisory
(version tree and relationships, one vulnerability kept), BSI WID-SEC-W-2026-5424
(``<2.4`` next to a CPE), Siemens' provider metadata and the first three
entries of its ROLIE feed, the first three lines of Cisco's changes.csv.
Fortinet FG-IR-26-280 and FG-IR-26-292 (whole, small) and the first three items
of Fortinet's PSIRT RSS feed, which links a CSAF document per advisory.
"""
from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from app.repositories.csaf_repository import CsafDocumentRepository, CsafSourceRepository
from app.schemas.csaf import CsafSourceRequest
from app.services import csaf_service as cs
from app.services.csaf_documents import (
    affected_cves,
    cpe_parts,
    flatten_products,
    item_keys,
    line_of,
    parse_document,
    tlp_allowed,
    vendor_keys,
    vers_contains,
)
from app.services.ingestion.csaf_client import (
    CsafError,
    Distribution,
    Listed,
    check_url,
    parse_changes_csv,
    parse_csaf_rss,
    parse_provider_metadata,
    parse_rolie_feed,
)
from tests.fake_mongo import FakeCollection

FIXTURES = Path(__file__).parent / "fixtures"


def _json(name: str) -> Any:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _entries(name: str) -> list[dict[str, Any]]:
    return [{**e, "doc_id": name} for e in parse_document(_json(name)).entries]


# ---------------------------------------------------------------------------
# Documents
# ---------------------------------------------------------------------------


def test_siemens_document_summary_and_ranges() -> None:
    doc = parse_document(_json("csaf_siemens.json"))
    assert doc.tracking_id == "SSA-579716" and doc.publisher == "Siemens ProductCERT" and doc.tlp == "WHITE"
    assert doc.url == "https://cert-portal.siemens.com/productcert/html/ssa-579716.html"
    assert doc.cve_ids == ["CVE-2026-135278"] and doc.severity == "medium"
    v10 = next(e for e in doc.entries if e["product"] == "Mendix Runtime V10")
    assert v10["range"] == "vers:intdot/<10.24.30" and v10["line"] == "10" and v10["status"] == "affected"
    assert "siemens|mendixruntime" in v10["keys"]


def test_cisco_tree_gives_versions_per_build_and_relationship_ids() -> None:
    data = _json("csaf_cisco.json")
    products = flatten_products(data["product_tree"])
    builds = [p for p in products.values() if p.product == "Cisco NX-OS Software" and p.version == "9.3(3)"]
    assert builds and builds[0].vendor == "Cisco"
    # Relationship ids inherit the component they reference.
    rel = data["product_tree"]["relationships"][0]
    assert products[rel["full_product_name"]["product_id"]].product == products[rel["product_reference"]].product
    doc = parse_document(data)
    assert doc.cve_ids == ["CVE-2026-123633"] and doc.severity == "high"


def test_bsi_document_range_and_cpe() -> None:
    doc = parse_document(_json("csaf_bsi.json"))
    assert doc.tracking_id == "WID-SEC-W-2026-5424" and doc.publisher_category == "other"
    assert doc.severity == "high"  # aggregate "hoch"
    assert [e["range"] for e in doc.entries] == ["<2.4"]


def test_parse_document_refuses_other_json() -> None:
    with pytest.raises(ValueError):
        parse_document({"document": {"title": "x"}})
    with pytest.raises(ValueError):
        parse_document([1, 2])


@pytest.mark.parametrize(
    ("version", "vers", "expected"),
    [
        ("10.20", "vers:intdot/<10.24.30", True),
        ("10.24.30", "vers:intdot/<10.24.30", False),
        ("1.5", "vers:generic/>=1.0|<2.0", True),
        ("2.0", "vers:generic/>=1.0|<2.0", False),
        ("0.9", "vers:generic/>=1.0|<2.0|>=3.0", False),
        ("3.1", "vers:generic/>=1.0|<2.0|>=3.0", True),
        ("4.2.1", "vers:generic/4.2.1|4.3.0", True),
        ("4.2.2", "vers:generic/4.2.1|4.3.0", False),
        ("7.0", "vers:all/*", True),
        ("1.5", "vers:generic/>=1.0|!=1.5|<2.0", False),
    ],
)
def test_vers_contains(version: str, vers: str, expected: bool) -> None:
    assert vers_contains(version, vers) is expected


def test_vers_contains_none_for_other_strings() -> None:
    assert vers_contains("1.0", "<2.0") is None


def test_cpe_parts_and_line() -> None:
    assert cpe_parts("cpe:/a:redhat:ansible_automation_platform:2.4") == ("redhat", "ansible_automation_platform", "2.4")
    assert cpe_parts("cpe:2.3:a:siemens:sinec_ins:*:*:*:*:*:*:*:*") == ("siemens", "sinec_ins", "")
    assert line_of("Mendix Runtime V11.12") == "11.12"
    assert line_of("Windows Server 2019") == ""


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("version", "product"),
    [
        ("10.20.1", "Mendix Runtime V10"),
        ("10.24.30", None),
        ("11.12.3", "Mendix Runtime V11.12"),
        ("11.12.10", None),  # fixed on its own line, although "V11" says < 11.17.0
        ("11.6.2", "Mendix Runtime V11.6"),
        ("11.16", "Mendix Runtime V11"),
        ("9.24.1", "Mendix Runtime V9"),
    ],
)
def test_siemens_most_specific_line_decides(version: str, product: str | None) -> None:
    item = {"_id": "i", "vendor_slug": "siemens", "product_slug": "mendix-runtime", "version": version}
    hits = affected_cves(_entries("csaf_siemens.json"), item)
    assert [e["product"] for e in hits.get("CVE-2026-135278", [])] == ([product] if product else [])


def test_cisco_build_and_name_spellings() -> None:
    entries = _entries("csaf_cisco.json")
    assert "cisco|nxos" in item_keys({"vendor_slug": "cisco", "product_slug": "nx-os"})
    assert affected_cves(entries, {"vendor_slug": "cisco", "product_slug": "nx-os", "version": "9.3(3)"})
    assert not affected_cves(entries, {"vendor_slug": "cisco", "product_slug": "nx-os", "version": "9.3(99)"})
    # A product leaf without a version says nothing about yours.
    assert not affected_cves(
        entries, {"vendor_slug": "cisco", "product_slug": "identity_services_engine", "version": "3.3"}
    )


def test_bsi_cpe_and_fixed_version() -> None:
    entries = _entries("csaf_bsi.json")
    item = {"vendor_slug": "redhat", "product_slug": "ansible_automation_platform", "version": "2.3"}
    assert list(affected_cves(entries, item)) == ["CVE-2026-151681"]
    assert not affected_cves(entries, {**item, "version": "2.4"})
    assert not affected_cves(entries, {**item, "vendor_slug": "ansible"})


def test_fortinet_ranges_versions_and_vendor() -> None:
    doc = parse_document(_json("csaf_fortinet_web.json"))
    assert doc.tracking_id == "FG-IR-26-280" and doc.tlp == "CLEAR"
    assert {e["product"] for e in doc.entries} == {"FortiWeb"}
    assert doc.entries[0]["range"] == "vers:generic/>=8.0.2|<=8.0.5"
    assert [e["version"] for e in doc.entries if e["status"] == "not_affected"][0] == "8.0.6"  # "FortiWeb 8.0.6"
    entries = _entries("csaf_fortinet_web.json")
    item = {"vendor_slug": "fortinet", "product_slug": "fortiweb"}
    assert list(affected_cves(entries, {**item, "version": "8.0.3"})) == ["CVE-2026-142383"]
    assert list(affected_cves(entries, {**item, "version": "7.2.12"})) == ["CVE-2026-142383"]
    assert not affected_cves(entries, {**item, "version": "8.0.6"})
    assert not affected_cves(entries, {**item, "version": "7.2.13"})


def test_fortinet_product_category_and_all_versions() -> None:
    entries = _entries("csaf_fortinet_analyzer.json")
    assert {"FortiAnalyzer", "FortiAnalyzer Cloud", "FortiManager", "FortiManager Cloud"} == {e["product"] for e in entries}
    item = {"vendor_slug": "fortinet", "product_slug": "fortianalyzer"}
    assert list(affected_cves(entries, {**item, "version": "7.6.4"})) == ["CVE-2026-149134"]
    assert not affected_cves(entries, {**item, "version": "7.4.2"})  # "7.4 all versions" not affected
    assert not affected_cves(entries, {**item, "version": "7.8.0"})
    cloud = {"vendor_slug": "fortinet", "product_slug": "fortianalyzer-cloud", "version": "8.0.1"}
    assert list(affected_cves(entries, cloud)) == ["CVE-2026-149134"]


def test_named_values_need_a_version_after_the_name() -> None:
    tree = {"branches": [{"category": "vendor", "name": "Siemens", "branches": [
        {"category": "product_name", "name": "SCALANCE X", "branches": [
            {"category": "product_version", "name": "PN/DP V2.9", "product": {"product_id": "p1", "name": "x"}},
        ]},
    ]}]}
    product = flatten_products(tree)["p1"]
    assert (product.product, product.version) == ("SCALANCE X", "PN/DP V2.9")


def test_vendor_keys_drop_team_and_company_words() -> None:
    assert vendor_keys("Fortinet PSIRT") == {"fortinetpsirt", "fortinet"}
    assert "phoenixcontact" in vendor_keys("Phoenix Contact GmbH & Co. KG")
    assert "redhat" in vendor_keys("Red Hat Product Security")
    assert vendor_keys("Cisco") == {"cisco"}


def test_fixed_statement_in_the_same_document_wins() -> None:
    base = {"cve": "CVE-2026-1", "doc_id": "d", "vendor": "Acme", "product": "Widget", "line": "", "range": "",
            "keys": ["acme|widget"]}
    entries = [{**base, "status": "affected", "version": "1.0"}, {**base, "status": "fixed", "version": "1.0"}]
    assert not affected_cves(entries, {"vendor_slug": "acme", "product_slug": "widget", "version": "1.0"})


def test_tlp() -> None:
    assert tlp_allowed(None, allow_green=False) and tlp_allowed("WHITE", allow_green=False)
    assert tlp_allowed("CLEAR", allow_green=False)
    assert not tlp_allowed("GREEN", allow_green=False) and tlp_allowed("GREEN", allow_green=True)
    assert not tlp_allowed("AMBER", allow_green=True) and not tlp_allowed("RED", allow_green=True)


# ---------------------------------------------------------------------------
# Listing documents
# ---------------------------------------------------------------------------


def test_provider_metadata_and_rolie_feed() -> None:
    dists = parse_provider_metadata(_json("csaf_provider_siemens.json"))
    assert dists == [Distribution("rolie", "https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json", "WHITE")]
    listed = parse_rolie_feed(_json("csaf_rolie_siemens.json"), dists[0].url, "WHITE")
    assert listed[0].url == "https://cert-portal.siemens.com/productcert/csaf/ssa-579716.json"
    assert listed[0].updated == datetime(2026, 12, 17, tzinfo=UTC) and len(listed) == 3


def test_rss_with_csaf_links() -> None:
    base = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
    listed = parse_csaf_rss((FIXTURES / "csaf_fortinet_rss.xml").read_bytes(), base)
    assert len(listed) == 3
    assert listed[0].url.startswith("https://filestore.fortinet.com/fortiguard/psirt/csaf_") and listed[0].url.endswith("fg-ir-26-280.json")
    # pubDate is 2026-12-09; "Revised on 2026-12-18" in the description is newer and counts.
    assert listed[0].updated.date().isoformat() == "2026-12-18"


def test_rss_without_csaf_links_or_with_a_dtd_is_refused() -> None:
    plain = b"<rss><channel><item><title>x</title><link>https://a.example/x</link></item></channel></rss>"
    with pytest.raises(CsafError):
        parse_csaf_rss(plain, "https://a.example/feed.xml")
    dtd = b'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY a "b">]><rss/>'
    with pytest.raises(CsafError):
        parse_csaf_rss(dtd, "https://a.example/feed.xml")


def test_presets_are_unique_and_https() -> None:
    ids = [p.id for p in cs.PRESETS]
    assert len(ids) == len(set(ids)) and all(p.url.startswith("https://") for p in cs.PRESETS)
    assert {p.group for p in cs.PRESETS} == {"coordinator", "software", "industrial"}


def test_changes_csv_stays_in_its_directory() -> None:
    base = "https://www.cisco.com/.well-known/csaf/"
    text = (FIXTURES / "csaf_changes_cisco.csv").read_text(encoding="utf-8")
    text += "../../evil.json,2026-12-19T00:00:00Z\nhttps://evil.example/x.json,2026-12-19T00:00:00Z\n"
    listed = parse_changes_csv(text, base)
    assert [item.url for item in listed][0] == base + "2026/cisco-sa-tce-roomos-dos-9v9jrc2q.json"
    assert len(listed) == 3 and all(item.url.startswith(base) for item in listed)


@pytest.mark.parametrize("url", ["", "ftp://x/y", "https://user:pw@x/y", "a/b c"])
def test_check_url_refuses(url: str) -> None:
    with pytest.raises(CsafError):
        check_url(url)


def test_check_url_host_means_well_known() -> None:
    assert check_url("www.cisco.com") == "https://www.cisco.com/.well-known/csaf/provider-metadata.json"


# ---------------------------------------------------------------------------
# Reading a source
# ---------------------------------------------------------------------------

FEED = "https://cert-portal.siemens.com/productcert/csaf/ssa-feed-tlp-white.json"
DOC = "https://cert-portal.siemens.com/productcert/csaf/ssa-579716.json"


class _FakeClient:
    listed: list[Listed] = []
    documents: dict[str, Any] = {}

    async def distributions(self, url: str) -> list[Distribution]:
        return [Distribution("rolie", FEED, "WHITE")]

    async def list_documents(self, distribution: Distribution) -> list[Listed]:
        return list(_FakeClient.listed)

    async def document(self, url: str) -> Any:
        if url not in _FakeClient.documents:
            raise CsafError("http_status", "HTTP 404.")
        return _FakeClient.documents[url]

    async def close(self) -> None:
        return None


@pytest.fixture
def service(monkeypatch: pytest.MonkeyPatch) -> tuple[cs.CsafService, list[Any]]:
    recorded: list[Any] = []

    async def record(source_name: str, parsed: Any) -> None:
        recorded.append((source_name, parsed.tracking_id))

    async def public(_url: str) -> bool:
        return True

    monkeypatch.setattr(cs, "_record_advisory", record)
    monkeypatch.setattr("app.services.http.public_host.is_public_url", public)
    cs.invalidate_hits()
    now = datetime.now(UTC)
    _FakeClient.listed = [Listed(DOC, now - timedelta(days=2), "WHITE")]
    _FakeClient.documents = {DOC: _json("csaf_siemens.json")}
    svc = cs.CsafService(
        CsafSourceRepository(FakeCollection(unique=("name_key",))),
        CsafDocumentRepository(FakeCollection(), FakeCollection()),
        client_factory=_FakeClient,
    )
    return svc, recorded


async def test_pull_stores_documents_entries_and_advisories(service: tuple[cs.CsafService, list[Any]]) -> None:
    svc, recorded = service
    source = await svc.create_source(CsafSourceRequest(name="Siemens", url="https://cert-portal.siemens.com/x.json"))
    result, error = await svc.pull(source.id)
    assert error is None and result is not None and (result.new, result.listed) == (1, 1)
    assert recorded == [("Siemens", "SSA-579716")]
    listed = await svc.get_source(source.id)
    assert listed.documents == 1 and listed.publisher == "Siemens ProductCERT" and listed.last_status == "ok"

    # The cursor moved: the same document is not fetched again.
    result, _ = await svc.pull(source.id)
    assert (result.new, result.unchanged, result.updated) == (0, 0, 0)

    items = [{"_id": "m", "name": "Mendix", "vendor_slug": "siemens", "product_slug": "mendix-runtime", "version": "10.1"}]
    hits = await svc.inventory_hits(items)
    assert list(hits["m"]) == ["CVE-2026-135278"]
    assert hits["m"]["CVE-2026-135278"][0]["document"]["tracking_id"] == "SSA-579716"

    statements = await svc.statements_for_vulnerability(["CVE-2026-135278"], items)
    doc = statements.documents[0]
    assert doc.publisher == "Siemens ProductCERT" and doc.statements[0].inventory[0].item_id == "m"


async def test_old_documents_and_failures(service: tuple[cs.CsafService, list[Any]]) -> None:
    svc, _ = service
    now = datetime.now(UTC)
    _FakeClient.listed = [
        Listed("https://x/old.json", now - timedelta(days=400)),  # before CSAF_INITIAL_DAYS
        Listed("https://x/missing.json", now - timedelta(days=1)),
    ]
    source = await svc.create_source(CsafSourceRequest(name="S", url="https://x/provider-metadata.json"))
    result, error = await svc.pull(source.id)
    assert error is None and (result.new, result.failed) == (0, 1)


async def test_a_failing_source_records_why(service: tuple[cs.CsafService, list[Any]], monkeypatch: pytest.MonkeyPatch) -> None:
    svc, _ = service

    async def refuse(self: Any, url: str) -> list[Distribution]:
        raise CsafError("redirect", "The address redirects. Use https://y/ instead.")

    monkeypatch.setattr(_FakeClient, "distributions", refuse)
    source = await svc.create_source(CsafSourceRequest(name="S", url="https://x/provider-metadata.json"))
    result, error = await svc.pull(source.id)
    assert result is None and error is not None and error.kind == "redirect"
    stored = await svc.get_source(source.id)
    assert stored.last_status == "error" and "https://y/" in (stored.last_error or "")


async def test_one_closed_feed_does_not_stop_the_others(
    service: tuple[cs.CsafService, list[Any]], monkeypatch: pytest.MonkeyPatch
) -> None:
    svc, _ = service
    closed = "https://x/green.json"

    async def two(self: Any, url: str) -> list[Distribution]:
        return [Distribution("rolie", closed, "GREEN"), Distribution("rolie", FEED, "WHITE")]

    async def listing(self: Any, distribution: Distribution) -> list[Listed]:
        if distribution.url == closed:
            raise CsafError("http_status", "HTTP 404.")
        return list(_FakeClient.listed)

    monkeypatch.setattr(_FakeClient, "distributions", two)
    monkeypatch.setattr(_FakeClient, "list_documents", listing)
    source = await svc.create_source(CsafSourceRequest(name="BSI", url="https://x/provider-metadata.json", allowGreen=True))
    result, error = await svc.pull(source.id)
    assert error is None and result is not None and result.new == 1
