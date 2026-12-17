"""scan_findings_current: the slim rollup behind the consolidated findings list (issue #4)."""
from __future__ import annotations

from typing import Any

from bson import ObjectId

from app.repositories.scan_finding_repository import ScanFindingRepository
from app.repositories.scan_finding_rollup_repository import (
    ROLLUP_VERSION,
    ScanFindingRollupRepository,
    consolidated_sort,
    detail_pipeline,
    map_consolidated_item,
    page_pipeline,
    rollup_rows,
    severity_score,
)
from app.repositories.scan_repository import ScanRepository
from app.services import scan_service as scan_service_module
from app.services.scan_service import ScanService
from tests.fake_mongo import FakeCollection


def _finding(scanner: str, **fields: Any) -> dict[str, Any]:
    base = {
        "vulnerability_id": "CVE-2026-1", "package_name": "lodash", "package_version": "4.17.20",
        "severity": "medium", "scanner": scanner, "package_type": "npm",
    }
    return {**base, **fields}


def test_rows_merge_the_scanners_of_one_package() -> None:
    rows = rollup_rows(
        [
            _finding("trivy", cvss_score=5.3, fix_version="4.17.21", title="Prototype pollution",
                     urls=["https://a"], dependency_scope="dev"),
            _finding("grype", cvss_score=7.4, severity="high", dependency_scope="runtime"),
            _finding("grype", vulnerability_id="CVE-2026-2"),
        ],
        "t1", "s1",
    )
    assert len(rows) == 2
    row = next(r for r in rows if r["vulnerability_id"] == "CVE-2026-1")
    assert row["scanners"] == ["grype", "trivy"]
    assert row["cvss_score"] == 7.4
    assert row["severity_score"] == severity_score("high")
    assert row["dependency_scope"] == "runtime"
    assert row["fix_version"] == "4.17.21" and row["title"] == "Prototype pollution"
    # URLs are most of a row's size; the list reads them for its page from scan_findings.
    assert "urls" not in row
    assert (row["target_id"], row["scan_id"]) == ("t1", "s1")


def test_rows_leave_out_what_has_a_tab_of_its_own_and_trim_long_fields() -> None:
    rows = rollup_rows(
        [
            _finding("hecate", package_type="malicious-indicator"),
            _finding("semgrep", package_type="sast-finding"),
            _finding("trivy", title="x" * 2000),
        ],
        "t", "s",
    )
    assert len(rows) == 1
    assert len(rows[0]["title"]) == 500


def test_scope_order_matches_the_merge_rule() -> None:
    # $max on the string is the runtime > optional > dev rule (dependency_scope.py).
    rows = rollup_rows([_finding("a", dependency_scope="dev"), _finding("b", dependency_scope="optional")], "t", "s")
    assert rows[0]["dependency_scope"] == "optional"


def test_severity_sorts_by_rank_not_alphabetically() -> None:
    order = sorted(["low", "critical", "unknown", "high", "medium", "negligible"], key=severity_score, reverse=True)
    assert order == ["critical", "high", "medium", "low", "negligible", "unknown"]
    assert consolidated_sort("severity", "desc") == {
        "severity_score": -1, "_id.vulnerability_id": 1, "_id.package_name": 1, "_id.package_version": 1,
    }


def test_sort_always_ends_in_the_whole_key() -> None:
    # Without it, rows sharing the sort value (one CVE in several versions) changed
    # places between requests and a pager showed some twice and others never.
    assert list(consolidated_sort("package_name", "asc")) == [
        "_id.package_name", "_id.vulnerability_id", "_id.package_version",
    ]


def test_page_step_groups_only_what_sorting_needs() -> None:
    pipeline = page_pipeline(["s1", "s2"], search="lod", severity="high", sort_by="targets", limit=20, offset=40)
    match = pipeline[0]["$match"]
    assert match["scan_id"] == {"$in": ["s1", "s2"]} and "$or" in match
    assert match["severity_score"] == severity_score("high")
    group = pipeline[1]["$group"]
    assert set(group) == {"_id", "cvss_score", "severity_score", "fix_version", "target_count"}
    assert pipeline[2]["$sort"]["target_count"] == -1
    assert pipeline[3]["$facet"]["keys"][:2] == [{"$skip": 40}, {"$limit": 20}]


def test_detail_step_reads_only_the_page_keys() -> None:
    keys = [{"vulnerability_id": "CVE-1", "package_name": "p", "package_version": "1"}]
    match = detail_pipeline(["s1"], keys)[0]["$match"]
    assert match == {"$or": keys, "scan_id": {"$in": ["s1"]}}


def test_mapped_items_keep_the_list_shape() -> None:
    item = map_consolidated_item({
        "_id": {"vulnerability_id": "CVE-1", "package_name": "p", "package_version": "1"},
        "severity_score": severity_score("high"), "scanner_lists": [["trivy"], ["grype", "trivy"]],
        "targets": [{"target_id": "t", "scan_id": "s"}],
    })
    assert item["severity"] == "high"
    assert item["scanners"] == ["grype", "trivy"]
    assert item["fix_state"] == "unknown" and item["urls"] == []


def _service(findings: list[dict[str, Any]], scans: list[dict[str, Any]]) -> ScanService:
    return ScanService(
        target_repo=None,
        scan_repo=ScanRepository(FakeCollection(scans)),
        finding_repo=ScanFindingRepository(FakeCollection(findings)),
        sbom_repo=None,
        layer_repo=None,
        audit_service=None,
        rollup_repo=ScanFindingRollupRepository(FakeCollection()),
    )


async def test_refresh_replaces_the_targets_rows_and_moves_the_stamp() -> None:
    old, new = ObjectId(), ObjectId()
    service = _service(
        [
            {**_finding("trivy"), "scan_id": str(old), "target_id": "t"},
            {**_finding("trivy", vulnerability_id="CVE-2026-9"), "scan_id": str(new), "target_id": "t"},
            {**_finding("trivy", package_type="secret-finding"), "scan_id": str(new), "target_id": "t"},
        ],
        [{"_id": old, "target_id": "t", "findings_rollup": ROLLUP_VERSION}, {"_id": new, "target_id": "t"}],
    )
    await service.refresh_findings_rollup("t", str(old))
    generation = scan_service_module._rollup_generation
    await service.refresh_findings_rollup("t", str(new))
    rows = service.rollup_repo.collection.docs
    assert [(r["scan_id"], r["vulnerability_id"]) for r in rows] == [(str(new), "CVE-2026-9")]
    scans = service.scan_repo.collection
    assert scans.by_id(new)["findings_rollup"] == ROLLUP_VERSION
    assert "findings_rollup" not in scans.by_id(old)
    assert scan_service_module._rollup_generation > generation


async def test_a_read_fills_in_the_scans_without_rows() -> None:
    scan = ObjectId()
    service = _service([{**_finding("grype"), "scan_id": str(scan), "target_id": "t"}], [{"_id": scan, "target_id": "t"}])
    assert await service._rollup_ready([str(scan)])
    assert len(service.rollup_repo.collection.docs) == 1


async def test_no_rollup_means_the_old_path() -> None:
    service = _service([], [])
    service.rollup_repo = None
    assert not await service._rollup_ready(["x"])
    await service.refresh_findings_rollup("t", str(ObjectId()))  # a no-op, no error


def test_cache_answers_until_the_generation_moves() -> None:
    key = scan_service_module._cache_key(["b", "a"], "badges")
    scan_service_module._cache_put(key, {"findings": 3})
    assert scan_service_module._cache_get(scan_service_module._cache_key(["a", "b"], "badges")) == {"findings": 3}
    scan_service_module.invalidate_consolidated_cache()
    assert scan_service_module._cache_get(scan_service_module._cache_key(["a", "b"], "badges")) is None
