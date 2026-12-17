"""Scan history retention (SCA_SCAN_HISTORY_KEEP)."""
from __future__ import annotations

from typing import Any

import pytest

from app.core.config import settings
from app.repositories.scan_repository import ScanRepository
from app.services.scan_service import ScanService, scans_past_history


def _scans(*statuses: str, release: set[int] = frozenset()) -> list[dict[str, Any]]:
    """Scans newest first: ``s0`` is the newest."""
    scans: list[dict[str, Any]] = []
    for i, status in enumerate(statuses):
        scan: dict[str, Any] = {"_id": f"s{i}", "status": status}
        if i in release:
            scan["release"] = {"label": f"1.{i}"}
        scans.append(scan)
    return scans


def test_keeps_the_newest_completed_scans() -> None:
    assert scans_past_history(_scans(*["completed"] * 5), 2) == ["s2", "s3", "s4"]


def test_failed_scans_between_the_kept_ones_stay() -> None:
    scans = _scans("failed", "completed", "failed", "completed", "failed", "completed")
    assert scans_past_history(scans, 2) == ["s4", "s5"]


def test_release_scans_stay() -> None:
    assert scans_past_history(_scans(*["completed"] * 5, release={3}), 1) == ["s1", "s2", "s4"]


def test_nothing_goes_while_the_target_has_too_few_completed_scans() -> None:
    assert scans_past_history(_scans("failed", "completed", "failed"), 2) == []


class _Capture:
    def __init__(self) -> None:
        self.pipelines: list[list[dict[str, Any]]] = []

    def aggregate(self, pipeline: list[dict[str, Any]], **_kwargs: Any) -> Any:
        self.pipelines.append(pipeline)

        async def rows() -> Any:
            if False:  # pragma: no cover - an empty async generator
                yield {}

        return rows()


async def test_history_query_leaves_checks_and_running_scans_out() -> None:
    capture = _Capture()
    await ScanRepository(capture).list_scan_history(3)
    match = capture.pipelines[0][0]["$match"]
    assert match["status"] == {"$nin": ["pending", "running"]}
    assert "$not" in match["target_id"]
    assert capture.pipelines[0][-1] == {"$match": {"scans.3": {"$exists": True}}}


def _service(history: list[dict[str, Any]]) -> ScanService:
    class _Scans:
        async def list_scan_history(self, _keep: int) -> list[dict[str, Any]]:
            return history

    return ScanService(
        target_repo=None, scan_repo=_Scans(), finding_repo=None, sbom_repo=None, layer_repo=None, audit_service=None
    )


async def test_purge_is_off_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "sca_scan_history_keep", 0)
    service = _service([{"_id": "t", "scans": _scans(*["completed"] * 3)}])

    async def delete_scan(_scan_id: str) -> bool:
        raise AssertionError("nothing may be deleted")

    monkeypatch.setattr(service, "delete_scan", delete_scan)
    assert await service.purge_scan_history() == 0


async def test_purge_deletes_up_to_the_limit_and_survives_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "sca_scan_history_keep", 1)
    service = _service([
        {"_id": "a", "scans": _scans(*["completed"] * 3)},
        {"_id": "b", "scans": [{"_id": "b0", "status": "completed"}, {"_id": "b1", "status": "completed"}]},
    ])
    deleted: list[str] = []

    async def delete_scan(scan_id: str) -> bool:
        if scan_id == "s2":
            raise RuntimeError("boom")
        deleted.append(scan_id)
        return True

    monkeypatch.setattr(service, "delete_scan", delete_scan)
    assert await service.purge_scan_history() == 2
    assert deleted == ["s1", "b1"]
    deleted.clear()
    assert await service.purge_scan_history(limit=1) == 1
    assert deleted == ["s1"]
