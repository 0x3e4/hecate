"""Target sync (POST /scans/targets/sync) and retired targets (issue #4)."""
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from app.models.scan import ScanTargetDocument
from app.repositories.scan_repository import ScanRepository
from app.repositories.scan_target_repository import ScanTargetRepository
from app.services.api_token_service import target_allowed
from app.services.target_sync import (
    TargetSyncError,
    TargetSyncTooDestructive,
    normalize_prefix,
    plan_target_sync,
    sync_targets,
)
from tests.fake_mongo import FakeCollection

PREFIX = "k8s:prod/"
EARLIER = datetime(2026, 12, 1, tzinfo=UTC)


def _target(target_id: str, *, retired: bool = False, type_: str = "sbom-import") -> dict[str, Any]:
    doc: dict[str, Any] = {"_id": target_id, "type": type_, "name": target_id}
    if retired:
        doc["retired_at"] = EARLIER
        doc["retired_by"] = PREFIX
    return doc


def test_plan_retires_the_unlisted_and_restores_the_listed() -> None:
    candidates = [_target(f"{PREFIX}a"), _target(f"{PREFIX}b"), _target(f"{PREFIX}c", retired=True)]
    plan = plan_target_sync(PREFIX, candidates, [f"{PREFIX}a", f"{PREFIX}c", f"{PREFIX}new"])
    assert plan.retire == [f"{PREFIX}b"]
    assert plan.restore == [f"{PREFIX}c"]
    assert (plan.known, plan.active, plan.alive, plan.unknown) == (3, 2, 2, 1)
    assert not plan.too_destructive


def test_plan_ignores_targets_outside_the_prefix_and_the_token_patterns() -> None:
    candidates = [_target(f"{PREFIX}shop/web"), _target(f"{PREFIX}pay/api"), _target("k8s:staging/x")]
    plan = plan_target_sync(PREFIX, candidates, [], lambda target_id: target_allowed([f"{PREFIX}shop/*"], target_id))
    assert plan.retire == [f"{PREFIX}shop/web"]
    assert plan.known == 1


def test_more_than_half_is_too_destructive() -> None:
    candidates = [_target(f"{PREFIX}{n}") for n in "abc"]
    assert plan_target_sync(PREFIX, candidates, [f"{PREFIX}a"]).too_destructive
    assert not plan_target_sync(PREFIX, candidates, [f"{PREFIX}a", f"{PREFIX}b"]).too_destructive
    # Already retired targets do not count as active.
    candidates.append(_target(f"{PREFIX}d", retired=True))
    assert not plan_target_sync(PREFIX, candidates, [f"{PREFIX}a", f"{PREFIX}b"]).too_destructive


def test_prefix_must_be_set() -> None:
    with pytest.raises(TargetSyncError):
        normalize_prefix("  ")
    assert normalize_prefix(" k8s:prod/ ") == "k8s:prod/"


class _Audit:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    async def record_event(self, job_name: str, **kwargs: Any) -> None:
        self.events.append((job_name, kwargs.get("metadata") or {}))


class _Service:
    def __init__(self, docs: list[dict[str, Any]]) -> None:
        self.target_repo = ScanTargetRepository(FakeCollection(docs))
        self.audit_service = _Audit()
        self.changed = 0

    def current_views_changed(self) -> None:
        self.changed += 1

    def doc(self, target_id: str) -> dict[str, Any]:
        return self.target_repo.collection.by_id(target_id)


async def test_sync_retires_restores_and_audits() -> None:
    service = _Service([
        _target(f"{PREFIX}a"), _target(f"{PREFIX}b"), _target(f"{PREFIX}c"),
        _target(f"{PREFIX}d", retired=True), _target(f"{PREFIX}img", type_="container_image"),
    ])
    plan = await sync_targets(service, prefix=PREFIX, target_ids=[f"{PREFIX}a", f"{PREFIX}b", f"{PREFIX}d"])
    assert plan.retire == [f"{PREFIX}c"] and plan.restore == [f"{PREFIX}d"]
    assert service.doc(f"{PREFIX}c")["retired_at"] is not None
    assert service.doc(f"{PREFIX}c")["retired_by"] == PREFIX
    assert "retired_at" not in service.doc(f"{PREFIX}d")
    # Only SBOM-import targets are touched: an image target is scanned by Hecate itself.
    assert "retired_at" not in service.doc(f"{PREFIX}img")
    assert service.changed == 1
    name, meta = service.audit_service.events[0]
    assert name == "scan_targets_synced"
    assert meta["retired"] == 1 and meta["restored"] == 1 and meta["retiredIds"] == [f"{PREFIX}c"]


async def test_dry_run_changes_nothing() -> None:
    service = _Service([_target(f"{PREFIX}a"), _target(f"{PREFIX}b")])
    plan = await sync_targets(service, prefix=PREFIX, target_ids=[], dry_run=True)
    assert plan.retire == [f"{PREFIX}a", f"{PREFIX}b"] and plan.too_destructive
    assert "retired_at" not in service.doc(f"{PREFIX}a")
    assert service.audit_service.events == [] and service.changed == 0


async def test_a_broken_sweep_needs_force() -> None:
    service = _Service([_target(f"{PREFIX}a"), _target(f"{PREFIX}b"), _target(f"{PREFIX}c")])
    with pytest.raises(TargetSyncTooDestructive):
        await sync_targets(service, prefix=PREFIX, target_ids=[f"{PREFIX}a"])
    assert all("retired_at" not in service.doc(f"{PREFIX}{n}") for n in "abc")
    plan = await sync_targets(service, prefix=PREFIX, target_ids=[f"{PREFIX}a"], force=True)
    assert len(plan.retire) == 2
    assert service.audit_service.events[0][1]["forced"] is True


async def test_the_next_push_brings_a_retired_target_back() -> None:
    repo = ScanTargetRepository(FakeCollection([_target(f"{PREFIX}a", retired=True)]))
    await repo.upsert(ScanTargetDocument(target_id=f"{PREFIX}a", type="sbom-import", name="a"))
    doc = repo.collection.by_id(f"{PREFIX}a")
    assert doc.get("retired_at") is None and doc.get("retired_by") is None


async def test_target_lists_leave_retired_targets_out() -> None:
    repo = ScanTargetRepository(FakeCollection([_target("a"), _target("b", retired=True)]))
    assert [t["target_id"] for t in (await repo.list_targets())[1]] == ["a"]
    assert [t["target_id"] for t in (await repo.list_targets(retired=True))[1]] == ["b"]
    assert {t["target_id"] for t in (await repo.list_targets(retired=None))[1]} == {"a", "b"}
    assert await repo.count_retired() == 1
    assert await repo.list_retired_ids() == ["b"]


class _ScansCapture:
    """A scans collection that answers with one latest scan per target, next to a fake targets collection."""

    def __init__(self, targets: list[dict[str, Any]]) -> None:
        self.pipelines: list[list[dict[str, Any]]] = []
        self.database = {"scan_targets": FakeCollection(targets)}
        self.groups = [{"_id": t["_id"], "scan_id": f"scan-{t['_id']}"} for t in targets]

    def aggregate(self, pipeline: list[dict[str, Any]], **_kwargs: Any) -> Any:
        self.pipelines.append(pipeline)
        wanted = pipeline[0]["$match"].get("target_id")

        async def rows() -> Any:
            for group in self.groups:
                if wanted is None or group["_id"] == wanted:
                    yield group

        return rows()


async def test_latest_scans_leave_retired_targets_out() -> None:
    capture = _ScansCapture([_target("a"), _target("b", retired=True)])
    assert await ScanRepository(capture).get_latest_completed_scan_ids() == ["scan-a"]
    # A target asked for by id answers even when retired (its detail page).
    assert await ScanRepository(capture).get_latest_completed_scan_ids(target_id="b") == ["scan-b"]
