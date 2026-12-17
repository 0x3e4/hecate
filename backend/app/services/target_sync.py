"""Target sync: a source reports which of its SBOM-import targets still exist.

A pusher (a Kubernetes cluster, a fleet of hosts) sends every target id it
still runs under one prefix (``k8s:prod/``). SBOM-import targets under that
prefix that the list leaves out are *retired*: they keep their history, but
their latest scan leaves every "current" view (consolidated findings, SBOM,
alerts, dashboard coverage, VEX rules). Listed targets that were retired come
back. The next push of a retired target brings it back too, since the target
upsert does not keep ``retired_at``.

Pushers send only on change, so "no push for N days" says nothing about a
long-running container; only the source knows what is gone. The model follows
the inventory system lists' *Retire* mode, including the guard: retiring more
than half of the prefix's active targets needs ``force``, so one broken sweep
cannot empty the dashboard.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import structlog

if TYPE_CHECKING:
    from app.services.scan_service import ScanService

log = structlog.get_logger()

PREFIX_MAX_LENGTH = 500
# Names returned per list; the counts are always complete.
LIST_LIMIT = 200


class TargetSyncError(ValueError):
    """The request cannot be applied (empty prefix, too many ids)."""


class TargetSyncTooDestructive(Exception):
    """The sync would retire more than half of the prefix's active targets."""

    def __init__(self, plan: "TargetSyncPlan") -> None:
        super().__init__(
            f"This sync would retire {len(plan.retire)} of {plan.active} active targets under the prefix. "
            "Send force=true if that is right."
        )
        self.plan = plan


@dataclass
class TargetSyncPlan:
    prefix: str
    known: int = 0          # SBOM-import targets under the prefix (that the caller may write)
    active: int = 0         # of those, not retired
    alive: int = 0          # listed and known
    unknown: int = 0        # listed, but no SBOM-import target under the prefix has that id
    retire: list[str] = field(default_factory=list)
    restore: list[str] = field(default_factory=list)

    @property
    def too_destructive(self) -> bool:
        return len(self.retire) * 2 > self.active


def normalize_prefix(prefix: str | None) -> str:
    value = (prefix or "").strip()
    if not value:
        raise TargetSyncError("prefix must not be empty: it limits which targets the sync may retire.")
    if len(value) > PREFIX_MAX_LENGTH:
        raise TargetSyncError(f"prefix may be at most {PREFIX_MAX_LENGTH} characters.")
    return value


def plan_target_sync(
    prefix: str,
    candidates: Iterable[dict[str, Any]],
    listed: Iterable[str],
    allowed: Callable[[str], bool] = lambda _id: True,
) -> TargetSyncPlan:
    """What a sync would change. ``candidates``: the SBOM-import targets under the prefix
    (``_id``, ``retired_at``); ``allowed``: the token's target patterns, so a token limited
    to some targets neither retires nor restores any other."""
    listed_ids = {str(i).strip() for i in listed if str(i).strip()}
    plan = TargetSyncPlan(prefix=prefix)
    known_ids: set[str] = set()
    for doc in candidates:
        target_id = str(doc.get("_id") or "")
        if not target_id.startswith(prefix) or not allowed(target_id):
            continue
        known_ids.add(target_id)
        plan.known += 1
        retired = doc.get("retired_at") is not None
        if not retired:
            plan.active += 1
        if target_id in listed_ids:
            plan.alive += 1
            if retired:
                plan.restore.append(target_id)
        elif not retired:
            plan.retire.append(target_id)
    plan.unknown = len(listed_ids - known_ids)
    plan.retire.sort()
    plan.restore.sort()
    return plan


async def sync_targets(
    service: "ScanService",
    *,
    prefix: str,
    target_ids: list[str],
    dry_run: bool = False,
    force: bool = False,
    allowed: Callable[[str], bool] = lambda _id: True,
) -> TargetSyncPlan:
    """Retire the prefix's SBOM-import targets the list leaves out and bring back the listed retired ones."""
    from app.core.config import settings

    prefix = normalize_prefix(prefix)
    if len(target_ids) > settings.sca_target_sync_max_ids:
        raise TargetSyncError(f"At most {settings.sca_target_sync_max_ids} target ids per sync.")
    candidates = await service.target_repo.list_sync_candidates(prefix)
    plan = plan_target_sync(prefix, candidates, target_ids, allowed)
    if dry_run:
        return plan
    if plan.too_destructive and not force:
        raise TargetSyncTooDestructive(plan)
    now = datetime.now(UTC)
    retired = await service.target_repo.set_retired(plan.retire, now, prefix)
    restored = await service.target_repo.set_retired(plan.restore, None, None)
    if retired or restored:
        service.current_views_changed()
    await service.audit_service.record_event(
        "scan_targets_synced",
        metadata={
            "prefix": prefix,
            "listed": len(target_ids),
            "known": plan.known,
            "retired": len(plan.retire),
            "restored": len(plan.restore),
            "unknown": plan.unknown,
            "forced": bool(force and plan.too_destructive),
            "retiredIds": plan.retire[:LIST_LIMIT],
            "restoredIds": plan.restore[:LIST_LIMIT],
        },
    )
    log.info(
        "target_sync.applied", prefix=prefix, retired=retired, restored=restored, unknown=plan.unknown,
    )
    return plan
