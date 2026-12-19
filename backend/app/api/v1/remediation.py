"""Fix first: open vulnerabilities in your stack, ordered by deadline."""
from __future__ import annotations

from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Query

from app.core.write_auth import require_admin_write, require_editor_write
from app.schemas.remediation import (
    RemediationItemResponse,
    RemediationListResponse,
    RemediationPolicy,
    RemediationPolicyContext,
    RemediationRefreshResponse,
    RemediationStats,
)
from app.services.audit_service import AuditService, get_audit_service
from app.services.remediation_service import get_policy, get_remediation_service, set_policy

router = APIRouter()


def _item(doc: dict[str, Any]) -> RemediationItemResponse:
    return RemediationItemResponse(
        id=doc["_id"],
        source=doc.get("source") or "scan",
        whereId=doc.get("where_id") or "",
        whereName=doc.get("where_name") or "",
        group=doc.get("group"),
        vulnId=doc.get("vuln_id") or "",
        package=doc.get("package") or "",
        version=doc.get("version") or "",
        severity=doc.get("severity"),
        cvss=doc.get("cvss"),
        epss=doc.get("epss"),
        kev=bool(doc.get("kev")),
        kevDate=doc.get("kev_date"),
        internet=bool(doc.get("internet")),
        title=doc.get("title"),
        fixVersion=doc.get("fix_version"),
        detail=doc.get("detail"),
        ruleName=doc.get("rule_name"),
        tier=doc.get("tier") or "low",
        state=doc.get("state") or "open",
        firstSeenAt=doc["first_seen_at"],
        dueAt=doc["due_at"],
        resolvedAt=doc.get("resolved_at"),
    )


@router.get("", response_model=RemediationListResponse)
async def list_remediation(
    state: Literal["open", "overdue", "due_soon", "resolved"] = "open",
    source: Literal["scan", "inventory"] | None = None,
    tier: Literal["kev", "critical", "high", "medium", "low"] | None = None,
    search: str | None = Query(default=None, max_length=100),
    limit: int = Query(default=100, ge=1, le=5000),
    offset: int = Query(default=0, ge=0, le=100000),
) -> RemediationListResponse:
    service = get_remediation_service()
    total, docs, stats = await service.list_items(
        state=state, source=source, tier=tier, search=search, limit=limit, offset=offset
    )
    return RemediationListResponse(
        total=total,
        items=[_item(doc) for doc in docs],
        stats=RemediationStats(**stats),
        lastSyncAt=service.last_sync.get("at"),
    )


def _policy_response(policy: dict[str, Any]) -> RemediationPolicy:
    return RemediationPolicy(
        days=policy["days"],
        internetStepUp=policy["internet_step_up"],
        rules=[{**rule, "days": {k: v for k, v in rule["days"].items()}} for rule in policy["rules"]],
    )


@router.get("/policy", response_model=RemediationPolicy)
async def read_policy() -> RemediationPolicy:
    return _policy_response(await get_policy())


@router.get("/policy/context", response_model=RemediationPolicyContext)
async def read_policy_context() -> RemediationPolicyContext:
    """Open items per rule and the known groups and environments, for the deadline editor."""
    return RemediationPolicyContext(**await get_remediation_service().policy_context())


@router.put("/policy", response_model=RemediationPolicy, dependencies=[Depends(require_admin_write)])
async def update_policy(
    payload: RemediationPolicy, audit_service: AuditService = Depends(get_audit_service)
) -> RemediationPolicy:
    before = await get_policy()
    policy = await set_policy({
        "days": payload.days.model_dump(),
        "internet_step_up": payload.internet_step_up,
        "rules": [{**rule.model_dump(), "days": rule.days.model_dump(exclude_none=True)} for rule in payload.rules],
    })
    await audit_service.record_event(
        "remediation_policy_updated",
        metadata={"label": "Fix-first deadlines changed", "before": before, "after": policy},
    )
    # New deadlines apply to open items on the next sync; run it now.
    try:
        await get_remediation_service().sync()
    except Exception:  # noqa: BLE001 - the scheduler retries
        pass
    return _policy_response(policy)


@router.post("/refresh", response_model=RemediationRefreshResponse, dependencies=[Depends(require_editor_write)])
async def refresh_remediation() -> RemediationRefreshResponse:
    try:
        result = await get_remediation_service().sync()
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(status_code=503, detail="The fix-first list could not be rebuilt.") from exc
    return RemediationRefreshResponse(**{k: result[k] for k in ("open", "written", "resolved", "seconds")})
