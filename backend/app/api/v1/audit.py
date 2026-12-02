from __future__ import annotations

from typing import Literal

from fastapi import APIRouter, Depends, Query

from app.schemas.audit import IngestionLogResponse
from app.services.audit_service import AuditService, get_audit_service

# Admins only (require_admin_read on the include in routes.py): the log names
# who did what, with e-mail addresses, IdP identities and client IPs, so with
# OIDC nobody below admin reads it, even when AUTH_REQUIRE_LOGIN is off.
router = APIRouter()


@router.get("/ingestion", response_model=IngestionLogResponse)
async def list_ingestion_logs(
    job: str | None = Query(default=None, description="Optional job name to filter"),
    status: str | None = Query(default=None, description="Optional status to filter (running, completed, failed, cancelled)"),
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    sort: Literal["started", "actor", "-actor"] = Query(
        default="started",
        description="started: newest first; actor / -actor: by who did it, A to Z / Z to A "
                    "(entries naming nobody last, newest first within one actor)",
    ),
    service: AuditService = Depends(get_audit_service),
) -> IngestionLogResponse:
    return await service.list_logs(job_name=job, status=status, limit=limit, offset=offset, sort=sort)
