from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from bson.objectid import ObjectId

from app.core.auth_context import current_auth_context
from app.core.config import settings
from app.repositories.ingestion_log_repository import IngestionLogRepository
from app.schemas.audit import IngestionLogEntry, IngestionLogResponse


class AuditService:
    def __init__(self, log_repository: IngestionLogRepository) -> None:
        self.log_repository = log_repository

    async def list_logs(
        self, *, job_name: str | None, status: str | None, limit: int, offset: int, sort: str = "started",
    ) -> IngestionLogResponse:
        total, items = await self.log_repository.list_logs(
            job_name=job_name, status=status, limit=limit, offset=offset, sort=sort,
        )
        entries = [self._map_entry(item) for item in items]
        return IngestionLogResponse(total=total, items=entries)

    async def record_event(
        self,
        job_name: str,
        *,
        status: str = "completed",
        metadata: dict[str, Any] | None = None,
        result: dict[str, Any] | None = None,
        error: str | None = None,
        started_at: datetime | None = None,
        finished_at: datetime | None = None,
    ) -> None:
        # Inside a request (or a task it started), name who did it. The request
        # audit middleware then skips its own line for this request.
        auth_ctx = current_auth_context()
        if auth_ctx is not None:
            metadata = dict(metadata or {})
            metadata.setdefault("actor", auth_ctx.actor())
            auth_ctx.explicit_audit = True

        now = datetime.now(tz=UTC)
        start_time = (started_at or now).astimezone(UTC)

        end_time: datetime | None
        if finished_at is not None:
            end_time = finished_at.astimezone(UTC)
        elif status in {"completed", "failed", "cancelled"}:
            end_time = now
        else:
            end_time = None

        duration_seconds: float | None = None
        if end_time is not None:
            duration_seconds = (end_time - start_time).total_seconds()

        await self.log_repository.insert_event(
            job_name=job_name,
            status=status,
            started_at=start_time,
            finished_at=end_time,
            duration_seconds=duration_seconds,
            metadata=metadata,
            result=result,
            error=error,
        )

    def _map_entry(self, document: dict[str, Any]) -> IngestionLogEntry:
        doc = document.copy()
        if isinstance(doc.get("_id"), ObjectId):
            doc["id"] = str(doc.pop("_id"))
        entry = IngestionLogEntry.model_validate(doc)

        updates: dict[str, Any] = {}
        if entry.status == "running" and entry.finished_at is None:
            started_at = entry.started_at
            if started_at.tzinfo is None:
                started_at = started_at.replace(tzinfo=UTC)

            elapsed = datetime.now(tz=UTC) - started_at
            if entry.duration_seconds is None:
                updates["duration_seconds"] = elapsed.total_seconds()

            timeout_minutes = settings.ingestion_running_timeout_minutes
            if timeout_minutes > 0 and elapsed > timedelta(minutes=timeout_minutes):
                updates["overdue"] = True
                updates.setdefault(
                    "overdue_reason",
                    f"Job has been running for {elapsed.total_seconds() / 60:.1f} minutes "
                    f"(threshold: {timeout_minutes} minutes).",
                )

        if updates:
            entry = entry.model_copy(update=updates)

        return entry


async def get_audit_service() -> AuditService:
    repository = await IngestionLogRepository.create()
    return AuditService(repository)
