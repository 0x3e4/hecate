"""Audit log sorted by actor: the route's sort parameter and the repository's two-step read.

The pipeline itself was checked against MongoDB 8 (A to Z / Z to A, scheduled jobs
last, newest first within one actor); here the wiring and the page order are tested.
"""
from __future__ import annotations

from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.api.v1 import audit as audit_api
from app.repositories.ingestion_log_repository import ACTOR_SORT_KEY, IngestionLogRepository
from app.schemas.audit import IngestionLogResponse
from app.services.audit_service import get_audit_service
from tests.fake_mongo import FakeCollection


class _Aggregating(FakeCollection):
    """FakeCollection plus ``aggregate``, answering with a fixed id order and recording the call."""

    def __init__(self, docs: list[dict[str, Any]], order: list[str]) -> None:
        super().__init__(docs)
        self.order = order
        self.calls: list[tuple[list[dict[str, Any]], dict[str, Any]]] = []

    def aggregate(self, pipeline: list[dict[str, Any]], **kwargs: Any) -> Any:
        self.calls.append((pipeline, kwargs))
        order = self.order

        async def rows() -> Any:
            for doc_id in order:
                yield {"_id": doc_id}

        return rows()


async def test_actor_sort_keeps_the_pipeline_order_and_skips_the_plain_sort() -> None:
    docs = [{"_id": i, "jobName": "api_request", "metadata": {}} for i in ("a", "b", "c")]
    collection = _Aggregating(docs, ["c", "gone", "a"])
    total, items = await IngestionLogRepository(collection).list_logs(  # type: ignore[arg-type]
        job_name="api_request", status=None, limit=2, offset=4, sort="-actor",
    )
    assert total == 3
    assert [d["_id"] for d in items] == ["c", "a"]  # a deleted entry drops out, the order stays
    [(pipeline, kwargs)] = collection.calls
    assert pipeline[0] == {"$match": {"jobName": "api_request"}}
    assert pipeline[1]["$project"]["actorKey"] == ACTOR_SORT_KEY
    assert pipeline[3]["$sort"] == {"noActor": 1, "actorKey": -1, "startedAt": -1, "_id": -1}
    assert {"$skip": 4} in pipeline and {"$limit": 2} in pipeline
    assert kwargs["allowDiskUse"] is True and kwargs["maxTimeMS"] > 0


async def test_the_default_sort_does_not_aggregate() -> None:
    collection = _Aggregating([{"_id": "a", "jobName": "x", "metadata": {}}], [])
    total, items = await IngestionLogRepository(collection).list_logs(  # type: ignore[arg-type]
        job_name=None, status=None, limit=10, offset=0,
    )
    assert (total, [d["_id"] for d in items], collection.calls) == (1, ["a"], [])


def test_the_route_passes_sort_and_refuses_unknown_values() -> None:
    seen: list[str] = []

    class _Service:
        async def list_logs(self, **kwargs: Any) -> IngestionLogResponse:
            seen.append(kwargs["sort"])
            return IngestionLogResponse(total=0, items=[])

    app = FastAPI()
    app.include_router(audit_api.router)
    app.dependency_overrides[get_audit_service] = lambda: _Service()
    http = TestClient(app)
    assert http.get("/ingestion").status_code == 200
    assert http.get("/ingestion", params={"sort": "actor"}).status_code == 200
    assert http.get("/ingestion", params={"sort": "name"}).status_code == 422
    assert seen == ["started", "actor"]
