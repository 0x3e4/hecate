from __future__ import annotations

from datetime import datetime
from typing import Any

from motor.motor_asyncio import AsyncIOMotorCollection
from pymongo import ASCENDING, DESCENDING
from pymongo.errors import DuplicateKeyError

from app.core.config import settings
from app.db.mongo import get_database


def name_key(name: str) -> str:
    return name.strip().casefold()


class ServiceNameTaken(ValueError):
    """Another followed service already has this name."""


class FollowedServiceRepository:
    """Followed services (``followed_services``), ``_id`` a UUID, ``name_key`` unique."""

    def __init__(self, collection: AsyncIOMotorCollection) -> None:
        self.collection = collection

    @classmethod
    async def create(cls) -> FollowedServiceRepository:
        database = await get_database()
        collection = database[settings.mongo_followed_services_collection]
        await collection.create_index([("name_key", ASCENDING)], unique=True)
        return cls(collection)

    async def list_all(self) -> list[dict[str, Any]]:
        return [doc async for doc in self.collection.find({}).sort("name_key", ASCENDING)]

    async def get(self, service_id: str) -> dict[str, Any] | None:
        return await self.collection.find_one({"_id": service_id})

    async def insert(self, doc: dict[str, Any]) -> dict[str, Any]:
        try:
            await self.collection.insert_one(doc)
        except DuplicateKeyError as exc:
            raise ServiceNameTaken(doc.get("name", "")) from exc
        return doc

    async def update(self, service_id: str, fields: dict[str, Any], unset: list[str] | None = None) -> None:
        update: dict[str, Any] = {"$set": fields}
        if unset:
            update["$unset"] = dict.fromkeys(unset, "")
        try:
            await self.collection.update_one({"_id": service_id}, update)
        except DuplicateKeyError as exc:
            raise ServiceNameTaken(fields.get("name", "")) from exc

    async def delete(self, service_id: str) -> bool:
        result = await self.collection.delete_one({"_id": service_id})
        return result.deleted_count > 0


class ServiceEventRepository:
    """Incidents, maintenances, security notices and mentions of followed services (``service_events``)."""

    def __init__(self, collection: AsyncIOMotorCollection) -> None:
        self.collection = collection

    @classmethod
    async def create(cls) -> ServiceEventRepository:
        database = await get_database()
        collection = database[settings.mongo_service_events_collection]
        await collection.create_index([("service_id", ASCENDING), ("sort_at", DESCENDING)])
        await collection.create_index([("sort_at", DESCENDING)])
        await collection.create_index([("resolved", ASCENDING)])
        return cls(collection)

    async def by_service(self, service_id: str, source: str | None = None) -> dict[str, dict[str, Any]]:
        query: dict[str, Any] = {"service_id": service_id}
        if source:
            query["source"] = source
        return {doc["_id"]: doc async for doc in self.collection.find(query)}

    async def save(self, docs: list[dict[str, Any]]) -> None:
        for doc in docs:
            await self.collection.replace_one({"_id": doc["_id"]}, doc, upsert=True)

    async def recent(
        self, since: datetime, *, service_ids: list[str] | None = None, limit: int = 2000
    ) -> list[dict[str, Any]]:
        query: dict[str, Any] = {"sort_at": {"$gte": since}}
        if service_ids is not None:
            query["service_id"] = {"$in": service_ids}
        cursor = self.collection.find(query).sort("sort_at", DESCENDING).limit(limit)
        return [doc async for doc in cursor]

    async def unresolved(self) -> list[dict[str, Any]]:
        return [doc async for doc in self.collection.find({"resolved": False}).limit(2000)]

    async def delete_for_service(self, service_id: str, source: str | None = None) -> None:
        query: dict[str, Any] = {"service_id": service_id}
        if source:
            query["source"] = source
        await self.collection.delete_many(query)

    async def prune(self, before: datetime) -> int:
        result = await self.collection.delete_many({"resolved": True, "sort_at": {"$lt": before}})
        return result.deleted_count
