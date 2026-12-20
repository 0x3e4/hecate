from __future__ import annotations

from typing import Any

from motor.motor_asyncio import AsyncIOMotorCollection
from pymongo import ASCENDING

from app.core.config import settings
from app.db.mongo import get_database


class McpOAuthRepository:
    """MCP OAuth state that has to outlive a restart (``kind`` = ``client`` | ``access`` | ``refresh``).

    ``_id`` is ``client:<client_id>``, ``access:<sha256>`` or ``refresh:<sha256>``:
    tokens are stored by the SHA-256 of their value, so the collection alone
    opens nothing. A TTL index on ``expires_at`` drops every kind once it lapses.
    """

    def __init__(self, collection: AsyncIOMotorCollection) -> None:
        self.collection = collection

    @classmethod
    async def create(cls) -> McpOAuthRepository:
        database = await get_database()
        collection = database[settings.mongo_mcp_oauth_collection]
        await collection.create_index([("expires_at", ASCENDING)], expireAfterSeconds=0)
        await collection.create_index([("kind", ASCENDING)])
        return cls(collection)

    async def get(self, document_id: str) -> dict[str, Any] | None:
        return await self.collection.find_one({"_id": document_id})

    async def put(self, document_id: str, document: dict[str, Any]) -> None:
        await self.collection.replace_one({"_id": document_id}, {**document, "_id": document_id}, upsert=True)

    async def set_fields(self, document_id: str, fields: dict[str, Any]) -> None:
        await self.collection.update_one({"_id": document_id}, {"$set": fields})

    async def delete(self, document_id: str) -> None:
        await self.collection.delete_one({"_id": document_id})

    async def list_kind(self, kind: str, limit: int) -> list[dict[str, Any]]:
        return await self.collection.find({"kind": kind}).limit(limit).to_list(length=limit)

    async def delete_kinds(self, kinds: list[str]) -> int:
        result = await self.collection.delete_many({"kind": {"$in": kinds}})
        return result.deleted_count
