from __future__ import annotations

from datetime import datetime
from typing import Any, Iterable

from motor.motor_asyncio import AsyncIOMotorCollection
from pymongo import ASCENDING, DESCENDING
from pymongo.errors import DuplicateKeyError

from app.core.config import settings
from app.db.mongo import get_database


def name_key(name: str) -> str:
    return name.strip().casefold()


class CsafSourceNameTaken(ValueError):
    """Another CSAF source already has this name."""


class CsafSourceRepository:
    """CSAF sources (``csaf_sources``): ``_id`` a UUID, ``name_key`` unique."""

    def __init__(self, collection: AsyncIOMotorCollection) -> None:
        self.collection = collection

    @classmethod
    async def create(cls) -> CsafSourceRepository:
        database = await get_database()
        collection = database[settings.mongo_csaf_sources_collection]
        await collection.create_index([("name_key", ASCENDING)], unique=True)
        return cls(collection)

    async def list_all(self) -> list[dict[str, Any]]:
        return [doc async for doc in self.collection.find({}).sort("name_key", ASCENDING)]

    async def get(self, source_id: str) -> dict[str, Any] | None:
        return await self.collection.find_one({"_id": source_id})

    async def insert(self, doc: dict[str, Any]) -> dict[str, Any]:
        try:
            await self.collection.insert_one(doc)
        except DuplicateKeyError as exc:
            raise CsafSourceNameTaken(doc.get("name", "")) from exc
        return doc

    async def update(self, source_id: str, fields: dict[str, Any]) -> None:
        try:
            await self.collection.update_one({"_id": source_id}, {"$set": fields})
        except DuplicateKeyError as exc:
            raise CsafSourceNameTaken(fields.get("name", "")) from exc

    async def delete(self, source_id: str) -> bool:
        result = await self.collection.delete_one({"_id": source_id})
        return result.deleted_count > 0


class CsafDocumentRepository:
    """One summary per document (``csaf_documents``, ``_id`` = ``source|tracking id``) and its
    entries (``csaf_entries``: one per CVE, product and status, ``keys`` = vendor|product)."""

    def __init__(self, documents: AsyncIOMotorCollection, entries: AsyncIOMotorCollection) -> None:
        self.documents = documents
        self.entries = entries

    @classmethod
    async def create(cls) -> CsafDocumentRepository:
        database = await get_database()
        documents = database[settings.mongo_csaf_documents_collection]
        entries = database[settings.mongo_csaf_entries_collection]
        await documents.create_index([("source_id", ASCENDING), ("current_release", DESCENDING)])
        await documents.create_index([("cve_ids", ASCENDING)])
        await documents.create_index([("updated_at", ASCENDING)])
        await documents.create_index([("source_id", ASCENDING), ("updated_at", DESCENDING)])
        await entries.create_index([("keys", ASCENDING)])
        await entries.create_index([("cve", ASCENDING)])
        await entries.create_index([("doc_id", ASCENDING)])
        return cls(documents, entries)

    async def get_meta(self, doc_ids: Iterable[str]) -> dict[str, dict[str, Any]]:
        ids = sorted(set(doc_ids))
        if not ids:
            return {}
        cursor = self.documents.find({"_id": {"$in": ids}}, {"current_release": 1})
        return {doc["_id"]: doc async for doc in cursor}

    async def save(self, doc: dict[str, Any], entries: list[dict[str, Any]]) -> None:
        """Replace the document and its entries (a new revision may drop products)."""
        await self.documents.replace_one({"_id": doc["_id"]}, doc, upsert=True)
        await self.entries.delete_many({"doc_id": doc["_id"]})
        if entries:
            await self.entries.insert_many(
                [{**entry, "_id": f"{doc['_id']}#{index}", "doc_id": doc["_id"], "source_id": doc["source_id"]}
                 for index, entry in enumerate(entries)]
            )

    async def entries_for_keys(self, keys: Iterable[str], limit: int = 20000) -> list[dict[str, Any]]:
        wanted = sorted(set(keys))
        if not wanted:
            return []
        cursor = self.entries.find({"keys": {"$in": wanted}}, {"keys": 1, "cve": 1, "status": 1, "version": 1,
                                                              "range": 1, "line": 1, "product": 1, "vendor": 1,
                                                              "doc_id": 1, "fix": 1, "severity": 1, "score": 1})
        return [doc async for doc in cursor.limit(limit).max_time_ms(10000)]

    async def entries_for_cve(self, cve: str, limit: int = 2000) -> list[dict[str, Any]]:
        cursor = self.entries.find({"cve": cve.upper()}).limit(limit).max_time_ms(5000)
        return [doc async for doc in cursor]

    async def documents_by_id(self, doc_ids: Iterable[str]) -> dict[str, dict[str, Any]]:
        ids = sorted(set(doc_ids))
        if not ids:
            return {}
        cursor = self.documents.find({"_id": {"$in": ids}}, {"cve_ids": 0})
        return {doc["_id"]: doc async for doc in cursor}

    async def stored_since(self, source_id: str, since: datetime, limit: int = 2000) -> list[dict[str, Any]]:
        """Documents of one source that Hecate stored (or replaced) after ``since``, newest first."""
        cursor = self.documents.find(
            {"source_id": source_id, "updated_at": {"$gt": since}},
            {"title": 1, "url": 1, "json_url": 1, "tracking_id": 1, "initial_release": 1,
             "current_release": 1, "category": 1, "updated_at": 1},
        ).sort("updated_at", DESCENDING)
        return [doc async for doc in cursor.limit(limit).max_time_ms(10000)]

    async def entries_of(self, doc_ids: Iterable[str], limit: int = 100000) -> list[dict[str, Any]]:
        """The product statements of these documents, without the match keys."""
        ids = sorted(set(doc_ids))
        if not ids:
            return []
        cursor = self.entries.find(
            {"doc_id": {"$in": ids}},
            {"doc_id": 1, "cve": 1, "status": 1, "product": 1, "severity": 1},
        )
        return [doc async for doc in cursor.limit(limit).max_time_ms(15000)]

    async def count_by_source(self, source_ids: Iterable[str]) -> dict[str, int]:
        return {sid: await self.documents.count_documents({"source_id": sid}) for sid in source_ids}

    async def delete_source(self, source_id: str) -> None:
        await self.documents.delete_many({"source_id": source_id})
        await self.entries.delete_many({"source_id": source_id})

    async def prune(self, before: datetime) -> int:
        old = [doc["_id"] async for doc in self.documents.find({"updated_at": {"$lt": before}}, {"_id": 1})]
        if old:
            await self.entries.delete_many({"doc_id": {"$in": old}})
            await self.documents.delete_many({"_id": {"$in": old}})
        return len(old)
