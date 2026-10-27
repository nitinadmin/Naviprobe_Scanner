"""Qdrant backend — dedicated vector database for scale.

Qdrant scales past what pgvector comfortably handles (tens of millions of
vectors, distributed). Customer isolation is enforced via a mandatory
payload filter on customer_id in every search — Qdrant's filtering runs
inside the ANN search so it's both correct and fast.

Uses a single collection with customer_id in the payload rather than a
collection-per-customer, because Qdrant handles filtered search efficiently
and collection-per-customer doesn't scale to thousands of customers.

Requires the qdrant-client package (optional dependency).
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from naviprobe.memory.store import (
    MemoryHit,
    MemoryRecord,
    MemoryType,
    VectorStore,
)

logger = logging.getLogger(__name__)


class QdrantStore(VectorStore):
    """Memory store backed by Qdrant."""

    def __init__(self, url: str, api_key: str, dimensions: int, collection: str = "customer_memory"):
        self._url = url
        self._api_key = api_key
        self._dims = dimensions
        self._collection = collection
        self._client = None

    def _get_client(self):
        if self._client is None:
            from qdrant_client import AsyncQdrantClient
            self._client = AsyncQdrantClient(url=self._url, api_key=self._api_key or None)
        return self._client

    async def initialize(self) -> None:
        from qdrant_client.models import Distance, PayloadSchemaType, VectorParams
        client = self._get_client()

        collections = await client.get_collections()
        existing = {c.name for c in collections.collections}
        if self._collection not in existing:
            await client.create_collection(
                collection_name=self._collection,
                vectors_config=VectorParams(size=self._dims, distance=Distance.COSINE),
            )
            # Index customer_id for fast filtered search — this is what makes
            # per-customer isolation efficient at scale
            await client.create_payload_index(
                collection_name=self._collection,
                field_name="customer_id",
                field_schema=PayloadSchemaType.KEYWORD,
            )
            await client.create_payload_index(
                collection_name=self._collection,
                field_name="memory_type",
                field_schema=PayloadSchemaType.KEYWORD,
            )
        logger.info(f"Qdrant store initialized: collection={self._collection}, dims={self._dims}")

    async def upsert(self, record: MemoryRecord) -> None:
        if record.embedding is None:
            raise ValueError("MemoryRecord must have an embedding before upsert")
        if len(record.embedding) != self._dims:
            raise ValueError(
                f"Embedding dimension mismatch: store expects {self._dims}, "
                f"got {len(record.embedding)}. The embedder was likely changed "
                f"after the collection was created."
            )
        from qdrant_client.models import PointStruct
        client = self._get_client()
        await client.upsert(
            collection_name=self._collection,
            points=[PointStruct(
                id=record.id,
                vector=record.embedding,
                payload={
                    "customer_id": record.customer_id,
                    "memory_type": record.memory_type.value,
                    "text": record.text,
                    "metadata": record.metadata,
                    "verdict": record.verdict,
                    "confidence": record.confidence,
                    "reuse_count": record.reuse_count,
                    "created_at": record.created_at.isoformat(),
                },
            )],
        )

    async def search(
        self,
        customer_id: str,
        query_embedding: list[float],
        memory_type: MemoryType | None = None,
        limit: int = 5,
        min_score: float = 0.0,
    ) -> list[MemoryHit]:
        from qdrant_client.models import FieldCondition, Filter, MatchValue
        client = self._get_client()

        # Mandatory customer filter — isolation enforced inside the ANN search
        conditions = [
            FieldCondition(key="customer_id", match=MatchValue(value=customer_id))
        ]
        if memory_type:
            conditions.append(
                FieldCondition(key="memory_type", match=MatchValue(value=memory_type.value))
            )

        results = await client.search(
            collection_name=self._collection,
            query_vector=query_embedding,
            query_filter=Filter(must=conditions),
            limit=limit,
            score_threshold=min_score if min_score > 0 else None,
        )

        hits = []
        for point in results:
            payload = point.payload or {}
            created = payload.get("created_at", "")
            try:
                created_at = datetime.fromisoformat(created) if created else datetime.now(timezone.utc)
            except ValueError:
                created_at = datetime.now(timezone.utc)
            record = MemoryRecord(
                id=str(point.id),
                customer_id=payload.get("customer_id", ""),
                memory_type=MemoryType(payload.get("memory_type", "finding")),
                text=payload.get("text", ""),
                metadata=payload.get("metadata", {}),
                verdict=payload.get("verdict", ""),
                confidence=payload.get("confidence", 0.0),
                reuse_count=payload.get("reuse_count", 0),
                created_at=created_at,
            )
            hits.append(MemoryHit(record=record, score=float(point.score)))
        return hits

    async def update_verdict(
        self, customer_id: str, memory_id: str, verdict: str, confidence: float
    ) -> None:
        client = self._get_client()
        await client.set_payload(
            collection_name=self._collection,
            payload={"verdict": verdict, "confidence": confidence},
            points=[memory_id],
        )

    async def increment_reuse(self, customer_id: str, memory_id: str) -> None:
        client = self._get_client()
        # Qdrant has no atomic increment — read, bump, write
        points = await client.retrieve(collection_name=self._collection, ids=[memory_id])
        if points:
            current = points[0].payload.get("reuse_count", 0)
            await client.set_payload(
                collection_name=self._collection,
                payload={"reuse_count": current + 1},
                points=[memory_id],
            )

    async def count(self, customer_id: str, memory_type: MemoryType | None = None) -> int:
        from qdrant_client.models import FieldCondition, Filter, MatchValue
        client = self._get_client()
        conditions = [FieldCondition(key="customer_id", match=MatchValue(value=customer_id))]
        if memory_type:
            conditions.append(
                FieldCondition(key="memory_type", match=MatchValue(value=memory_type.value))
            )
        result = await client.count(
            collection_name=self._collection,
            count_filter=Filter(must=conditions),
        )
        return result.count

    async def delete_customer(self, customer_id: str) -> int:
        from qdrant_client.models import FieldCondition, Filter, MatchValue
        client = self._get_client()
        n = await self.count(customer_id)
        await client.delete(
            collection_name=self._collection,
            points_selector=Filter(must=[
                FieldCondition(key="customer_id", match=MatchValue(value=customer_id))
            ]),
        )
        return n

    async def close(self) -> None:
        if self._client is not None:
            await self._client.close()
            self._client = None
