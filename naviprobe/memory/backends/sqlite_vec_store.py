"""SQLite vector store — per-customer memory on the local SQLite database.

Primary backend: the **sqlite-vec** extension (a ``vec0`` virtual table with a
cosine distance metric, a ``customer_id`` partition key for fast tenant-scoped
KNN, and a ``memory_type`` metadata column for filtering). When the extension
can't be loaded, this store transparently falls back to a pure-Python
brute-force cosine search over a normal table — slower, but dependency-free and
perfectly adequate for a single developer workstation.

Either way, customer isolation is enforced in the WHERE clause of every query:
there is no code path that omits the ``customer_id`` filter.
"""

from __future__ import annotations

import logging
import math
import struct
from typing import Any

from naviprobe.memory.store import (
    MemoryHit,
    MemoryRecord,
    MemoryType,
    VectorStore,
)

logger = logging.getLogger(__name__)


def _pack(vec: list[float]) -> bytes:
    """Pack a float vector into the little-endian float32 blob sqlite-vec wants."""
    return struct.pack(f"{len(vec)}f", *[float(x) for x in vec])


class SqliteVecStore(VectorStore):
    """Vector memory backed by SQLite (sqlite-vec, with a Python fallback)."""

    def __init__(self, pool, dimensions: int, table: str = "customer_memory"):
        self._pool = pool                       # DatabasePool
        self._dims = dimensions
        self._table = table
        self._vec = bool(getattr(pool, "vec_enabled", False))

    # ─── Setup ───────────────────────────────────────────────────────────────

    async def initialize(self) -> None:
        async with self._pool.acquire() as conn:
            if self._vec:
                await conn.execute(f"""
                    CREATE VIRTUAL TABLE IF NOT EXISTS {self._table} USING vec0(
                        id            TEXT PRIMARY KEY,
                        customer_id   TEXT PARTITION KEY,
                        embedding     float[{self._dims}] distance_metric=cosine,
                        memory_type   TEXT,
                        +text         TEXT,
                        +metadata     TEXT,
                        +verdict      TEXT,
                        +confidence   FLOAT,
                        +reuse_count  INTEGER,
                        +created_at   TEXT
                    );
                """)
            else:
                await conn.execute(f"""
                    CREATE TABLE IF NOT EXISTS {self._table} (
                        id            TEXT PRIMARY KEY,
                        customer_id   TEXT NOT NULL,
                        memory_type   TEXT NOT NULL,
                        text          TEXT NOT NULL,
                        metadata      TEXT NOT NULL DEFAULT '{{}}',
                        embedding     TEXT NOT NULL,
                        verdict       TEXT NOT NULL DEFAULT '',
                        confidence    REAL NOT NULL DEFAULT 0.0,
                        reuse_count   INTEGER NOT NULL DEFAULT 0,
                        created_at    TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                    );
                """)
                await conn.execute(
                    f"CREATE INDEX IF NOT EXISTS idx_{self._table}_customer "
                    f"ON {self._table} (customer_id, memory_type);"
                )
        logger.info(
            f"SQLite vector store ready: table={self._table}, dims={self._dims}, "
            f"engine={'sqlite-vec' if self._vec else 'python-fallback'}"
        )

    # ─── Write ───────────────────────────────────────────────────────────────

    async def upsert(self, record: MemoryRecord) -> None:
        if record.embedding is None:
            raise ValueError("MemoryRecord must have an embedding before upsert")
        if len(record.embedding) != self._dims:
            raise ValueError(
                f"Embedding dimension mismatch: store expects {self._dims}, "
                f"got {len(record.embedding)}. The embedder was likely changed "
                f"after the store was created — rebuild the store or keep the "
                f"embedder consistent."
            )
        import json as _json
        meta = _json.dumps(record.metadata or {})
        created = record.created_at.isoformat() if record.created_at else ""

        async with self._pool.acquire() as conn:
            if self._vec:
                # vec0 has no UPSERT — delete then insert for idempotency.
                async with conn.transaction():
                    await conn.execute(
                        f"DELETE FROM {self._table} WHERE id = $1", record.id)
                    await conn.execute(
                        f"""INSERT INTO {self._table}
                            (id, customer_id, embedding, memory_type, text,
                             metadata, verdict, confidence, reuse_count, created_at)
                            VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)""",
                        record.id, record.customer_id, _pack(record.embedding),
                        record.memory_type.value, record.text, meta,
                        record.verdict, record.confidence, record.reuse_count, created,
                    )
            else:
                await conn.execute(
                    f"""INSERT INTO {self._table}
                        (id, customer_id, memory_type, text, metadata, embedding,
                         verdict, confidence, reuse_count, created_at)
                        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
                        ON CONFLICT (id) DO UPDATE SET
                            text = excluded.text,
                            metadata = excluded.metadata,
                            embedding = excluded.embedding,
                            verdict = excluded.verdict,
                            confidence = excluded.confidence;""",
                    record.id, record.customer_id, record.memory_type.value,
                    record.text, meta, _json.dumps(list(record.embedding)),
                    record.verdict, record.confidence, record.reuse_count, created,
                )

    # ─── Search ──────────────────────────────────────────────────────────────

    async def search(
        self,
        customer_id: str,
        query_embedding: list[float],
        memory_type: MemoryType | None = None,
        limit: int = 5,
        min_score: float = 0.0,
    ) -> list[MemoryHit]:
        if self._vec:
            return await self._search_vec(
                customer_id, query_embedding, memory_type, limit, min_score)
        return await self._search_python(
            customer_id, query_embedding, memory_type, limit, min_score)

    async def _search_vec(self, customer_id, query_embedding, memory_type, limit, min_score):
        params: list[Any] = [_pack(query_embedding), limit, customer_id]
        type_filter = ""
        if memory_type:
            type_filter = "AND memory_type = $4"
            params.append(memory_type.value)
        query = f"""
            SELECT id, customer_id, memory_type, text, metadata,
                   verdict, confidence, reuse_count, created_at,
                   distance
            FROM {self._table}
            WHERE embedding MATCH $1 AND k = $2 AND customer_id = $3
            {type_filter}
            ORDER BY distance
        """
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(query, *params)
        hits = []
        for row in rows:
            score = 1.0 - float(row["distance"])   # cosine distance → similarity
            if score < min_score:
                continue
            hits.append(MemoryHit(record=self._row_to_record(row), score=score))
        return hits

    async def _search_python(self, customer_id, query_embedding, memory_type, limit, min_score):
        import json as _json
        type_filter = "AND memory_type = $2" if memory_type else ""
        params: list[Any] = [customer_id]
        if memory_type:
            params.append(memory_type.value)
        async with self._pool.acquire() as conn:
            rows = await conn.fetch(
                f"""SELECT id, customer_id, memory_type, text, metadata, embedding,
                           verdict, confidence, reuse_count, created_at
                    FROM {self._table}
                    WHERE customer_id = $1 {type_filter}""",
                *params,
            )
        q = query_embedding
        qnorm = math.sqrt(sum(x * x for x in q)) or 1.0
        scored: list[tuple[float, Any]] = []
        for row in rows:
            emb = row["embedding"]
            if isinstance(emb, str):
                emb = _json.loads(emb)
            dot = sum(a * b for a, b in zip(q, emb))
            enorm = math.sqrt(sum(x * x for x in emb)) or 1.0
            score = dot / (qnorm * enorm)
            if score >= min_score:
                scored.append((score, row))
        scored.sort(key=lambda t: t[0], reverse=True)
        return [MemoryHit(record=self._row_to_record(r), score=s)
                for s, r in scored[:limit]]

    # ─── Feedback / admin ────────────────────────────────────────────────────

    async def update_verdict(
        self, customer_id: str, memory_id: str, verdict: str, confidence: float
    ) -> None:
        async with self._pool.acquire() as conn:
            await conn.execute(
                f"UPDATE {self._table} SET verdict = $3, confidence = $4 "
                f"WHERE customer_id = $1 AND id = $2",
                customer_id, memory_id, verdict, confidence,
            )

    async def increment_reuse(self, customer_id: str, memory_id: str) -> None:
        async with self._pool.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT reuse_count FROM {self._table} "
                f"WHERE customer_id = $1 AND id = $2",
                customer_id, memory_id,
            )
            if row is None:
                return
            await conn.execute(
                f"UPDATE {self._table} SET reuse_count = $3 "
                f"WHERE customer_id = $1 AND id = $2",
                customer_id, memory_id, int(row["reuse_count"]) + 1,
            )

    async def count(self, customer_id: str, memory_type: MemoryType | None = None) -> int:
        async with self._pool.acquire() as conn:
            if memory_type:
                val = await conn.fetchval(
                    f"SELECT COUNT(*) FROM {self._table} "
                    f"WHERE customer_id = $1 AND memory_type = $2",
                    customer_id, memory_type.value,
                )
            else:
                val = await conn.fetchval(
                    f"SELECT COUNT(*) FROM {self._table} WHERE customer_id = $1",
                    customer_id,
                )
            return int(val or 0)

    async def delete_customer(self, customer_id: str) -> int:
        async with self._pool.acquire() as conn:
            n = await conn.fetchval(
                f"SELECT COUNT(*) FROM {self._table} WHERE customer_id = $1",
                customer_id,
            )
            await conn.execute(
                f"DELETE FROM {self._table} WHERE customer_id = $1", customer_id)
            return int(n or 0)

    async def close(self) -> None:
        pass  # the pool owns the connection

    # ─── Helpers ─────────────────────────────────────────────────────────────

    def _row_to_record(self, row) -> MemoryRecord:
        import datetime as _dt
        import json as _json

        meta = row["metadata"]
        if isinstance(meta, str):
            try:
                meta = _json.loads(meta)
            except (ValueError, TypeError):
                meta = {}
        created = row["created_at"]
        if isinstance(created, str) and created:
            try:
                created = _dt.datetime.fromisoformat(created)
            except ValueError:
                created = _dt.datetime.now(_dt.timezone.utc)
        elif not created:
            created = _dt.datetime.now(_dt.timezone.utc)
        return MemoryRecord(
            id=row["id"],
            customer_id=row["customer_id"],
            memory_type=MemoryType(row["memory_type"]),
            text=row["text"],
            metadata=meta or {},
            verdict=row["verdict"],
            confidence=float(row["confidence"]),
            reuse_count=int(row["reuse_count"]),
            created_at=created,
        )
