"""Deprecated: pgvector backend.

This build runs entirely on SQLite. The Postgres/pgvector backend has been
replaced by :class:`naviprobe.memory.backends.sqlite_vec_store.SqliteVecStore`.

``PgVectorStore`` remains only as a backward-compatible alias so any lingering
imports don't crash; it resolves to the SQLite vector store.
"""

from __future__ import annotations

import logging

from naviprobe.memory.backends.sqlite_vec_store import SqliteVecStore

logger = logging.getLogger(__name__)


class PgVectorStore(SqliteVecStore):
    """Deprecated alias for :class:`SqliteVecStore` (SQLite + sqlite-vec)."""

    def __init__(self, pool, dimensions: int, table: str = "customer_memory"):
        logger.warning(
            "PgVectorStore is deprecated on this SQLite build; using SqliteVecStore."
        )
        super().__init__(pool=pool, dimensions=dimensions, table=table)


__all__ = ["PgVectorStore"]
