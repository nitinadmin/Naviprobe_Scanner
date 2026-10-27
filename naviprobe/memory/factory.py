"""Memory factory — build the memory engine from config.

Reads settings to decide which vector backend and embedder to use, wires
them together, and returns a ready MemoryEngine. This is the only place
that knows about concrete backends — everything else uses the interfaces.
"""

from __future__ import annotations

import logging

from naviprobe.memory.embedder import create_embedder
from naviprobe.memory.engine import MemoryEngine
from naviprobe.memory.store import VectorStore

logger = logging.getLogger(__name__)


async def create_memory_engine(
    backend: str = "sqlite_vec",
    embedder_provider: str = "local",
    embedder_api_key: str = "",
    embedder_model: str = "",
    db_pool=None,
    qdrant_url: str = "",
    qdrant_api_key: str = "",
) -> MemoryEngine:
    """Build a MemoryEngine from config.

    Args:
        backend: "sqlite_vec" (default) or "qdrant"
        embedder_provider: "voyage", "openai", or "local"
        db_pool: the SQLite DatabasePool (required for the sqlite_vec backend)
        qdrant_url: Qdrant server URL (required for the qdrant backend)
    """
    # 1. Create the embedder — determines vector dimensions
    embedder = create_embedder(embedder_provider, embedder_api_key, embedder_model)
    dims = embedder.dimensions

    # 2. Create the vector store backend
    store: VectorStore
    # "pgvector" is accepted as a legacy alias for the SQLite vector store so
    # old configs keep working on this SQLite build.
    if backend in ("sqlite_vec", "sqlite", "pgvector"):
        if backend == "pgvector":
            logger.warning(
                "memory_backend='pgvector' is legacy; using the SQLite vector "
                "store (sqlite_vec) instead."
            )
        if db_pool is None:
            raise ValueError("sqlite_vec backend requires the SQLite DatabasePool (db_pool)")
        from naviprobe.memory.backends.sqlite_vec_store import SqliteVecStore
        store = SqliteVecStore(pool=db_pool, dimensions=dims)
    elif backend == "qdrant":
        if not qdrant_url:
            raise ValueError("qdrant backend requires qdrant_url")
        from naviprobe.memory.backends.qdrant_store import QdrantStore
        store = QdrantStore(url=qdrant_url, api_key=qdrant_api_key, dimensions=dims)
    else:
        raise ValueError(f"Unknown memory backend: {backend}")

    # 3. Wire them into the engine and initialize
    engine = MemoryEngine(store=store, embedder=embedder)
    await engine.initialize()
    logger.info(
        f"Memory engine ready: backend={backend}, embedder={embedder_provider} ({dims}d)"
    )
    return engine


async def create_memory_engine_from_settings(db_pool=None) -> MemoryEngine | None:
    """Build the memory engine from application settings.

    Returns None if memory is disabled (settings.memory_enabled=False), so
    callers can simply check for None. This matches how the rest of the
    codebase bootstraps components from `settings`.
    """
    from naviprobe.shared.config import settings

    if not settings.memory_enabled:
        logger.info("Memory is disabled (settings.memory_enabled=False)")
        return None

    # Pick the embedder API key based on provider
    embedder_key = ""
    if settings.embedder_provider == "voyage":
        embedder_key = settings.voyage_api_key
    elif settings.embedder_provider == "openai":
        embedder_key = settings.openai_api_key

    return await create_memory_engine(
        backend=settings.memory_backend,
        embedder_provider=settings.embedder_provider,
        embedder_api_key=embedder_key,
        embedder_model=settings.embedder_model,
        db_pool=db_pool,
        qdrant_url=settings.qdrant_url,
        qdrant_api_key=settings.qdrant_api_key,
    )
