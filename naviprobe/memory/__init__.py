"""Per-customer memory — vector-backed learning across scans.

Strictly isolated by customer_id. Backend-agnostic (pgvector or Qdrant).
Three memory types: findings, exploit chains, code patterns.
"""

from naviprobe.memory.embedder import create_embedder
from naviprobe.memory.engine import MemoryEngine, RecalledContext
from naviprobe.memory.factory import create_memory_engine, create_memory_engine_from_settings
from naviprobe.memory.store import (
    Embedder,
    MemoryHit,
    MemoryRecord,
    MemoryType,
    VectorStore,
)

__all__ = [
    "VectorStore", "Embedder", "MemoryRecord", "MemoryHit", "MemoryType",
    "MemoryEngine", "RecalledContext",
    "create_embedder", "create_memory_engine", "create_memory_engine_from_settings",
]
