"""Vector store abstraction — backend-agnostic memory persistence.

Defines the interface that both pgvector and Qdrant implement, so the
memory engine never depends on a specific vector database. Switch backends
by changing one config value.

Design principles:
  - Every operation is namespaced by customer_id for strict isolation.
    No query can ever cross customer boundaries — it's enforced at the
    interface level, not left to the caller.
  - Embeddings are computed by a separate Embedder (also swappable).
  - The store handles vectors + metadata; the memory engine handles meaning.
"""

from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

logger = logging.getLogger(__name__)


class MemoryType(str, Enum):
    """The three kinds of memory NaviProbe persists."""
    FINDING = "finding"          # confirmed findings + remediations (real vs FP)
    EXPLOIT_CHAIN = "exploit_chain"  # successful attack paths
    CODE_PATTERN = "code_pattern"    # code patterns + their verdicts


@dataclass
class MemoryRecord:
    """A single memory entry with its vector and metadata."""
    id: str
    customer_id: str             # strict isolation key — never crosses customers
    memory_type: MemoryType
    text: str                    # the natural-language content that was embedded
    metadata: dict[str, Any] = field(default_factory=dict)
    embedding: list[float] | None = None
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    # Learning signal — how this memory has performed when recalled
    verdict: str = ""            # "true_positive", "false_positive", "confirmed", etc.
    confidence: float = 0.0
    reuse_count: int = 0         # how often this memory has been applied


@dataclass
class MemoryHit:
    """A search result — a memory record plus its similarity score."""
    record: MemoryRecord
    score: float                 # cosine similarity, 0-1 (higher = more similar)


class VectorStore(ABC):
    """Abstract vector store. pgvector and Qdrant implement this.

    ALL methods require customer_id and enforce isolation internally.
    There is deliberately no method to query across customers.
    """

    @abstractmethod
    async def initialize(self) -> None:
        """Set up the store (create tables/collections, indexes)."""
        ...

    @abstractmethod
    async def upsert(self, record: MemoryRecord) -> None:
        """Insert or update a memory record. Must have an embedding."""
        ...

    @abstractmethod
    async def search(
        self,
        customer_id: str,
        query_embedding: list[float],
        memory_type: MemoryType | None = None,
        limit: int = 5,
        min_score: float = 0.0,
    ) -> list[MemoryHit]:
        """Search within ONE customer's namespace only.

        customer_id is mandatory and scopes every result. A query can
        never return another customer's memory.
        """
        ...

    @abstractmethod
    async def update_verdict(
        self, customer_id: str, memory_id: str, verdict: str, confidence: float
    ) -> None:
        """Update the learning signal on a memory after it's been applied."""
        ...

    @abstractmethod
    async def increment_reuse(self, customer_id: str, memory_id: str) -> None:
        """Bump the reuse counter when a memory is applied to a new scan."""
        ...

    @abstractmethod
    async def count(self, customer_id: str, memory_type: MemoryType | None = None) -> int:
        """Count memories for a customer (for stats/quota)."""
        ...

    @abstractmethod
    async def delete_customer(self, customer_id: str) -> int:
        """Delete ALL memory for a customer (GDPR / offboarding). Returns count."""
        ...

    @abstractmethod
    async def close(self) -> None:
        """Clean up connections."""
        ...


class Embedder(ABC):
    """Abstract embedder. Turns text into vectors."""

    @property
    @abstractmethod
    def dimensions(self) -> int:
        """The dimensionality of vectors this embedder produces."""
        ...

    @abstractmethod
    async def embed(self, text: str) -> list[float]:
        """Embed a single text string."""
        ...

    @abstractmethod
    async def embed_batch(self, texts: list[str]) -> list[list[float]]:
        """Embed multiple texts (more efficient than one at a time)."""
        ...
