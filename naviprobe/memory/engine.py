"""Memory Engine — the high-level API agents use to learn across scans.

This is the semantic layer on top of the vector store. It knows how to:
  - Remember a confirmed finding (or a false positive) so future scans
    don't re-flag the same non-issue or miss the same real issue.
  - Remember a successful exploit chain so DAST can try proven attack
    paths first on the same customer's other apps.
  - Remember a code pattern's verdict so SAST recognizes "this exact
    shape was reviewed and cleared" or "this shape was a real vuln."

Every operation is scoped to a customer_id. The engine physically cannot
recall another customer's memory — it passes customer_id to the store on
every call, and the store filters on it.

The learning loop:
  1. During a scan, the agent recalls relevant memories to inform decisions.
  2. After a scan, confirmed findings / chains / patterns are written back.
  3. When a memory is recalled and applied, its reuse_count and verdict
     update — so memories that keep proving useful rank higher over time.
"""

from __future__ import annotations

import logging
import uuid
from dataclasses import dataclass

from naviprobe.memory.store import (
    Embedder,
    MemoryHit,
    MemoryRecord,
    MemoryType,
    VectorStore,
)

logger = logging.getLogger(__name__)


@dataclass
class RecalledContext:
    """Memories recalled for a scan, formatted for agent prompts."""
    findings: list[MemoryHit]
    exploit_chains: list[MemoryHit]
    code_patterns: list[MemoryHit]

    @property
    def has_memory(self) -> bool:
        return bool(self.findings or self.exploit_chains or self.code_patterns)

    def for_sast_prompt(self) -> str:
        """Format recalled memory for injection into a SAST agent prompt."""
        if not (self.findings or self.code_patterns):
            return ""
        lines = ["── MEMORY FROM PAST SCANS (this customer) ──"]

        if self.code_patterns:
            lines.append("\nCode patterns previously reviewed:")
            for hit in self.code_patterns:
                m = hit.record
                verdict = m.verdict or "unknown"
                lines.append(f"  • [{verdict}] {m.text} (seen {m.reuse_count}× , sim {hit.score:.2f})")

        if self.findings:
            lines.append("\nFindings from past scans of this customer's code:")
            for hit in self.findings:
                m = hit.record
                verdict = m.verdict or "confirmed"
                lines.append(f"  • [{verdict}] {m.text} (sim {hit.score:.2f})")

        lines.append(
            "\nUse this history: if a pattern was previously confirmed a FALSE POSITIVE, "
            "be skeptical. If previously a TRUE POSITIVE, scrutinize similar code closely."
        )
        return "\n".join(lines)

    def for_dast_prompt(self) -> str:
        """Format recalled memory for injection into a DAST agent prompt."""
        if not self.exploit_chains:
            return ""
        lines = ["── PROVEN EXPLOIT CHAINS (this customer's past scans) ──"]
        for hit in self.exploit_chains:
            m = hit.record
            lines.append(f"  • {m.text} (worked {m.reuse_count}× before, sim {hit.score:.2f})")
        lines.append(
            "\nThese attack paths succeeded against this customer's applications before. "
            "Try them early — the same patterns often recur across a customer's services."
        )
        return "\n".join(lines)


class MemoryEngine:
    """High-level per-customer memory. Agents recall and remember through this."""

    def __init__(self, store: VectorStore, embedder: Embedder):
        self._store = store
        self._embedder = embedder
        # The local hash embedder produces weaker similarity scores than real
        # embedding models (shared-vocabulary overlap only, no semantics), so
        # recall thresholds adapt to the embedder in use. Production embedders
        # (Voyage, OpenAI) score related security text at 0.7-0.85; the local
        # fallback needs a much lower bar and is intended for testing/offline.
        from naviprobe.memory.embedder import LocalHashEmbedder
        self._min_score = 0.2 if isinstance(embedder, LocalHashEmbedder) else 0.5

    async def initialize(self) -> None:
        await self._store.initialize()

    # ─── Recall (read) ───────────────────────────────────────────────────────

    async def recall_for_sast(
        self, customer_id: str, query_text: str, limit: int = 5
    ) -> RecalledContext:
        """Recall findings + code patterns relevant to a SAST scan."""
        embedding = await self._embedder.embed(query_text)
        findings = await self._store.search(
            customer_id, embedding, MemoryType.FINDING, limit=limit, min_score=self._min_score
        )
        patterns = await self._store.search(
            customer_id, embedding, MemoryType.CODE_PATTERN, limit=limit, min_score=self._min_score
        )
        return RecalledContext(findings=findings, exploit_chains=[], code_patterns=patterns)

    async def recall_for_dast(
        self, customer_id: str, query_text: str, limit: int = 5
    ) -> RecalledContext:
        """Recall proven exploit chains relevant to a DAST scan."""
        embedding = await self._embedder.embed(query_text)
        chains = await self._store.search(
            customer_id, embedding, MemoryType.EXPLOIT_CHAIN, limit=limit, min_score=self._min_score
        )
        return RecalledContext(findings=[], exploit_chains=chains, code_patterns=[])

    # ─── Remember (write) ────────────────────────────────────────────────────

    async def remember_finding(
        self,
        customer_id: str,
        title: str,
        description: str,
        verdict: str,               # "true_positive" or "false_positive"
        cwe_id: str = "",
        file_path: str = "",
        code_snippet: str = "",
        confidence: float = 0.8,
    ) -> str:
        """Remember a finding's verdict so future scans learn from it."""
        text = self._finding_text(title, description, cwe_id, code_snippet)
        record = MemoryRecord(
            id=self._deterministic_id(customer_id, "finding", file_path + title),
            customer_id=customer_id,
            memory_type=MemoryType.FINDING,
            text=text,
            metadata={
                "title": title, "cwe_id": cwe_id, "file_path": file_path,
                "code_snippet": code_snippet[:500],
            },
            verdict=verdict,
            confidence=confidence,
        )
        record.embedding = await self._embedder.embed(text)
        await self._store.upsert(record)
        logger.info(f"Remembered finding for {customer_id}: {title} [{verdict}]")
        return record.id

    async def remember_exploit_chain(
        self,
        customer_id: str,
        chain_name: str,
        steps: list[str],
        impact: str,
        target_type: str = "",
        confidence: float = 0.8,
    ) -> str:
        """Remember a successful exploit chain for reuse on this customer."""
        text = f"{chain_name}: {' → '.join(steps)}. Impact: {impact}"
        record = MemoryRecord(
            id=self._deterministic_id(customer_id, "chain", chain_name + impact),
            customer_id=customer_id,
            memory_type=MemoryType.EXPLOIT_CHAIN,
            text=text,
            metadata={
                "chain_name": chain_name, "steps": steps,
                "impact": impact, "target_type": target_type,
            },
            verdict="confirmed",
            confidence=confidence,
        )
        record.embedding = await self._embedder.embed(text)
        await self._store.upsert(record)
        logger.info(f"Remembered exploit chain for {customer_id}: {chain_name}")
        return record.id

    async def remember_code_pattern(
        self,
        customer_id: str,
        pattern_description: str,
        verdict: str,               # "vulnerable" or "safe"
        sink_type: str = "",
        language: str = "",
        confidence: float = 0.8,
    ) -> str:
        """Remember a code pattern's security verdict."""
        text = f"Pattern ({language}, {sink_type}): {pattern_description}"
        record = MemoryRecord(
            id=self._deterministic_id(customer_id, "pattern", pattern_description),
            customer_id=customer_id,
            memory_type=MemoryType.CODE_PATTERN,
            text=text,
            metadata={
                "pattern": pattern_description, "sink_type": sink_type,
                "language": language,
            },
            verdict=verdict,
            confidence=confidence,
        )
        record.embedding = await self._embedder.embed(text)
        await self._store.upsert(record)
        logger.info(f"Remembered code pattern for {customer_id}: {verdict}")
        return record.id

    # ─── Feedback loop ───────────────────────────────────────────────────────

    async def apply_feedback(
        self, customer_id: str, memory_id: str, verdict: str, confidence: float
    ) -> None:
        """Update a memory's verdict after human review (e.g. analyst marks FP)."""
        await self._store.update_verdict(customer_id, memory_id, verdict, confidence)

    async def mark_reused(self, customer_id: str, memory_id: str) -> None:
        """Bump reuse count when a memory is applied to a new scan."""
        await self._store.increment_reuse(customer_id, memory_id)

    # ─── Admin ───────────────────────────────────────────────────────────────

    async def stats(self, customer_id: str) -> dict[str, int]:
        return {
            "findings": await self._store.count(customer_id, MemoryType.FINDING),
            "exploit_chains": await self._store.count(customer_id, MemoryType.EXPLOIT_CHAIN),
            "code_patterns": await self._store.count(customer_id, MemoryType.CODE_PATTERN),
            "total": await self._store.count(customer_id),
        }

    async def forget_customer(self, customer_id: str) -> int:
        """Delete all memory for a customer (offboarding / GDPR)."""
        n = await self._store.delete_customer(customer_id)
        logger.info(f"Forgot all memory for {customer_id}: {n} records deleted")
        return n

    # ─── Helpers ─────────────────────────────────────────────────────────────

    @staticmethod
    def _finding_text(title: str, description: str, cwe_id: str, code_snippet: str) -> str:
        parts = [title]
        if cwe_id:
            parts.append(f"({cwe_id})")
        if description:
            parts.append(description)
        if code_snippet:
            parts.append(f"Code: {code_snippet[:300]}")
        return " ".join(parts)

    @staticmethod
    def _deterministic_id(customer_id: str, kind: str, content: str) -> str:
        """Stable ID so re-seeing the same thing updates rather than duplicates.

        Uses UUIDv5 (name-based, SHA-1) which is the standard for deterministic
        UUIDs and produces a valid version/variant that strict parsers (Qdrant)
        accept. The namespace is derived per customer so IDs never collide
        across customers even for identical content.
        """
        # Stable per-customer namespace UUID (v5 under the DNS namespace)
        namespace = uuid.uuid5(uuid.NAMESPACE_DNS, f"naviprobe.memory.{customer_id}")
        return str(uuid.uuid5(namespace, f"{kind}:{content}"))
