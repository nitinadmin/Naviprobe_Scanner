"""Repositories for persisting engagements and findings to Postgres.

Each repository handles serialization between Pydantic models and
database rows. The orchestrator calls these after a scan completes.

Usage:
    db = DatabasePool(dsn)
    await db.initialize()
    repo = FindingsRepository(db)
    await repo.save_many(engagement.findings)
"""

from __future__ import annotations

import logging
from typing import Any

from naviprobe.db.connection import DatabasePool
from naviprobe.shared.contracts import (
    Engagement,
    Finding,
)

logger = logging.getLogger(__name__)


class EngagementRepository:
    """Persistence for engagements (scans)."""

    def __init__(self, db: DatabasePool) -> None:
        self._db = db

    async def save(self, engagement: Engagement) -> None:
        """Insert or update an engagement."""
        usage = engagement.usage
        # Plain Python list — the pool's JSONB codec encodes it on write.
        agent_usage_data = [
            {
                "agent_name": a.agent_name,
                "call_count": a.call_count,
                "input_tokens": a.input_tokens,
                "output_tokens": a.output_tokens,
                "total_tokens": a.total_tokens,
                "duration_secs": round(a.duration_secs, 2),
                "estimated_cost_usd": round(a.estimated_cost_usd, 6),
            }
            for a in usage.agents
        ]

        async with self._db.acquire() as conn:
            await conn.execute("""
                INSERT INTO engagements (
                    id, project_id, scan_type, status, repo_path, scan_mode,
                    started_at, completed_at, finding_count, error, agent_log,
                    total_input_tokens, total_output_tokens, total_tokens,
                    total_llm_calls, estimated_cost_usd, duration_secs, agent_usage,
                    customer_id
                ) VALUES (
                    $1, $2, $3, $4, $5, $6,
                    $7, $8, $9, $10, $11,
                    $12, $13, $14, $15, $16, $17, $18,
                    $19
                )
                ON CONFLICT (id) DO UPDATE SET
                    status = EXCLUDED.status,
                    completed_at = EXCLUDED.completed_at,
                    finding_count = EXCLUDED.finding_count,
                    error = EXCLUDED.error,
                    agent_log = EXCLUDED.agent_log,
                    total_input_tokens = EXCLUDED.total_input_tokens,
                    total_output_tokens = EXCLUDED.total_output_tokens,
                    total_tokens = EXCLUDED.total_tokens,
                    total_llm_calls = EXCLUDED.total_llm_calls,
                    estimated_cost_usd = EXCLUDED.estimated_cost_usd,
                    duration_secs = EXCLUDED.duration_secs,
                    agent_usage = EXCLUDED.agent_usage
            """,
                engagement.id,
                engagement.request.project_id,
                engagement.request.scan_type.value,
                engagement.status.value,
                engagement.request.repo_path,
                "full",  # scan_mode tracked at orchestrator level
                engagement.started_at,
                engagement.completed_at,
                len(engagement.findings),
                engagement.error,
                engagement.agent_log,
                usage.total_input_tokens,
                usage.total_output_tokens,
                usage.total_tokens,
                usage.total_llm_calls,
                round(usage.estimated_cost_usd, 6),
                round(usage.total_duration_secs, 2),
                agent_usage_data,
                engagement.request.customer_id,
            )

        logger.info(f"Engagement {engagement.id} saved to database")

    async def create_pending(self, scan_id: str, customer_id: str,
                             repo_path: str = "", scan_type: str = "sast_full") -> None:
        """Insert the parent engagement row (status=running) before shards enqueue,
        so shard findings satisfy the FK and workers finalize it later."""
        async with self._db.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO engagements (id, customer_id, scan_type, status,
                                         repo_path, started_at)
                VALUES ($1, $2, $3, 'running', $4, NOW())
                ON CONFLICT (id) DO NOTHING
                """,
                scan_id, customer_id, scan_type, repo_path,
            )

    async def finalize(self, scan_id: str, customer_id: str = "default") -> None:
        """Mark a sharded scan complete and roll up its finding count from the
        findings table (workers persist findings independently)."""
        async with self._db.acquire() as conn:
            await conn.execute(
                """
                UPDATE engagements
                SET status = 'completed',
                    completed_at = NOW(),
                    finding_count = (
                        SELECT COUNT(*) FROM findings f
                        WHERE f.engagement_id = engagements.id AND f.customer_id = $2
                    )
                WHERE id = $1 AND customer_id = $2
                """,
                scan_id, customer_id,
            )

    async def get(self, engagement_id: str, customer_id: str = "default") -> dict[str, Any] | None:
        """Get an engagement by ID (tenant-scoped)."""
        async with self._db.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM engagements WHERE customer_id = $1 AND id = $2",
                customer_id, engagement_id,
            )
            return dict(row) if row else None

    async def list_recent(self, customer_id: str = "default", limit: int = 20) -> list[dict[str, Any]]:
        """List recent engagements for a tenant."""
        async with self._db.acquire() as conn:
            rows = await conn.fetch(
                "SELECT * FROM engagements WHERE customer_id = $1 "
                "ORDER BY created_at DESC LIMIT $2", customer_id, limit,
            )
            return [dict(r) for r in rows]


class FindingsRepository:
    """Persistence for security findings."""

    def __init__(self, db: DatabasePool) -> None:
        self._db = db

    async def save(self, finding: Finding) -> None:
        """Insert a single finding."""
        sink_data = None
        if finding.sink_info:
            # Plain dict — the pool's JSONB codec encodes it on write.
            sink_data = finding.sink_info.model_dump(mode="json")

        async with self._db.acquire() as conn:
            await conn.execute("""
                INSERT INTO findings (
                    id, engagement_id, project_id, source,
                    title, description, severity, confidence, cwe_id, cwe_name,
                    file_path, line_number, code_snippet,
                    endpoint, method, evidence,
                    sink_info, correlation_status, correlated_finding_id,
                    remediation, reasoning, agent_name,
                    customer_id
                ) VALUES (
                    $1, $2, $3, $4,
                    $5, $6, $7, $8, $9, $10,
                    $11, $12, $13,
                    $14, $15, $16,
                    $17, $18, $19,
                    $20, $21, $22,
                    $23
                )
                ON CONFLICT (id) DO NOTHING
            """,
                finding.id,
                finding.engagement_id,
                finding.project_id,
                finding.source.value,
                finding.title,
                finding.description,
                finding.severity.value,
                finding.confidence,
                finding.cwe_id,
                finding.cwe_name,
                finding.file_path,
                finding.line_number,
                finding.code_snippet,
                finding.endpoint,
                finding.method,
                finding.evidence,
                sink_data,
                finding.correlation_status.value,
                finding.correlated_finding_id,
                finding.remediation,
                finding.reasoning,
                finding.agent_name,
                finding.customer_id,
            )

    async def save_many(self, findings: list[Finding], customer_id: str = "default") -> int:
        """Batch insert findings, stamping the tenant partition key on each."""
        count = 0
        for finding in findings:
            try:
                if not finding.customer_id or finding.customer_id == "default":
                    finding.customer_id = customer_id
                await self.save(finding)
                count += 1
            except Exception as e:
                logger.error(f"Failed to save finding {finding.id}: {e}")
        logger.info(f"Saved {count}/{len(findings)} findings to database")
        return count

    async def list_by_engagement(self, engagement_id: str, customer_id: str = "default") -> list[dict[str, Any]]:
        """Get all findings for an engagement (tenant-scoped)."""
        async with self._db.acquire() as conn:
            rows = await conn.fetch(
                "SELECT * FROM findings WHERE customer_id = $1 AND engagement_id = $2 "
                "ORDER BY severity, created_at",
                customer_id, engagement_id,
            )
            return [dict(r) for r in rows]

    async def list_by_severity(
        self,
        severity: str | None = None,
        customer_id: str = "default",
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """List findings for a tenant, optionally filtered by severity."""
        async with self._db.acquire() as conn:
            if severity:
                rows = await conn.fetch(
                    "SELECT * FROM findings WHERE customer_id = $1 AND severity = $2 "
                    "ORDER BY created_at DESC LIMIT $3",
                    customer_id, severity, limit,
                )
            else:
                rows = await conn.fetch(
                    "SELECT * FROM findings WHERE customer_id = $1 "
                    "ORDER BY created_at DESC LIMIT $2", customer_id, limit,
                )
            return [dict(r) for r in rows]

    async def count_by_engagement(self, engagement_id: str,
                                  customer_id: str = "default") -> dict[str, int]:
        """Get finding counts by severity for an engagement (tenant-scoped)."""
        async with self._db.acquire() as conn:
            rows = await conn.fetch(
                "SELECT severity, COUNT(*) as count FROM findings "
                "WHERE customer_id = $1 AND engagement_id = $2 GROUP BY severity",
                customer_id, engagement_id,
            )
            return {row["severity"]: row["count"] for row in rows}


class LedgerRepository:
    """Run-state ledger — records scan progress so runs are resumable and
    re-scans can be incremental. One row per engagement, tenant-scoped.

    Phase 2 (sharding/workers) builds on this: workers update shard_state and
    the scanned_files / tested_endpoints sets as they make progress, and a
    resumed run reads them to skip completed work.
    """

    def __init__(self, db: DatabasePool) -> None:
        self._db = db

    async def start(self, engagement_id: str, customer_id: str = "default") -> None:
        async with self._db.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO run_ledger (engagement_id, customer_id, status, updated_at)
                VALUES ($1, $2, 'running', NOW())
                ON CONFLICT (engagement_id) DO UPDATE SET
                    status = 'running', updated_at = NOW()
                """,
                engagement_id, customer_id,
            )

    async def mark_files_scanned(self, engagement_id: str, files: list[str],
                                 customer_id: str = "default") -> None:
        """Union `files` into the scanned set (idempotent — safe on resume)."""
        await self._union_json_column(
            "scanned_files", engagement_id, files, customer_id)

    async def mark_endpoints_tested(self, engagement_id: str, endpoints: list[str],
                                    customer_id: str = "default") -> None:
        await self._union_json_column(
            "tested_endpoints", engagement_id, endpoints, customer_id)

    async def _union_json_column(self, column: str, engagement_id: str,
                                 values: list[str], customer_id: str) -> None:
        """Read-modify-write union for a JSON-array column.

        Postgres did this in one statement with jsonb_agg; SQLite has no jsonb
        aggregate, so we read the current array, union the new values preserving
        order, and write it back. The pool serialises access, so this is
        race-free on a single node.
        """
        async with self._db.acquire() as conn:
            row = await conn.fetchrow(
                f"SELECT {column} FROM run_ledger "
                "WHERE engagement_id = $1 AND customer_id = $2",
                engagement_id, customer_id,
            )
            if row is None:
                return
            current = row[column] or []
            if isinstance(current, str):   # defensive — should already be decoded
                import json as _json
                current = _json.loads(current or "[]")
            seen = set(current)
            merged = list(current)
            for v in values:
                if v not in seen:
                    seen.add(v)
                    merged.append(v)
            await conn.execute(
                f"UPDATE run_ledger SET {column} = $3, updated_at = NOW() "
                "WHERE engagement_id = $1 AND customer_id = $2",
                engagement_id, customer_id, merged,
            )

    async def finish(self, engagement_id: str, status: str = "completed",
                     customer_id: str = "default") -> None:
        async with self._db.acquire() as conn:
            await conn.execute(
                "UPDATE run_ledger SET status = $3, updated_at = NOW() "
                "WHERE engagement_id = $1 AND customer_id = $2",
                engagement_id, customer_id, status,
            )

    async def get(self, engagement_id: str, customer_id: str = "default") -> dict[str, Any] | None:
        """Fetch ledger state — used on resume to skip already-done work."""
        async with self._db.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT * FROM run_ledger WHERE engagement_id = $1 AND customer_id = $2",
                engagement_id, customer_id,
            )
            return dict(row) if row else None
