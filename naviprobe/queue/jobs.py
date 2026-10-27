"""Durable job queue on Postgres — the Phase-2 horizontal-execution primitive.

A scan is decomposed into shard jobs; stateless workers claim them with
`SELECT … FOR UPDATE SKIP LOCKED`, so many workers pull from the same queue
without stepping on each other and a crashed worker's job is reclaimed and
retried. All state lives in the `jobs` table — workers hold nothing in memory.
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class Job:
    scan_id: str
    job_type: str                         # "sast_shard" | "dast_batch"
    customer_id: str = "default"
    priority: int = 100                   # lower = higher priority
    payload: dict[str, Any] = field(default_factory=dict)
    max_attempts: int = 3
    id: str = field(default_factory=lambda: f"job_{uuid.uuid4().hex[:12]}")
    status: str = "queued"
    attempts: int = 0

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> Job:
        payload = row["payload"]
        if isinstance(payload, str):
            payload = json.loads(payload)
        return cls(
            id=row["id"], scan_id=row["scan_id"], job_type=row["job_type"],
            customer_id=row["customer_id"], priority=row["priority"],
            payload=payload, max_attempts=row["max_attempts"],
            status=row["status"], attempts=row["attempts"],
        )


class JobQueue:
    """Postgres-backed work queue."""

    def __init__(self, db) -> None:
        self._db = db   # DatabasePool

    async def enqueue(self, job: Job) -> str:
        async with self._db.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO jobs (id, customer_id, scan_id, job_type, status,
                                  priority, payload, max_attempts)
                VALUES ($1, $2, $3, $4, 'queued', $5, $6, $7)
                """,
                job.id, job.customer_id, job.scan_id, job.job_type,
                job.priority, job.payload, job.max_attempts,
            )
        return job.id

    async def enqueue_many(self, jobs: list[Job]) -> int:
        for j in jobs:
            await self.enqueue(j)
        return len(jobs)

    async def claim(self, worker_id: str, job_types: list[str] | None = None) -> Job | None:
        """Claim the highest-priority queued job.

        On Postgres this used SELECT … FOR UPDATE SKIP LOCKED for concurrent
        workers. SQLite is single-writer and the pool serialises access, so an
        exclusive (BEGIN IMMEDIATE) SELECT-then-UPDATE is atomic and race-free.
        Multiple worker loops in one process share the pool safely; running
        workers in *separate* processes against the same file is not supported
        (use one process with several loops instead).
        """
        async with self._db.acquire() as conn:
            async with conn.transaction(immediate=True):
                if job_types:
                    placeholders = ", ".join(f"${i + 1}" for i in range(len(job_types)))
                    row = await conn.fetchrow(
                        f"""
                        SELECT * FROM jobs
                        WHERE status = 'queued' AND job_type IN ({placeholders})
                        ORDER BY priority ASC, created_at ASC
                        LIMIT 1
                        """,
                        *job_types,
                    )
                else:
                    row = await conn.fetchrow(
                        """
                        SELECT * FROM jobs
                        WHERE status = 'queued'
                        ORDER BY priority ASC, created_at ASC
                        LIMIT 1
                        """,
                    )
                if row is None:
                    return None
                await conn.execute(
                    """
                    UPDATE jobs
                    SET status = 'running', locked_by = $2, locked_at = NOW(),
                        attempts = attempts + 1, updated_at = NOW()
                    WHERE id = $1
                    """,
                    row["id"], worker_id,
                )
                job = Job.from_row(dict(row))
                job.status = "running"
                job.attempts = row["attempts"] + 1
                return job

    async def complete(self, job_id: str) -> None:
        async with self._db.acquire() as conn:
            await conn.execute(
                "UPDATE jobs SET status = 'completed', locked_by = '', "
                "updated_at = NOW() WHERE id = $1", job_id,
            )

    async def fail(self, job_id: str, error: str) -> str:
        """Requeue for retry if attempts remain, else mark failed. Returns new status."""
        async with self._db.acquire() as conn:
            row = await conn.fetchrow(
                "SELECT attempts, max_attempts FROM jobs WHERE id = $1", job_id,
            )
            if row is None:
                return "missing"
            if row["attempts"] < row["max_attempts"]:
                await conn.execute(
                    "UPDATE jobs SET status = 'queued', locked_by = '', "
                    "locked_at = NULL, error = $2, updated_at = NOW() WHERE id = $1",
                    job_id, error[:2000],
                )
                return "requeued"
            await conn.execute(
                "UPDATE jobs SET status = 'failed', locked_by = '', "
                "error = $2, updated_at = NOW() WHERE id = $1",
                job_id, error[:2000],
            )
            return "failed"

    async def heartbeat(self, job_id: str) -> None:
        """Refresh the lock timestamp during a long-running job."""
        async with self._db.acquire() as conn:
            await conn.execute(
                "UPDATE jobs SET locked_at = NOW() WHERE id = $1", job_id,
            )

    async def reclaim_stale(self, timeout_secs: int = 900) -> int:
        """Requeue jobs whose worker died mid-run (stale lock). Returns count."""
        async with self._db.acquire() as conn:
            rows = await conn.fetch(
                """
                UPDATE jobs
                SET status = 'queued', locked_by = '', locked_at = NULL,
                    updated_at = NOW()
                WHERE status = 'running'
                  AND locked_at < datetime('now', $1)
                RETURNING id
                """,
                f"-{int(timeout_secs)} seconds",
            )
            if rows:
                logger.warning(f"Reclaimed {len(rows)} stale job(s)")
            return len(rows)

    async def scan_progress(self, scan_id: str) -> dict[str, int]:
        """Count jobs by status for a scan — used to detect completion."""
        async with self._db.acquire() as conn:
            rows = await conn.fetch(
                "SELECT status, COUNT(*) AS n FROM jobs WHERE scan_id = $1 "
                "GROUP BY status", scan_id,
            )
            return {r["status"]: r["n"] for r in rows}
