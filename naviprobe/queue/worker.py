"""Stateless shard worker — the horizontal execution unit.

Pulls shard jobs from the Postgres queue, runs the SAST agents over just that
shard's files, persists findings under the PARENT scan, updates the ledger, and
finalizes the engagement when the last shard completes. Holds no state, so you
can run as many as you like against the same queue and any one can die and be
reclaimed.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import uuid

from naviprobe.db.connection import DatabasePool
from naviprobe.db.repository import (
    EngagementRepository,
    FindingsRepository,
    LedgerRepository,
)
from naviprobe.queue.jobs import Job, JobQueue

logger = logging.getLogger(__name__)


class Worker:
    def __init__(
        self,
        db: DatabasePool,
        worker_id: str = "",
        poll_interval: float = 2.0,
        stale_timeout_secs: int = 900,
    ) -> None:
        self._db = db
        self._queue = JobQueue(db)
        self._id = worker_id or f"{socket.gethostname()}-{uuid.uuid4().hex[:6]}"
        self._poll = poll_interval
        self._stale = stale_timeout_secs
        self._stop = False

    def stop(self) -> None:
        self._stop = True

    async def run_forever(self) -> None:
        logger.info(f"Worker {self._id} started")
        while not self._stop:
            try:
                await self._queue.reclaim_stale(self._stale)
                job = await self._queue.claim(self._id, ["sast_shard"])
                if job is None:
                    await asyncio.sleep(self._poll)
                    continue
                logger.info(f"[{self._id}] claimed {job.id} "
                            f"(scan={job.scan_id}, shard {job.payload.get('shard_index')})")
                await self._run(job)
                await self._queue.complete(job.id)
                await self._maybe_finalize(job)
            except Exception as e:  # never let one job kill the worker
                logger.error(f"[{self._id}] job error: {e}", exc_info=True)
                if "job" in dir() and isinstance(locals().get("job"), Job):
                    status = await self._queue.fail(job.id, str(e))
                    logger.warning(f"[{self._id}] job {job.id} -> {status}")
        logger.info(f"Worker {self._id} stopped")

    async def _run(self, job: Job) -> None:
        """Execute one SAST shard and persist its findings under the parent scan."""
        from naviprobe.llm import create_llm_client
        from naviprobe.llm.resilient import RetryConfig
        from naviprobe.sast.orchestrator import run_sast_scan
        from naviprobe.shared.contracts import EngagementRequest, ScanType

        p = job.payload
        request = EngagementRequest(
            scan_type=ScanType.SAST_FULL,
            repo_path=p["repo_path"],
            customer_id=job.customer_id,
        )
        # Heartbeat during the (potentially long) agent run so the lock stays fresh.
        hb = asyncio.create_task(self._heartbeat(job.id))
        try:
            engagement = await run_sast_scan(
                create_llm_client(), request, agents=None,
                retry_config=RetryConfig(token_budget=p.get("budget", 200_000)),
                scoped_files=p.get("files", []),
                db_pool=None,   # the worker owns persistence (shared parent engagement)
            )
        finally:
            hb.cancel()

        # Tag findings with the PARENT scan + tenant, then persist.
        for f in engagement.findings:
            f.engagement_id = job.scan_id
            f.customer_id = job.customer_id
        await FindingsRepository(self._db).save_many(
            engagement.findings, customer_id=job.customer_id)
        await LedgerRepository(self._db).mark_files_scanned(
            job.scan_id, p.get("files", []), customer_id=job.customer_id)
        logger.info(f"[{self._id}] shard {p.get('shard_index')} of scan {job.scan_id}: "
                    f"{len(engagement.findings)} findings")

    async def _heartbeat(self, job_id: str) -> None:
        try:
            while True:
                await asyncio.sleep(30)
                await self._queue.heartbeat(job_id)
        except asyncio.CancelledError:
            pass

    async def _maybe_finalize(self, job: Job) -> None:
        """If this was the last shard, finalize the parent engagement."""
        prog = await self._queue.scan_progress(job.scan_id)
        if prog.get("queued", 0) == 0 and prog.get("running", 0) == 0:
            await EngagementRepository(self._db).finalize(
                job.scan_id, customer_id=job.customer_id)
            await LedgerRepository(self._db).finish(
                job.scan_id, status="completed", customer_id=job.customer_id)
            logger.info(f"[{self._id}] scan {job.scan_id} finalized (all shards done)")


async def run_worker(
    dsn: str, use_ssl: bool = False, worker_id: str = "", ssl_ca_bundle: str = ""
) -> None:
    """Entry point: connect and run a worker until interrupted."""
    db = DatabasePool(dsn, use_ssl=use_ssl, ssl_ca_bundle=ssl_ca_bundle)
    await db.initialize(run_schema=True)
    worker = Worker(db, worker_id=worker_id)
    try:
        await worker.run_forever()
    finally:
        await db.close()
