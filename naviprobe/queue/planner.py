"""Shard planner — decompose a scan into prioritized, bounded shard jobs.

Reuses the repo_map ranking (security-relevant files first) so high-value
shards run before the long tail. Supports incremental planning: given the set
of changed files (from git or the run-ledger), only shards touching changed
code are enqueued, so a re-scan is cheap.
"""

from __future__ import annotations

import logging
import subprocess
from pathlib import Path

from naviprobe.queue.jobs import Job

logger = logging.getLogger(__name__)


_SOURCE_EXTS = {".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rb", ".php",
                ".cs", ".rs", ".kt", ".scala", ".c", ".cpp", ".h"}
_SKIP_DIRS = {"node_modules", ".git", "dist", "build", "vendor", "__pycache__",
              ".venv", "venv", "target", ".next", "coverage"}


def _all_source_files(repo_path: str) -> list[str]:
    root = Path(repo_path)
    out: list[str] = []
    for p in root.rglob("*"):
        if not p.is_file() or p.suffix not in _SOURCE_EXTS:
            continue
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        try:
            out.append(str(p.relative_to(root)))
        except ValueError:
            continue
    return out


def _rank_files(repo_path: str) -> list[str]:
    """Return ALL source files, ordered high-value-first.

    The repo_map gives the security-relevance ranking; we put its high-value
    files at the front, then append every remaining source file so sharding
    covers the whole repo (not just the triaged head).
    """
    all_files = _all_source_files(repo_path)
    all_set = set(all_files)
    try:
        from naviprobe.sast.repo_map import build_repo_map
        rm = build_repo_map(repo_path)
        high = [f.path for f in rm.high_value_files if f.path in all_set]
    except Exception as e:
        logger.warning(f"repo_map ranking failed ({e}); using unranked file order")
        high = []
    seen = set(high)
    rest = [f for f in all_files if f not in seen]
    return high + rest


def changed_files(repo_path: str, since_ref: str) -> set[str] | None:
    """Files changed since a git ref (for incremental scans). None on failure."""
    try:
        proc = subprocess.run(
            ["git", "-C", repo_path, "diff", "--name-only", since_ref],
            capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0:
            return None
        return {line.strip() for line in proc.stdout.splitlines() if line.strip()}
    except (subprocess.SubprocessError, OSError):
        return None


def plan_sast_shards(
    repo_path: str,
    scan_id: str,
    customer_id: str = "default",
    total_budget: int = 200_000,
    shard_size: int = 40,
    only_files: set[str] | None = None,
) -> list[Job]:
    """Build prioritized SAST shard jobs.

    - Files are ranked (repo_map) so shard 0 is the highest-value code.
    - `only_files` (incremental) restricts planning to changed files.
    - Each shard carries its own token budget so a worker bounds its own spend.
    """
    ranked = _rank_files(repo_path)
    if only_files is not None:
        ranked = [f for f in ranked if f in only_files]
        logger.info(f"Incremental plan: {len(ranked)} changed files of interest")

    if not ranked:
        return []

    shards = [ranked[i:i + shard_size] for i in range(0, len(ranked), shard_size)]
    # Budget split across shards, floored so a tiny shard still has room to work.
    per_shard = max(20_000, total_budget // max(1, len(shards)))

    jobs: list[Job] = []
    for idx, files in enumerate(shards):
        jobs.append(Job(
            scan_id=scan_id,
            job_type="sast_shard",
            customer_id=customer_id,
            priority=idx,                 # shard 0 (highest-value) runs first
            payload={
                "repo_path": repo_path,
                "files": files,
                "budget": per_shard,
                "shard_index": idx,
                "shard_total": len(shards),
            },
        ))
    logger.info(
        f"Planned {len(jobs)} SAST shard(s) for scan {scan_id} "
        f"({len(ranked)} files, {per_shard:,} tokens/shard)"
    )
    return jobs
