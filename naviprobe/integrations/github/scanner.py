"""GitHub scan orchestrator — clone, filter, scan, store.

Connects the GitHub client to the SAST scanner with file exclusions.
Handles the full lifecycle: clone repo → apply exclusions → run SAST
→ export intel → clean up clone.
"""

from __future__ import annotations

import logging
import os
from typing import Any

from naviprobe.integrations.github.client import GitHubClient
from naviprobe.integrations.github.config import (
    GitHubScanConfig,
    apply_exclusions,
    load_naviprobeignore,
)
from naviprobe.shared.activity import ActivityTracker

logger = logging.getLogger(__name__)


async def run_github_scan(
    github: GitHubClient,
    config: GitHubScanConfig,
    tracker: ActivityTracker | None = None,
) -> dict[str, Any]:
    """Run a SAST scan on a GitHub repository.

    Steps:
        1. Resolve branch (use default if not specified)
        2. Clone the repo (shallow clone for speed)
        3. Load .naviprobeignore if present
        4. Apply file exclusions (presets + custom + .naviprobeignore)
        5. Run SAST scan on included files only
        6. Export intel for subsequent DAST scan
        7. Clean up the clone directory

    Returns a dict with scan results, finding count, and intel path.
    """
    _tracker = tracker or ActivityTracker()
    clone_dir = ""

    try:
        # Step 1: Resolve branch
        branch = config.branch
        if not branch:
            repo_info = await github.get_repo_info(config.owner, config.repo)
            branch = repo_info.default_branch
            logger.info(f"GitHub scan: using default branch '{branch}'")

        _tracker.scan_started(
            repo_path=f"github:{config.repo_full_name}@{branch}",
            agents=config.agents or ["all"],
        )

        # Step 2: Clone
        clone_dir = await github.clone_repo(
            owner=config.owner,
            repo=config.repo,
            branch=branch,
            depth=config.clone_depth,
        )

        # Step 3: Load .naviprobeignore
        exclusion_patterns = config.get_exclusion_patterns()
        if config.use_naviprobeignore:
            naviprobeignore = load_naviprobeignore(clone_dir)
            exclusion_patterns.extend(naviprobeignore)

        # Step 4: Apply exclusions
        included_files = apply_exclusions(clone_dir, exclusion_patterns)

        if not included_files:
            _tracker.scan_completed(0, 0.0)
            return {
                "status": "completed",
                "finding_count": 0,
                "error": "No files to scan after exclusions",
                "included_files": 0,
                "repo": config.repo_full_name,
                "branch": branch,
            }

        logger.info(f"GitHub scan: {len(included_files)} files to scan after exclusions")

        # Step 5: Run SAST scan
        from naviprobe.llm import create_llm_client
        from naviprobe.llm.resilient import RetryConfig
        from naviprobe.sast.orchestrator import run_sast_scan
        from naviprobe.shared.contracts import EngagementRequest, ScanType

        llm = create_llm_client()
        request = EngagementRequest(
            scan_type=ScanType.SAST_FULL,
            repo_path=clone_dir,
        )
        retry_config = RetryConfig(token_budget=config.budget)

        engagement = await run_sast_scan(
            llm, request, config.agents,
            tracker=_tracker,
            retry_config=retry_config,
            max_iterations=config.max_iterations,
            scoped_files=included_files,
        )

        # Step 6: Export intel
        intel_path = ""
        if config.export_intel and engagement.findings:
            from naviprobe.sast.export import export_sast_intel, write_intel_json
            intel_pkg = export_sast_intel(
                engagement.findings,
                engagement_id=engagement.id,
                repo_path=f"github:{config.repo_full_name}@{branch}",
            )
            intel_path = os.path.join("/tmp", f"naviprobe_intel_gh_{config.repo}_{branch}.json")
            write_intel_json(intel_pkg, intel_path)
            logger.info(f"GitHub scan: intel exported to {intel_path}")

        return {
            "status": engagement.status.value,
            "finding_count": len(engagement.findings),
            "findings": engagement.findings,
            "engagement": engagement,
            "intel_path": intel_path,
            "included_files": len(included_files),
            "excluded_patterns": len(exclusion_patterns),
            "repo": config.repo_full_name,
            "branch": branch,
            "clone_dir": clone_dir,
            "usage": {
                "total_tokens": engagement.usage.total_tokens,
                "total_llm_calls": engagement.usage.total_llm_calls,
                "estimated_cost_usd": round(engagement.usage.estimated_cost_usd, 6),
            },
        }

    except Exception as e:
        logger.error(f"GitHub scan failed: {e}", exc_info=True)
        return {
            "status": "failed",
            "finding_count": 0,
            "error": str(e),
            "repo": config.repo_full_name,
            "branch": config.branch,
        }

    finally:
        # Step 7: Clean up (keep clone_dir if scan is being reviewed)
        # Caller can explicitly clean up with GitHubClient.cleanup_clone()
        pass
