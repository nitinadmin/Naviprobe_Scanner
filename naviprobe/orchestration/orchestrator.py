"""Top-level scan orchestrator — SAST, DAST, or full pipeline.

Per architecture §8: the orchestration module coordinates but never
executes. It delegates to the SAST and DAST orchestrators.

Three modes:
  SAST_FULL / SAST_QUICK → runs SAST only
  DAST                   → runs DAST only (with optional SAST intel)
  FULL_PIPELINE          → runs SAST → exports intel → runs DAST

Usage:
    result = await run_scan(llm, request, ...)
    # result is an Engagement or PipelineResult
"""

from __future__ import annotations

import logging
import os
import tempfile
import time
from dataclasses import dataclass
from typing import Any

from naviprobe.llm import LLMClient
from naviprobe.llm.resilient import RetryConfig
from naviprobe.sast.workspace import ScanMode
from naviprobe.shared.activity import ActivityTracker
from naviprobe.shared.constants import DEFAULT_MAX_ITERATIONS
from naviprobe.shared.contracts import (
    CorrelationStatus,
    Engagement,
    EngagementRequest,
    ScanType,
    TargetScope,
    ValidationStatus,
)

logger = logging.getLogger(__name__)


@dataclass
class PipelineResult:
    """Result of a full pipeline scan (SAST + DAST)."""
    sast_engagement: Engagement | None = None
    dast_engagement: Engagement | None = None
    intel_exported: bool = False
    intel_path: str = ""
    total_findings: int = 0
    confirmed_findings: int = 0
    duration_secs: float = 0.0
    error: str = ""


async def run_scan(
    llm: LLMClient,
    request: EngagementRequest,
    scan_mode: ScanMode = ScanMode.FULL,
    git_ref: str = "HEAD~1",
    scope: TargetScope | None = None,
    sast_agents: list[str] | None = None,
    dast_agents: list[str] | None = None,
    tracker: ActivityTracker | None = None,
    retry_config: RetryConfig | None = None,
    max_iterations: int = DEFAULT_MAX_ITERATIONS,
    sast_intel_path: str = "",
    export_intel_path: str = "",
    scoped_files: list[str] | None = None,
    db_pool: Any = None,
    validate: bool = True,
) -> Engagement | PipelineResult:
    """Run a scan based on the request's scan_type.

    Routes to the appropriate orchestrator:
      SAST_FULL / SAST_QUICK → SAST only
      DAST                   → DAST only
      FULL_PIPELINE          → SAST → intel → DAST
    """
    _tracker = tracker or ActivityTracker()
    _retry_config = retry_config or RetryConfig()
    scan_type = request.scan_type

    if scan_type in (ScanType.SAST_FULL, ScanType.SAST_QUICK):
        return await _run_sast(
            llm, request, sast_agents, _tracker, scan_mode, git_ref,
            _retry_config, max_iterations, export_intel_path, scoped_files, db_pool,
            validate,
        )

    elif scan_type == ScanType.DAST:
        if scope is None:
            raise ValueError("DAST scan requires a TargetScope (--scope)")
        return await _run_dast(
            llm, request, scope, dast_agents, _tracker,
            _retry_config, max_iterations, sast_intel_path, db_pool,
            validate,
        )

    elif scan_type == ScanType.FULL_PIPELINE:
        if scope is None:
            raise ValueError("Full pipeline requires a TargetScope (--scope)")
        return await _run_pipeline(
            llm, request, scope, sast_agents, dast_agents, _tracker,
            scan_mode, git_ref, _retry_config, max_iterations,
            scoped_files, db_pool, validate,
        )

    else:
        raise ValueError(f"Unknown scan type: {scan_type}")


async def _run_sast(
    llm, request, agents, tracker, scan_mode, git_ref,
    retry_config, max_iterations, export_intel_path, scoped_files, db_pool,
    validate=True,
) -> Engagement:
    """Delegate to SAST orchestrator."""
    from naviprobe.sast.orchestrator import run_sast_scan
    return await run_sast_scan(
        llm, request, agents, tracker,
        scan_mode=scan_mode, git_ref=git_ref,
        retry_config=retry_config, max_iterations=max_iterations,
        export_intel_path=export_intel_path, scoped_files=scoped_files,
        db_pool=db_pool, validate=validate,
    )


async def _run_dast(
    llm, request, scope, agents, tracker,
    retry_config, max_iterations, sast_intel_path, db_pool,
    validate=True,
) -> Engagement:
    """Delegate to DAST orchestrator."""
    from naviprobe.dast.orchestrator import run_dast_scan
    return await run_dast_scan(
        llm, request, scope,
        agents=agents, tracker=tracker,
        retry_config=retry_config, max_iterations=max_iterations,
        sast_intel_path=sast_intel_path, db_pool=db_pool, validate=validate,
    )


async def _run_pipeline(
    llm, request, scope, sast_agents, dast_agents, tracker,
    scan_mode, git_ref, retry_config, max_iterations,
    scoped_files, db_pool, validate=True,
) -> PipelineResult:
    """Run SAST → export intel → DAST in sequence."""
    from naviprobe.dast.orchestrator import run_dast_scan
    from naviprobe.sast.orchestrator import run_sast_scan

    result = PipelineResult()
    t0 = time.monotonic()

    # ── Phase 1: SAST ──
    logger.info("Pipeline phase 1: SAST scan")
    # Private, per-run temp dir (0700) — avoids the symlink/collision surface of
    # a predictable world-writable /tmp path on shared hosts.
    _intel_dir = tempfile.mkdtemp(prefix="naviprobe_pipeline_")
    intel_path = os.path.join(_intel_dir, "intel.json")

    sast_request = EngagementRequest(
        scan_type=ScanType.SAST_FULL,
        project_id=request.project_id,
        repo_path=request.repo_path,
        repo_url=request.repo_url,
    )

    try:
        sast_eng = await run_sast_scan(
            llm, sast_request, sast_agents, tracker,
            scan_mode=scan_mode, git_ref=git_ref,
            retry_config=retry_config, max_iterations=max_iterations,
            export_intel_path=intel_path, scoped_files=scoped_files,
            db_pool=db_pool, validate=validate,
        )
        result.sast_engagement = sast_eng

        if sast_eng.findings:
            result.intel_exported = True
            result.intel_path = intel_path
            logger.info(f"Pipeline: SAST found {len(sast_eng.findings)} findings, intel exported to {intel_path}")
        else:
            logger.info("Pipeline: SAST found 0 findings — DAST will discover from scratch")

    except Exception as e:
        logger.error(f"Pipeline SAST phase failed: {e}", exc_info=True)
        result.error = f"SAST phase failed: {e}"
        result.duration_secs = time.monotonic() - t0
        return result

    # ── Phase 2: DAST ──
    logger.info("Pipeline phase 2: DAST scan")

    dast_request = EngagementRequest(
        scan_type=ScanType.DAST,
        project_id=request.project_id,
        target_url=request.target_url,
        target_scope=scope,
    )

    try:
        dast_eng = await run_dast_scan(
            llm, dast_request, scope,
            agents=dast_agents, tracker=tracker,
            retry_config=retry_config, max_iterations=max_iterations,
            sast_intel_path=intel_path if result.intel_exported else "",
            db_pool=db_pool, validate=validate,
        )
        result.dast_engagement = dast_eng

    except Exception as e:
        logger.error(f"Pipeline DAST phase failed: {e}", exc_info=True)
        result.error = f"DAST phase failed: {e}"

    # ── Summary ──
    sast_count = len(result.sast_engagement.findings) if result.sast_engagement else 0
    dast_count = len(result.dast_engagement.findings) if result.dast_engagement else 0
    result.total_findings = sast_count + dast_count

    # Count confirmed (DAST findings that correlate with SAST)
    if result.dast_engagement:
        result.confirmed_findings = sum(
            1 for f in result.dast_engagement.findings
            if f.correlation_status == CorrelationStatus.CONFIRMED
        )

    # ── Correlation: back-link confirmed pairs onto SAST findings + flag disagreements ──
    confirmed_pairs = 0
    disagreements = 0
    if result.sast_engagement and result.dast_engagement:
        from naviprobe.shared.endpoints import normalize_endpoint
        sast_by_id = {f.id: f for f in result.sast_engagement.findings}
        matched_sast: set[str] = set()
        matched_dast: set[str] = set()

        # Pass 1 — strong: DAST agent passed the sast_finding_id.
        for d in result.dast_engagement.findings:
            if d.correlation_status == CorrelationStatus.CONFIRMED and d.correlated_finding_id:
                s = sast_by_id.get(d.correlated_finding_id)
                if s:
                    confirmed_pairs += 1
                    matched_sast.add(s.id)
                    matched_dast.add(d.id)
                    # Back-link so BOTH sides show the correlation in logs/UI
                    s.correlation_status = CorrelationStatus.CONFIRMED
                    s.correlated_finding_id = d.id
                    # High-value disagreement: SAST validator rejected it, DAST confirmed it.
                    if s.validation and s.validation.status == ValidationStatus.REJECTED:
                        disagreements += 1
                        msg = (
                            f"⚠ SAST↔DAST DISAGREEMENT: DAST confirmed '{d.title}' at "
                            f"{d.endpoint} which the SAST validator had REJECTED "
                            f"(SAST finding {s.id}). The static analysis was wrong here — "
                            f"high-value signal to tune the SAST validator."
                        )
                        logger.warning(msg)
                        result.dast_engagement.agent_log.append(msg)

        # Pass 2 — fallback: match by normalized endpoint AND same vuln class,
        # when no id was passed. Endpoint alone would wrongly swallow DAST-only
        # findings at endpoints that also have an unrelated SAST finding.
        from naviprobe.shared.endpoints import same_vuln_class
        sast_by_ep: dict[str, list] = {}
        for s in result.sast_engagement.findings:
            if s.id in matched_sast:
                continue
            ep = normalize_endpoint(s.endpoint)
            if ep:
                sast_by_ep.setdefault(ep, []).append(s)
        for d in result.dast_engagement.findings:
            if d.id in matched_dast:
                continue
            ep = normalize_endpoint(d.endpoint)
            if not ep:
                continue
            match = None
            for s in sast_by_ep.get(ep, []):
                if s.id in matched_sast:
                    continue
                if same_vuln_class(s.cwe_id, s.title, d.cwe_id, d.title):
                    match = s
                    break
            if match is not None:
                confirmed_pairs += 1
                matched_sast.add(match.id)
                matched_dast.add(d.id)
                match.correlation_status = CorrelationStatus.CONFIRMED
                match.correlated_finding_id = d.id
                d.correlation_status = CorrelationStatus.CONFIRMED
                d.correlated_finding_id = match.id

        # Recount confirmed DAST findings now that endpoint matches are applied.
        result.confirmed_findings = sum(
            1 for f in result.dast_engagement.findings
            if f.correlation_status == CorrelationStatus.CONFIRMED
        )

    sast_confirmed = sum(
        1 for f in (result.sast_engagement.findings if result.sast_engagement else [])
        if f.correlation_status == CorrelationStatus.CONFIRMED
    )
    sast_only = sast_count - sast_confirmed
    dast_only = sum(
        1 for f in (result.dast_engagement.findings if result.dast_engagement else [])
        if f.correlation_status == CorrelationStatus.DAST_ONLY and f.severity.value != "info"
    )

    result.duration_secs = time.monotonic() - t0

    logger.info(
        f"{'═' * 60}\n"
        f"PIPELINE COMPLETE\n"
        f"  SAST findings:         {sast_count}\n"
        f"  DAST findings:         {dast_count}\n"
        f"  Confirmed (SAST↔DAST): {result.confirmed_findings} pairs\n"
        f"  SAST-only:             {sast_only}\n"
        f"  DAST-only:             {dast_only}\n"
        f"  Validator disagreements (SAST rejected → DAST confirmed): {disagreements}\n"
        f"  Total:                 {result.total_findings}\n"
        f"  Duration:              {result.duration_secs:.1f}s\n"
        f"{'═' * 60}"
    )

    return result
