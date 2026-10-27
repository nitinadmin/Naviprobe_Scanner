"""SAST orchestrator — parallel agents with DB persistence and intel export.

Runs all selected agents in parallel via asyncio.gather:
  - Each agent gets its own MeteredLLMClient (isolated token tracking)
  - Each agent gets its own SASTTools instance (isolated findings buffer)
  - All agents share the same workspace (read-only after setup)
  - Results are collected after all agents complete
  - One agent failing doesn't crash the others (error isolation)
"""

from __future__ import annotations

import asyncio
import logging
import time
from datetime import datetime, timezone
from typing import Any

from naviprobe.llm import LLMClient
from naviprobe.llm.metered import MeteredLLMClient
from naviprobe.llm.resilient import RetryConfig
from naviprobe.sast.agents.prompts import (
    ACCESS_CONTROL_AUDITOR_PROMPT,
    AUTH_SESSION_AUDITOR_PROMPT,
    CRYPTO_AUDITOR_PROMPT,
    DEPENDENCY_AUDITOR_PROMPT,
    INJECTION_TRACER_PROMPT,
    INTEGRITY_AUDITOR_PROMPT,
    SECRETS_SCANNER_PROMPT,
)
from naviprobe.sast.export import export_sast_intel, write_intel_json
from naviprobe.sast.tools.code_tools import SASTTools
from naviprobe.sast.workspace import ScanMode, ScanWorkspace
from naviprobe.shared.activity import ActivityTracker
from naviprobe.shared.constants import DEFAULT_MAX_ITERATIONS, AgentName
from naviprobe.shared.contracts import (
    Engagement,
    EngagementRequest,
    EngagementStatus,
    FindingSource,
)
from naviprobe.shared.finding_converter import raw_to_finding
from naviprobe.shared.runner import run_agent
from naviprobe.shared.tool_types import AgentResult

logger = logging.getLogger(__name__)

# File patterns for prioritized file listing
_HIGH_PRIORITY_PATTERNS = [
    "route", "handler", "controller", "view", "api", "endpoint",
    "auth", "login", "session", "middleware",
    "app.py", "app.ts", "app.js", "server.py", "server.ts", "server.js",
    "main.py", "main.ts", "main.js", "index.ts", "index.js",
    "config", ".env", "settings", "secret",
    "requirements.txt", "package.json", "pyproject.toml", "Pipfile",
    "Gemfile", "go.mod", "Cargo.toml", "pom.xml",
    "docker", "Dockerfile",
]

_LOW_PRIORITY_PATTERNS = [
    "test", "spec", "__test__", ".test.", ".spec.",
    "mock", "fixture", "snapshot",
    "dist/", "build/", "coverage/", ".cache/",
    "license", "readme", "changelog", ".md",
    ".min.js", ".map", ".d.ts",
    "frontend/", "public/", "static/", "assets/",
    "e2e/", "cypress/",
]


def _prioritize_file_list(files: list[str], max_high: int = 50, max_total: int = 80) -> str:
    """Build a prioritized file list that fits within token budget.

    Kept deliberately small: this list is part of the first message and is
    re-sent on every ReAct iteration, so every entry is paid for many times.
    Agents call list_project_files to page through the rest on demand.
    """
    high: list[str] = []
    normal: list[str] = []

    for f in files:
        f_lower = f.lower()
        if any(pat in f_lower for pat in _LOW_PRIORITY_PATTERNS):
            continue
        if any(pat in f_lower for pat in _HIGH_PRIORITY_PATTERNS):
            high.append(f)
        else:
            normal.append(f)

    high = high[:max_high]
    remaining = max_total - len(high)
    normal = normal[:max(0, remaining)]
    result_files = high + normal
    skipped = len(files) - len(result_files)

    lines = []
    if high:
        lines.append("── High-priority (routes, handlers, config):")
        lines.extend(f"  {f}" for f in high)
    if normal:
        lines.append("── Other source files:")
        lines.extend(f"  {f}" for f in normal)
    if skipped > 0:
        lines.append(f"\n({skipped} more files — use list_project_files to discover)")
    return "\n".join(lines)


PROTOTYPE_AGENTS = [
    (
        AgentName.INJECTION_TRACER,
        INJECTION_TRACER_PROMPT,
        (
            "Analyze this codebase for injection vulnerabilities. "
            "IMPORTANT: You have a limited token budget. Work efficiently:\n"
            "1. Look at the high-priority files below (routes, handlers, API endpoints).\n"
            "2. For Python files, use trace_data_flow FIRST to find taint chains.\n"
            "3. For TypeScript/JavaScript files, use search_code_pattern to find "
            "dangerous patterns (execute, query, exec, spawn, innerHTML).\n"
            "4. Read only the files that matched, and RECORD each finding IMMEDIATELY "
            "before moving to the next file.\n\n"
            "Project structure:\n{file_list}"
        ),
    ),
    (
        AgentName.SECRETS_SCANNER,
        SECRETS_SCANNER_PROMPT,
        (
            "Scan this codebase for hardcoded secrets and credentials. "
            "IMPORTANT: You have a limited token budget. Work efficiently:\n"
            "1. Use search_code_pattern to find secrets across ALL files at once. "
            "Search for: password, secret, api_key, AKIA, token, private_key.\n"
            "2. Read only the matched files to verify the secret is real.\n"
            "3. RECORD each confirmed secret IMMEDIATELY before searching for more.\n\n"
            "Project structure:\n{file_list}"
        ),
    ),
    (
        AgentName.DEPENDENCY_AUDITOR,
        DEPENDENCY_AUDITOR_PROMPT,
        (
            "Audit dependencies for known vulnerabilities. "
            "IMPORTANT: You have a limited token budget. Work efficiently:\n"
            "1. Find manifest files in the list below (requirements.txt, package.json, etc.).\n"
            "2. Use parse_dependency_manifest on each manifest.\n"
            "3. RECORD each vulnerable package IMMEDIATELY when you identify it.\n\n"
            "Project structure:\n{file_list}"
        ),
    ),
    (
        AgentName.ACCESS_CONTROL_AUDITOR,
        ACCESS_CONTROL_AUDITOR_PROMPT,
        (
            "Find broken access control (OWASP A01): IDOR and missing authorization. "
            "Work efficiently within your token budget:\n"
            "1. search_code_pattern for route/handler definitions and auth guards "
            "(requireAuth, login_required, current_user, req.user, isAdmin, role).\n"
            "2. Read handlers that take an id/param and check whether an ownership/role "
            "check gates the access. No check on a data-returning/mutating route → finding.\n"
            "3. RECORD each finding IMMEDIATELY before moving on.\n\n"
            "Project structure:\n{file_list}"
        ),
    ),
    (
        AgentName.CRYPTO_AUDITOR,
        CRYPTO_AUDITOR_PROMPT,
        (
            "Find cryptographic failures (OWASP A04). Work efficiently:\n"
            "1. search_code_pattern for: md5, sha1, DES, RC4, ECB, Math.random, "
            "createCipher, randomBytes, verify=False, rejectUnauthorized.\n"
            "2. Read matches to confirm the value is used in a SECURITY context "
            "(passwords, tokens, keys, TLS) — skip non-security checksums.\n"
            "3. RECORD each finding IMMEDIATELY.\n\n"
            "Project structure:\n{file_list}"
        ),
    ),
    (
        AgentName.AUTH_SESSION_AUDITOR,
        AUTH_SESSION_AUDITOR_PROMPT,
        (
            "Find authentication and session failures (OWASP A07). Work efficiently:\n"
            "1. search_code_pattern for: jwt.verify, jwt.decode, algorithms, session, "
            "cookie, httpOnly, secure, samesite, rate.?limit, password.\n"
            "2. Read matches to confirm the weakness (missing algorithms list, no rate "
            "limiting on login, insecure cookies, session fixation).\n"
            "3. RECORD each finding IMMEDIATELY.\n\n"
            "Project structure:\n{file_list}"
        ),
    ),
    (
        AgentName.INTEGRITY_AUDITOR,
        INTEGRITY_AUDITOR_PROMPT,
        (
            "Find unsafe deserialization and integrity failures (OWASP A08). Work efficiently:\n"
            "1. search_code_pattern for: pickle, yaml.load, marshal, unserialize, "
            "node-serialize, __proto__, merge, jsonpickle.\n"
            "2. Read matches and confirm the loaded data is attacker-controlled "
            "(request, header, param, upload, remote fetch).\n"
            "3. RECORD each finding IMMEDIATELY.\n\n"
            "Project structure:\n{file_list}"
        ),
    ),
]


async def _run_single_agent(
    agent_name: str,
    system_prompt: str,
    task: str,
    llm: LLMClient,
    workspace: ScanWorkspace,
    engagement_id: str,
    tracker: ActivityTracker,
    retry_config: RetryConfig,
    max_iterations: int = DEFAULT_MAX_ITERATIONS,
    repo_map=None,
    budget_tracker=None,
) -> tuple[str, AgentResult]:
    """Run a single agent — designed to be called via asyncio.gather.

    Each agent gets its own MeteredLLMClient and SASTTools so token
    tracking and findings buffers are fully isolated. The repo_map is
    shared (read-only) so all agents use the same triage index. The
    budget_tracker is shared so --budget/--cost-budget cap the whole scan,
    not each agent independently.
    """
    metered_llm = MeteredLLMClient(llm, agent_name=agent_name, budget_tracker=budget_tracker)
    tools = SASTTools(workspace, repo_map=repo_map)

    tracker.agent_started(agent_name)

    try:
        result = await run_agent(
            llm=metered_llm,
            tools=tools,
            system_prompt=system_prompt,
            task=task,
            agent_name=agent_name,
            tracker=tracker,
            retry_config=retry_config,
            max_iterations=max_iterations,
            budget_tracker=budget_tracker,
        )
    except Exception as e:
        logger.error(f"Agent {agent_name} crashed: {e}", exc_info=True)
        tracker.agent_completed(agent_name, 0)
        duration = 0.0
        try:
            usage = metered_llm.get_usage(duration_secs=0)
            duration = usage.duration_secs
        except Exception:
            pass
        result = AgentResult(
            findings=[],
            usage=metered_llm.get_usage(duration_secs=duration),
            error=f"Agent crashed: {e}",
            completed=False,
        )

    tracker.agent_completed(agent_name, len(result.findings))
    return agent_name, result


async def run_sast_scan(
    llm: LLMClient,
    request: EngagementRequest,
    agents: list[str] | None = None,
    tracker: ActivityTracker | None = None,
    scan_mode: ScanMode = ScanMode.FULL,
    git_ref: str = "HEAD~1",
    retry_config: RetryConfig | None = None,
    export_intel_path: str = "",
    db_pool: Any = None,
    max_iterations: int = DEFAULT_MAX_ITERATIONS,
    scoped_files: list[str] | None = None,
    validate: bool = True,
) -> Engagement:
    """Run a SAST scan with all agents in parallel.

    Each agent runs as an independent asyncio task. They share the
    workspace (read-only) but have isolated LLM metering and findings.
    """
    _tracker = tracker or ActivityTracker()
    _retry_config = retry_config or RetryConfig()

    # One shared budget accumulator for the whole scan so --budget / --cost-budget
    # cap total spend across all parallel agents (and the validator), not each
    # agent in isolation.
    from naviprobe.llm.resilient import BudgetTracker
    budget_tracker = BudgetTracker()

    engagement = Engagement(request=request, status=EngagementStatus.RUNNING)
    engagement.started_at = datetime.now(timezone.utc)
    scan_t0 = time.monotonic()

    workspace = ScanWorkspace(request.repo_path, mode=scan_mode, git_ref=git_ref)
    all_agent_names = [a[0] for a in PROTOTYPE_AGENTS]
    selected = agents or list(all_agent_names)

    # Warn about requested agents that don't exist — a stale/typo'd name is
    # silently dropped otherwise, which looks like "only N of 7 agents ran".
    unknown = [a for a in selected if a not in all_agent_names]
    if unknown:
        logger.warning(
            f"Unknown agent(s) requested and skipped: {unknown}. "
            f"Available: {all_agent_names}"
        )
        engagement.agent_log.append(
            f"⚠ Ignored unknown agent(s): {', '.join(unknown)} — available: {', '.join(all_agent_names)}"
        )
        selected = [a for a in selected if a in all_agent_names]

    logger.info(f"Starting SAST scan: repo={request.repo_path}, agents={selected}, mode={scan_mode.value}")
    _tracker.scan_started(request.repo_path, selected)

    try:
        await workspace.setup()

        # ── Build the repo map once — shared triage index for all agents ──
        # For large codebases this is what prevents context overflow: agents
        # get a ranked list of security-relevant files instead of 30,000 paths.
        repo_map = None
        try:
            from naviprobe.sast.repo_map import build_repo_map
            if workspace.workspace_path:
                repo_map = build_repo_map(str(workspace.workspace_path))
                logger.info(
                    f"Repo map built: {repo_map.scanned_files:,} files, "
                    f"{repo_map.total_lines:,} lines, "
                    f"{len(repo_map.high_value_files)} high-value targets"
                )
                engagement.agent_log.append(
                    f"Repo map: {repo_map.scanned_files:,} files, "
                    f"{repo_map.total_lines:,} lines, "
                    f"{len(repo_map.high_value_files)} high-value targets"
                )
        except Exception as e:
            logger.warning(f"Repo map build failed (continuing without): {e}")

        # Use scoped files from interactive selection, or full workspace listing
        if scoped_files is not None:
            file_list = scoped_files
            logger.info(f"Using scoped file list: {len(file_list)} files from interactive selection")
        else:
            file_list = workspace.list_files()

        if scan_mode == ScanMode.QUICK and not file_list:
            logger.info("No changed files to scan.")
            engagement.status = EngagementStatus.COMPLETED
            engagement.completed_at = datetime.now(timezone.utc)
            _tracker.scan_completed(0, time.monotonic() - scan_t0)
            return engagement

        logger.info(f"{'Quick' if scan_mode == ScanMode.QUICK else 'Full'} scan: {len(file_list)} files")

        # For large repos, use the repo map's ranked summary instead of raw list
        if repo_map and len(file_list) > 100:
            file_list_str = repo_map.summary_text()
        else:
            file_list_str = _prioritize_file_list(file_list)

        # ── Build agent tasks ──
        agent_tasks = []
        for agent_name, system_prompt, task_template in PROTOTYPE_AGENTS:
            if agent_name not in selected:
                continue
            task = task_template.format(file_list=file_list_str)
            agent_tasks.append(
                _run_single_agent(
                    agent_name=agent_name,
                    system_prompt=system_prompt,
                    task=task,
                    llm=llm,
                    workspace=workspace,
                    engagement_id=engagement.id,
                    tracker=_tracker,
                    retry_config=_retry_config,
                    max_iterations=max_iterations,
                    repo_map=repo_map,
                    budget_tracker=budget_tracker,
                )
            )

        # ── Run all agents in parallel ──
        logger.info(f"Launching {len(agent_tasks)} agents in parallel")
        results = await asyncio.gather(*agent_tasks, return_exceptions=True)

        # ── Collect results ──
        for item in results:
            if isinstance(item, Exception):
                logger.error(f"Agent task raised: {item}")
                engagement.agent_log.append(f"CRASHED: {item}")
                continue

            agent_name, result = item

            if not result.completed:
                engagement.agent_log.append(f"[{result.agent_run_id}] INCOMPLETE: {result.error}")

            # Convert raw findings to typed Finding models
            for raw in result.findings:
                finding = raw_to_finding(raw, agent_name, engagement.id, FindingSource.SAST)
                engagement.findings.append(finding)
                engagement.agent_log.append(
                    f"[{result.agent_run_id}] Found: {finding.title} ({finding.severity.value})"
                )

            # Aggregate usage
            if result.usage:
                engagement.usage.add_agent(result.usage)
                logger.info(
                    f"Agent {agent_name}: {result.usage.call_count} calls, "
                    f"{result.usage.total_tokens} tokens, ~${result.usage.estimated_cost_usd:.4f}"
                )

            engagement.agent_log.append(
                f"{agent_name}: {len(result.findings)} findings, "
                f"{result.usage.total_tokens if result.usage else 0} tokens"
            )

        # ── Adversarial validation post-pass ──
        # Re-check each finding's taint chain before we trust or export it.
        if validate and engagement.findings:
            from naviprobe.sast.validation import validate_sast_findings
            logger.info(f"Running adversarial SAST validation on {len(engagement.findings)} findings")
            vsummary = await validate_sast_findings(
                llm,
                engagement.findings,
                workspace,
                tracker=_tracker,
                retry_config=_retry_config,
                repo_map=repo_map,
                budget_tracker=budget_tracker,
            )
            if vsummary.usage:
                engagement.usage.add_agent(vsummary.usage)
            engagement.agent_log.append(f"Validation: {vsummary.summary_line}")
            for line in vsummary.lines:
                engagement.agent_log.append(f"  validation · {line}")
            if vsummary.error:
                engagement.agent_log.append(f"Validation error (findings kept unvalidated): {vsummary.error}")

        engagement.status = EngagementStatus.COMPLETED
        engagement.completed_at = datetime.now(timezone.utc)
        scan_secs = time.monotonic() - scan_t0
        engagement.usage.total_duration_secs = scan_secs

        # ── SAST→DAST intel export ──
        # Write whenever an export path is given, even with zero findings: DAST
        # then gets a valid (empty) intel package and runs in discovery mode,
        # instead of the file silently not existing and DAST crashing on load.
        if export_intel_path:
            try:
                from naviprobe.sast.validation import findings_for_intel
                exportable = findings_for_intel(engagement.findings)
                intel = export_sast_intel(
                    exportable,
                    engagement_id=engagement.id,
                    repo_path=request.repo_path,
                )
                write_intel_json(intel, export_intel_path)
                engagement.agent_log.append(
                    f"Intel exported: {intel.total_endpoints} endpoints "
                    f"from {len(engagement.findings)} findings → {export_intel_path}"
                )
            except Exception as e:
                logger.error(f"Intel export failed: {e}", exc_info=True)

        # ── Persist to database ──
        if db_pool is not None:
            try:
                from naviprobe.db.repository import (
                    EngagementRepository, FindingsRepository, LedgerRepository,
                )
                cid = request.customer_id
                await EngagementRepository(db_pool).save(engagement)
                await FindingsRepository(db_pool).save_many(engagement.findings, customer_id=cid)
                ledger = LedgerRepository(db_pool)
                await ledger.start(engagement.id, customer_id=cid)
                _scanned = sorted({f.file_path for f in engagement.findings if f.file_path})
                await ledger.mark_files_scanned(engagement.id, _scanned, customer_id=cid)
                await ledger.finish(engagement.id, status="completed", customer_id=cid)
                engagement.agent_log.append(
                    f"Persisted: {len(engagement.findings)} findings (customer={cid}) to database"
                )
            except Exception as e:
                logger.error(f"DB persistence failed: {e}", exc_info=True)
                engagement.agent_log.append(f"DB persistence failed: {e}")

        # Log summary
        logger.info(
            f"{'═' * 60}\n"
            f"SCAN COMPLETE\n"
            f"  id:       {engagement.id}\n"
            f"  mode:     {scan_mode.value} | parallel\n"
            f"  findings: {len(engagement.findings)}\n"
            f"  tokens:   {engagement.usage.total_tokens:,}\n"
            f"  cost:     ${engagement.usage.estimated_cost_usd:.4f}\n"
            f"  duration: {scan_secs:.1f}s (wall clock, agents ran in parallel)\n"
            f"{'═' * 60}"
        )

        _tracker.scan_completed(len(engagement.findings), scan_secs)

    except Exception as e:
        logger.error(f"SAST scan failed: {e}", exc_info=True)
        engagement.status = EngagementStatus.FAILED
        engagement.error = str(e)
        engagement.completed_at = datetime.now(timezone.utc)
        _tracker.scan_failed(str(e))
    finally:
        await workspace.teardown()

    return engagement
