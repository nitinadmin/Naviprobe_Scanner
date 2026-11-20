"""DAST orchestrator — runs the kill chain with scope enforcement.

Kill chain phases run sequentially (each feeds the next):
  1. Recon    → discovers endpoints, builds target map
  2. Application → attacks endpoints with OWASP payloads + SAST intel
  3. Chaining → connects findings into multi-step exploits

Each agent gets its own MeteredLLMClient (isolated token tracking)
but shares the same DASTTools (same scope, same findings buffer).
"""

from __future__ import annotations

import logging
import time
from datetime import datetime, timezone
from typing import Any

from naviprobe.dast.agents.prompts import (
    CHAINING_AGENT_PROMPT,
    RECON_AGENT_PROMPT,
    get_application_prompt,
)
from naviprobe.dast.intel_loader import IntelLoader
from naviprobe.dast.intelligence import IntelligenceEngine
from naviprobe.dast.tools.dast_tools import DASTTools
from naviprobe.llm import LLMClient
from naviprobe.llm.metered import MeteredLLMClient
from naviprobe.llm.resilient import RetryConfig
from naviprobe.shared.activity import ActivityTracker
from naviprobe.shared.audit import AuditLog
from naviprobe.shared.constants import DEFAULT_MAX_ITERATIONS
from naviprobe.shared.contracts import (
    CorrelationStatus,
    Engagement,
    EngagementRequest,
    EngagementStatus,
    Finding,
    FindingSource,
    TargetScope,
)
from naviprobe.shared.finding_converter import raw_to_finding
from naviprobe.shared.runner import run_agent

logger = logging.getLogger(__name__)


# Kill chain phases — run sequentially, each building on the previous
DAST_PHASES = [
    (
        "recon_agent",
        RECON_AGENT_PROMPT,
        (
            "Map the attack surface of: {target_url}\n\n"
            "Verify each endpoint is reachable. Record every endpoint you find.\n\n"
            "{sast_intel}"
        ),
    ),
    (
        "application_agent",
        None,  # Resolved at runtime via get_application_prompt(exploitation_level)
        (
            "TARGET: {target_url}\n\n"
            "Your attack plan is below. For each target endpoint:\n"
            "  1. SEND the attack payload to the tainted parameter using http_request\n"
            "  2. READ the full response — look for the confirmation pattern\n"
            "  3. If the exploit worked → call record_finding IMMEDIATELY\n"
            "  4. If not → try the next payload, then move on\n\n"
            "── SAST ATTACK PLAN (follow this first) ──\n{sast_intel}\n\n"
            "── RECON-VERIFIED ENDPOINTS ──\n{recon_findings}\n\n"
            "IMPORTANT: Attack the SAST targets first — they have confirmed tainted "
            "parameters and sink types from source code analysis. The payloads above "
            "are tailored to the actual code. After SAST targets, probe any remaining "
            "recon endpoints with generic patterns.\n\n"
            "Record EVERY confirmed exploit IMMEDIATELY. Do not continue analyzing "
            "before recording."
        ),
    ),
    (
        "chaining_agent",
        CHAINING_AGENT_PROMPT,
        (
            "TARGET: {target_url}\n\n"
            "Below are CONFIRMED exploits from the Application phase. Each includes "
            "the exact request that worked, the response status, and evidence proving "
            "the exploit succeeded.\n\n"
            "Your job: CHAIN these exploits together. Use data extracted from one "
            "exploit (credentials, tokens, file contents) as input to another endpoint.\n\n"
            "── SAST INTELLIGENCE (secrets, dependency vulns) ──\n{sast_intel}\n\n"
            "── CONFIRMED EXPLOITS (use these as building blocks) ──\n{exploit_evidence}\n\n"
            "Execute each chain step with http_request. Do not just describe chains."
        ),
    ),
]


def _format_recon_findings(findings: list[Finding], max_count: int = 20) -> str:
    """Format recon findings as rich endpoint list for the Application agent.

    Includes response details so the application agent knows what each
    endpoint accepts and returns.
    """
    recon = [f for f in findings if f.severity.value == "info"]
    if not recon:
        return "(No endpoints discovered by recon — probe common paths yourself)"

    lines = []
    for f in recon[:max_count]:
        endpoint = f.endpoint or f.title
        lines.append(f"  {endpoint}")
        if f.evidence:
            # Truncate but keep enough for the agent to understand the endpoint
            evidence_str = str(f.evidence)[:300]
            lines.append(f"    Status: {f.method or 'GET'} → evidence: {evidence_str}")
        lines.append("")

    if len(recon) > max_count:
        lines.append(f"  ... and {len(recon) - max_count} more endpoints")
    return "\n".join(lines)


def _format_exploit_evidence(findings: list[Finding], max_count: int = 12) -> str:
    """Format confirmed exploits with full evidence for the Chaining agent.

    Includes request URL, method, body, response status, response body excerpt,
    and what proved the exploit worked — everything the chaining agent needs
    to build on.
    """
    # Filter to actual exploits (not recon/info findings)
    exploits = [f for f in findings if f.severity.value in ("critical", "high", "medium")]
    if not exploits:
        exploits = [f for f in findings if f.severity.value != "info"]
    if not exploits:
        return "(No confirmed exploits — look for chaining opportunities from scratch)"

    lines = []
    for i, f in enumerate(exploits[:max_count], 1):
        lines.append(f"  EXPLOIT {i}: [{f.severity.value.upper()}] {f.title}")
        lines.append(f"    Endpoint: {f.endpoint}")
        if f.method:
            lines.append(f"    Method: {f.method}")
        if f.evidence:
            lines.append(f"    Evidence: {str(f.evidence)[:400]}")
        if f.curl_command:
            lines.append(f"    Reproduce: {f.curl_command[:300]}")
        if f.code_snippet:
            lines.append(f"    Response excerpt: {f.code_snippet[:200]}")
        if f.correlated_finding_id:
            lines.append(f"    SAST correlation: {f.correlated_finding_id} (CONFIRMED)")
        if f.cwe_id:
            lines.append(f"    CWE: {f.cwe_id}")
        lines.append("")

    if len(exploits) > max_count:
        lines.append(f"  ... and {len(exploits) - max_count} more exploits")
    return "\n".join(lines)


async def run_dast_scan(
    llm: LLMClient,
    request: EngagementRequest,
    scope: TargetScope,
    agents: list[str] | None = None,
    tracker: ActivityTracker | None = None,
    retry_config: RetryConfig | None = None,
    max_iterations: int = DEFAULT_MAX_ITERATIONS,
    sast_intel_path: str = "",
    db_pool: Any = None,
    audit_path: str = "",
    validate: bool = True,
) -> Engagement:
    """Run a DAST scan — sequential kill chain with scope enforcement.

    Args:
        llm: Base LLM client.
        request: Engagement request with target_url.
        scope: TargetScope for scope enforcement.
        agents: Optional list of phase names to run (default: all three).
        tracker: Activity tracker for CLI display.
        retry_config: Retry/timeout/budget configuration.
        max_iterations: Max iterations per agent.
        sast_intel_path: Path to SAST intel JSON for armed scanning.
        db_pool: Optional database pool for persistence.

    Returns:
        Engagement with findings, usage, and status.
    """
    _tracker = tracker or ActivityTracker()
    _retry_config = retry_config or RetryConfig()

    # Auto-allocate the per-phase token budget when none was set explicitly
    # (budget <= 0). Sizing it from the iteration count and exploitation level
    # avoids the premature "Budget exhausted" you get from a flat default that's
    # too small for the configured iterations. An explicit positive budget is
    # always honored as-is.
    if _retry_config.token_budget <= 0:
        from dataclasses import replace

        from naviprobe.shared.constants import recommended_dast_budget
        _expl = getattr(scope, "exploitation_level", 2)
        _auto_budget = recommended_dast_budget(max_iterations, _expl)
        _retry_config = replace(_retry_config, token_budget=_auto_budget)
        logger.info(
            f"DAST token budget auto-allocated: {_auto_budget:,} tokens/phase "
            f"(max_iterations={max_iterations}, exploitation_level={_expl})"
        )

    # DAST phases run SEQUENTIALLY (recon → application → chaining → validator).
    # Each phase gets its own budget: the configured --budget/--cost-budget is a
    # PER-PHASE limit here, not a single pool. A shared scan-wide pool (correct
    # for SAST's parallel agents) would let recon consume the whole budget and
    # then every later phase would immediately fail with "budget exhausted".
    # Per-phase is safe here precisely because the phases never run concurrently,
    # so there's no N-way simultaneous overspend to guard against. Passing
    # budget_tracker=None makes each phase's ResilientLLMClient enforce against
    # its own metered client.
    budget_tracker = None

    engagement = Engagement(request=request, status=EngagementStatus.RUNNING)
    engagement.started_at = datetime.now(timezone.utc)
    scan_t0 = time.monotonic()

    target_url = request.target_url

    # ── Authenticated scan: run scripted login once, then attach the session ──
    if scope.auth and scope.auth.login_url:
        from naviprobe.dast.auth import perform_login
        scope.auth = await perform_login(scope.auth)
    if scope.auth and scope.auth.is_active:
        engagement.agent_log.append(
            "Authenticated scan: a captured session is attached to every request."
        )
        logger.info("Authenticated DAST: session attached to all requests")

    selected = agents or [phase[0] for phase in DAST_PHASES]

    # Load SAST intel if available
    intel_loader = IntelLoader(intel_path=sast_intel_path if sast_intel_path else None)

    # ── Intelligence Engine: analyze SAST intel and plan the attack ──
    engine = IntelligenceEngine(intel_loader.intel if intel_loader.has_intel else None)
    attack_plan = engine.plan(exploitation_level=scope.exploitation_level)

    if intel_loader.has_intel:
        logger.info(f"SAST intel loaded: {intel_loader.summary}")
        logger.info(f"Intelligence Engine plan:\n{attack_plan.summary}")
        _tracker.scan_started(target_url, selected)
        engagement.agent_log.append(f"SAST intel: {intel_loader.summary}")
        engagement.agent_log.append(f"Attack plan: {attack_plan.summary}")
        # Emit chain opportunities to the activity feed
        for chain in attack_plan.chains:
            engagement.agent_log.append(
                f"Chain detected: {chain.name} ({chain.confidence}% confidence)"
            )
        # The engine decides which agents run — override the default selection
        # unless the caller explicitly requested specific agents
        if agents is None:
            planned_agents = attack_plan.agents_to_run()
            logger.info(f"Engine selected agents: {planned_agents}")
            selected = planned_agents
    else:
        logger.info("No SAST intel — DAST will discover from scratch")
        _tracker.scan_started(target_url, selected)

    # Create shared DAST tools with scope enforcement
    phase_tools_list: list[DASTTools] = []

    # Create audit log
    audit = AuditLog(
        engagement_id=engagement.id,
        target=target_url,
        scope_config={
            "approved_hosts": scope.approved_hosts,
            "approved_ports": scope.approved_ports,
            "approved_protocols": scope.approved_protocols,
            "excluded_paths": scope.excluded_paths,
            "max_request_rate": scope.max_request_rate,
            "allow_destructive_writes": scope.allow_destructive_writes,
            "exploitation_level": scope.exploitation_level,
        },
    )
    audit.exploitation_level = scope.exploitation_level

    # Record the agent plan (which agents run and why) so the post-scan report
    # shows agent activation and skip reasons — even for agents that find nothing.
    for a in attack_plan.agents:
        will_run = a.agent in selected
        engagement.agent_log.append(
            f"Agent {a.agent}: {'RUN' if will_run else 'SKIP'} — {a.reason}"
        )

    try:
        recon_findings_text = "(recon not run)"
        exploit_evidence_text = "(no exploits yet)"

        for phase_name, system_prompt, task_template in DAST_PHASES:
            if phase_name not in selected:
                continue

            # Resolve application prompt based on exploitation level
            if system_prompt is None:
                system_prompt = get_application_prompt(scope.exploitation_level)

            logger.info(f"{'─' * 40}")
            logger.info(f"Starting DAST phase: {phase_name}")
            _tracker.agent_started(phase_name)

            # Build phase-specific intel context
            sast_context = intel_loader.for_agent(phase_name)

            # For the application agent, lead with the engine's PRIORITIZED attack
            # sequence (ranked by exploitability + chain potential) so it attacks
            # like a real adversary — surest/credential-yielding targets first —
            # instead of the raw intel order. Full per-endpoint detail follows.
            if phase_name == "application_agent" and attack_plan.steps:
                prioritized = engine.for_application_agent(attack_plan)
                sast_context = (
                    f"{prioritized}\n\n"
                    f"── FULL ENDPOINT DETAIL (payloads, params, notes) ──\n{sast_context}"
                )

            # For the chaining agent, inject the engine's pre-analyzed chains
            if phase_name == "chaining_agent" and attack_plan.chains:
                engine_chains = engine.for_chaining_agent(attack_plan)
                sast_context = f"{sast_context}\n\n── INTELLIGENCE ENGINE CHAIN ANALYSIS ──\n{engine_chains}"

            # Build task with target URL and rich context from previous phases
            task = task_template.format(
                target_url=target_url,
                sast_intel=sast_context,
                recon_findings=recon_findings_text,
                exploit_evidence=exploit_evidence_text,
            )

            # Allocate iteration budget per the engine's plan
            phase_max_iters = max_iterations
            budget_share = attack_plan.budget_for(phase_name)
            if budget_share > 0:
                # Scale iterations by budget share (min 5, max the configured cap)
                phase_max_iters = max(5, int(max_iterations * budget_share * len(selected)))
                phase_max_iters = min(phase_max_iters, max_iterations)

            # Fresh metered client per phase (shared budget across phases)
            metered_llm = MeteredLLMClient(llm, agent_name=phase_name, budget_tracker=budget_tracker)

            # Fresh tools per phase (same scope, isolated findings, shared audit)
            phase_tools = DASTTools(scope, audit=audit, agent_name=phase_name)
            phase_tools_list.append(phase_tools)

            try:
                result = await run_agent(
                    llm=metered_llm,
                    tools=phase_tools,
                    system_prompt=system_prompt,
                    task=task,
                    agent_name=phase_name,
                    tracker=_tracker,
                    retry_config=_retry_config,
                    max_iterations=phase_max_iters,
                    budget_tracker=budget_tracker,
                )
            except Exception as e:
                logger.error(f"DAST phase {phase_name} crashed: {e}", exc_info=True)
                _tracker.agent_completed(phase_name, 0)
                engagement.agent_log.append(f"[{phase_name}] CRASHED: {e}")
                continue

            if not result.completed:
                engagement.agent_log.append(f"[{result.agent_run_id}] INCOMPLETE: {result.error}")

            # Convert and collect findings
            for raw in result.findings:
                finding = raw_to_finding(raw, phase_name, engagement.id, FindingSource.DAST)
                engagement.findings.append(finding)
                engagement.agent_log.append(
                    f"[{result.agent_run_id}] Found: {finding.title} ({finding.severity.value})"
                )

            if result.usage:
                engagement.usage.add_agent(result.usage)

            _tracker.agent_completed(phase_name, len(result.findings))

            # Always record that the agent ran and its outcome — so an agent that
            # found nothing (recon typically) still shows in the post-scan report.
            engagement.agent_log.append(
                f"[{phase_name}] completed · {len(result.findings)} findings · "
                f"{result.usage.total_tokens if result.usage else 0} tokens"
                + ("" if result.completed else " · INCOMPLETE")
            )

            # Update context for next phase with rich exploit data
            if phase_name == "recon_agent":
                recon_findings_text = _format_recon_findings(engagement.findings)
            elif phase_name == "application_agent":
                exploit_evidence_text = _format_exploit_evidence(engagement.findings)

        # ── Adversarial DAST validation post-pass ──
        # Re-test each exploit's evidence with a confirmation-vs-control differential
        # before we trust it. Rejected findings are demoted (confidence < 0.1), not
        # dropped — consistent with the SAST validator.
        if validate and any(f.severity.value != "info" for f in engagement.findings):
            from naviprobe.dast.validation import validate_dast_findings
            logger.info("Running adversarial DAST validation")
            vsummary = await validate_dast_findings(
                llm, engagement.findings, scope,
                tracker=_tracker, retry_config=_retry_config, audit=audit,
                budget_tracker=budget_tracker,
            )
            if vsummary.usage:
                engagement.usage.add_agent(vsummary.usage)
            engagement.agent_log.append(f"DAST validation: {vsummary.summary_line}")
            for line in vsummary.lines:
                engagement.agent_log.append(f"  validation · {line}")
            if vsummary.error:
                engagement.agent_log.append(
                    f"DAST validation error (findings kept unvalidated): {vsummary.error}"
                )

        # Correlation tally — visible even for standalone DAST runs.
        confirmed = sum(1 for f in engagement.findings if f.correlation_status == CorrelationStatus.CONFIRMED)
        dast_only = sum(1 for f in engagement.findings if f.correlation_status == CorrelationStatus.DAST_ONLY)
        corr_line = f"Correlation: {confirmed} confirmed (SAST↔DAST), {dast_only} DAST-only"
        if not sast_intel_path:
            corr_line += " — no SAST intel loaded; run the full pipeline or pass --sast-intel to correlate"
        engagement.agent_log.append(corr_line)

        engagement.status = EngagementStatus.COMPLETED
        engagement.completed_at = datetime.now(timezone.utc)
        scan_secs = time.monotonic() - scan_t0
        engagement.usage.total_duration_secs = scan_secs

        # Persist to database
        if db_pool is not None:
            try:
                from naviprobe.db.repository import (
                    EngagementRepository, FindingsRepository, LedgerRepository,
                )
                cid = request.customer_id
                await EngagementRepository(db_pool).save(engagement)
                await FindingsRepository(db_pool).save_many(engagement.findings, customer_id=cid)
                _ledger = LedgerRepository(db_pool)
                await _ledger.start(engagement.id, customer_id=cid)
                _tested = sorted({f.endpoint for f in engagement.findings if f.endpoint})
                await _ledger.mark_endpoints_tested(engagement.id, _tested, customer_id=cid)
                await _ledger.finish(engagement.id, status="completed", customer_id=cid)
            except Exception as e:
                logger.error(f"DB persistence failed: {e}", exc_info=True)

        # Aggregate scope stats from all phases
        total_allowed = sum(pt.executor.stats["allowed"] for pt in phase_tools_list)
        total_blocked = sum(pt.executor.stats["blocked"] for pt in phase_tools_list)
        engagement.agent_log.append(
            f"Scope: {total_allowed} requests allowed, {total_blocked} blocked"
        )

        logger.info(
            f"{'═' * 60}\n"
            f"DAST SCAN COMPLETE\n"
            f"  findings: {len(engagement.findings)}\n"
            f"  tokens:   {engagement.usage.total_tokens:,}\n"
            f"  cost:     ${engagement.usage.estimated_cost_usd:.4f}\n"
            f"  duration: {scan_secs:.1f}s\n"
            f"  scope:    {total_allowed} allowed / {total_blocked} blocked\n"
            f"{'═' * 60}"
        )

        # Complete and save audit log
        audit.complete(
            total_findings=len(engagement.findings),
            total_tokens=engagement.usage.total_tokens,
            cost_usd=engagement.usage.estimated_cost_usd,
        )
        if audit_path:
            audit.write_json(audit_path + ".json")
            audit.write_report(audit_path + ".md")

        _tracker.scan_completed(len(engagement.findings), scan_secs)

    except Exception as e:
        logger.error(f"DAST scan failed: {e}", exc_info=True)
        engagement.status = EngagementStatus.FAILED
        engagement.error = str(e)
        engagement.completed_at = datetime.now(timezone.utc)
        _tracker.scan_failed(str(e))

    return engagement
