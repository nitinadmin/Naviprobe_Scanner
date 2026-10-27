"""Adversarial DAST validation pass.

Runs the DAST validator agent over the exploit findings produced by the kill
chain, then applies each verdict back onto the corresponding Finding:
  - stamps Finding.validation with the ValidationVerdict
  - adjusts Finding.confidence by the verdict's confidence_delta (clamped to [0,1])

Runs as a post-pass in the DAST orchestrator, after the application/chaining
phases. Consistent with SAST: rejected findings are demoted (confidence capped
below 0.1), not deleted — so a false rejection never silently hides a real
exploit, and the finding stays visible for review.

Recon/info findings are skipped; only actual exploit claims are re-tested.
"""

from __future__ import annotations

import logging

from naviprobe.dast.agents.prompts import DAST_VALIDATOR_PROMPT
from naviprobe.dast.tools.validation_tools import DASTValidatorTools
from naviprobe.llm import LLMClient
from naviprobe.llm.metered import MeteredLLMClient
from naviprobe.llm.resilient import RetryConfig
from naviprobe.shared.activity import ActivityTracker
from naviprobe.shared.audit import AuditLog
from naviprobe.shared.constants import DEFAULT_VALIDATOR_MAX_ITERATIONS
from naviprobe.shared.contracts import Finding, TargetScope
from naviprobe.shared.runner import run_agent
from naviprobe.shared.validation import ValidationSummary, apply_verdicts

logger = logging.getLogger(__name__)

VALIDATOR_AGENT_NAME = "dast_validator"


def _is_exploit(f: Finding) -> bool:
    """Only real exploit findings get re-tested — skip recon/info endpoints."""
    return f.severity.value != "info"


def _format_findings_for_validation(findings: list[Finding], max_body: int = 500) -> str:
    """Render exploit findings into a re-testable list for the validator prompt."""
    lines: list[str] = []
    for i, f in enumerate(findings, 1):
        lines.append(f"FINDING {i}")
        lines.append(f"  finding_id: {f.id}")
        lines.append(f"  title: {f.title}")
        lines.append(f"  severity: {f.severity.value}   stated_confidence: {f.confidence:.2f}")
        lines.append(f"  endpoint: {f.endpoint}   method: {f.method or 'GET'}")
        if f.correlation_status and f.correlation_status.value == "confirmed":
            lines.append(f"  correlates_with_sast: {f.correlated_finding_id}")
        if f.curl_command:
            lines.append(f"  reproduce_with: {f.curl_command[:400]}")
        if f.evidence:
            lines.append(f"  claimed_evidence: {f.evidence[:400]}")
        if f.code_snippet:
            lines.append(f"  response_excerpt: {f.code_snippet[:max_body]}")
        lines.append("")
    return "\n".join(lines)


async def validate_dast_findings(
    llm: LLMClient,
    findings: list[Finding],
    scope: TargetScope,
    tracker: ActivityTracker | None = None,
    retry_config: RetryConfig | None = None,
    audit: AuditLog | None = None,
    max_iterations: int = DEFAULT_VALIDATOR_MAX_ITERATIONS,
    budget_tracker=None,
) -> ValidationSummary:
    """Run the adversarial DAST validator over exploit findings, mutating them.

    Returns a ValidationSummary. Info/recon findings are never validated and are
    left as unvalidated. Findings the validator never reaches keep validation=None.
    """
    exploits = [f for f in findings if _is_exploit(f)]
    summary = ValidationSummary(total=len(exploits))
    if not exploits:
        return summary

    _tracker = tracker or ActivityTracker()
    finding_ids = [f.id for f in exploits]

    metered = MeteredLLMClient(llm, agent_name=VALIDATOR_AGENT_NAME, budget_tracker=budget_tracker)
    tools = DASTValidatorTools(scope, finding_ids=finding_ids, audit=audit, agent_name=VALIDATOR_AGENT_NAME)

    task = (
        "Adversarially validate the DAST exploit findings below. For EACH finding, "
        "re-send the attack (confirmation) AND a matched benign request (control) with "
        "http_request, compare the two responses, and call record_validation with your "
        "verdict. Assume the evidence is a false positive until the differential proves "
        "otherwise.\n\n"
        f"{_format_findings_for_validation(exploits)}"
    )

    iters = min(max_iterations, 10 + 6 * len(exploits))

    _tracker.agent_started(VALIDATOR_AGENT_NAME)
    try:
        result = await run_agent(
            llm=metered,
            tools=tools,
            system_prompt=DAST_VALIDATOR_PROMPT,
            task=task,
            agent_name=VALIDATOR_AGENT_NAME,
            tracker=_tracker,
            retry_config=retry_config or RetryConfig(),
            max_iterations=iters,
            budget_tracker=budget_tracker,
        )
    except Exception as e:  # never let validation crash the scan
        logger.error(f"DAST validation crashed: {e}", exc_info=True)
        summary.error = str(e)
        summary.unvalidated = len(exploits)
        _tracker.agent_completed(VALIDATOR_AGENT_NAME, 0)
        return summary

    summary.usage = result.usage
    apply_verdicts(exploits, result.findings, VALIDATOR_AGENT_NAME, summary, logger=logger)

    _tracker.agent_completed(VALIDATOR_AGENT_NAME, summary.validated)
    logger.info(f"DAST validation complete: {summary.summary_line}")
    return summary
