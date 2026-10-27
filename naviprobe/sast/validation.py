"""Adversarial SAST validation pass.

Runs the SAST validator agent over the findings produced by the detection
agents, then applies each verdict back onto the corresponding Finding:
  - stamps Finding.validation with the ValidationVerdict
  - adjusts Finding.confidence by the verdict's confidence_delta (clamped to [0,1])

This runs as a post-pass in the SAST orchestrator, after detection and before
intel export. Rejected findings are kept on the engagement (so the dashboard can
show what was pruned and why) but are excluded from the SAST->DAST intel export
so DAST doesn't waste budget on phantom sinks.
"""

from __future__ import annotations

import logging

from naviprobe.llm import LLMClient
from naviprobe.llm.metered import MeteredLLMClient
from naviprobe.llm.resilient import RetryConfig
from naviprobe.sast.agents.prompts import SAST_VALIDATOR_PROMPT
from naviprobe.sast.tools.validation_tools import SASTValidatorTools
from naviprobe.sast.workspace import ScanWorkspace
from naviprobe.shared.activity import ActivityTracker
from naviprobe.shared.constants import (
    DEFAULT_VALIDATOR_MAX_ITERATIONS,
    AgentName,
)
from naviprobe.shared.contracts import Finding
from naviprobe.shared.runner import run_agent
from naviprobe.shared.validation import (
    REJECTED_CONFIDENCE_CAP,  # re-exported for back-compat
    ValidationSummary,
    apply_verdicts,
)

logger = logging.getLogger(__name__)

VALIDATOR_AGENT_NAME = AgentName.VALIDATOR

__all__ = [
    "REJECTED_CONFIDENCE_CAP",
    "ValidationSummary",
    "validate_sast_findings",
    "findings_for_intel",
]


def _format_findings_for_validation(findings: list[Finding], max_snippet: int = 600) -> str:
    """Render findings into a compact, verifiable list for the validator prompt."""
    lines: list[str] = []
    for i, f in enumerate(findings, 1):
        sink = f.sink_info
        tainted = ", ".join(sink.tainted_params) if sink and sink.tainted_params else "(none stated)"
        sink_type = sink.sink_type if sink else "(none stated)"
        lines.append(f"FINDING {i}")
        lines.append(f"  finding_id: {f.id}")
        lines.append(f"  title: {f.title}")
        lines.append(f"  severity: {f.severity.value}   stated_confidence: {f.confidence:.2f}")
        lines.append(f"  file: {f.file_path}   line: {f.line_number}")
        lines.append(f"  sink_type: {sink_type}   tainted_params: {tainted}")
        if f.endpoint:
            lines.append(f"  endpoint: {f.endpoint}")
        if f.code_snippet:
            snippet = f.code_snippet[:max_snippet].replace("\n", "\n    ")
            lines.append(f"  code_snippet:\n    {snippet}")
        if f.reasoning:
            lines.append(f"  detector_reasoning: {f.reasoning[:400]}")
        lines.append("")
    return "\n".join(lines)


async def validate_sast_findings(
    llm: LLMClient,
    findings: list[Finding],
    workspace: ScanWorkspace,
    tracker: ActivityTracker | None = None,
    retry_config: RetryConfig | None = None,
    repo_map=None,
    max_iterations: int = DEFAULT_VALIDATOR_MAX_ITERATIONS,
    budget_tracker=None,
) -> ValidationSummary:
    """Run the adversarial validator over `findings`, mutating them in place.

    Returns a ValidationSummary. Findings that the validator never reached keep
    validation=None and are counted as `unvalidated`.
    """
    summary = ValidationSummary(total=len(findings))
    if not findings:
        return summary

    _tracker = tracker or ActivityTracker()
    finding_ids = [f.id for f in findings]

    metered = MeteredLLMClient(llm, agent_name=VALIDATOR_AGENT_NAME, budget_tracker=budget_tracker)
    tools = SASTValidatorTools(workspace, finding_ids=finding_ids, repo_map=repo_map)

    task = (
        "Adversarially validate the SAST findings below. For EACH finding, re-open "
        "the referenced file, verify whether tainted input truly reaches the sink, "
        "and call record_validation with your verdict. Assume each is a false "
        "positive until you cannot break it.\n\n"
        f"{_format_findings_for_validation(findings)}"
    )

    # Give the agent enough iterations to inspect + judge each finding.
    iters = min(max_iterations, 8 + 5 * len(findings))

    _tracker.agent_started(VALIDATOR_AGENT_NAME)
    try:
        result = await run_agent(
            llm=metered,
            tools=tools,
            system_prompt=SAST_VALIDATOR_PROMPT,
            task=task,
            agent_name=VALIDATOR_AGENT_NAME,
            tracker=_tracker,
            retry_config=retry_config or RetryConfig(),
            max_iterations=iters,
            budget_tracker=budget_tracker,
        )
    except Exception as e:  # never let validation crash the scan
        logger.error(f"SAST validation crashed: {e}", exc_info=True)
        summary.error = str(e)
        summary.unvalidated = len(findings)
        _tracker.agent_completed(VALIDATOR_AGENT_NAME, 0)
        return summary

    summary.usage = result.usage
    apply_verdicts(findings, result.findings, VALIDATOR_AGENT_NAME, summary, logger=logger)

    _tracker.agent_completed(VALIDATOR_AGENT_NAME, summary.validated)
    logger.info(f"SAST validation complete: {summary.summary_line}")
    return summary


def findings_for_intel(findings: list[Finding]) -> list[Finding]:
    """Findings handed to DAST.

    Policy: nothing is dropped. Rejected findings are kept but demoted (confidence
    capped below 0.1 in the validation pass and sorted last / flagged in the intel
    export), so DAST can still confirm-or-deny them and a false rejection never
    silently hides a real vulnerability.
    """
    return list(findings)
