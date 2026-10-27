"""Tool set for the adversarial DAST validator agent.

The validator re-tests findings produced by the DAST kill chain. It reuses the
scope-checked network tools from DASTTools (http_request goes through the same
ToolExecutor / ScopeValidator, and is audit-logged), plus analyze_response, and
adds a single write tool — record_validation — that records a verdict per
finding. It does NOT expose record_finding or run_scanner: the validator judges
existing findings, it does not create new ones or launch scanners.
"""

from __future__ import annotations

from typing import Any

from naviprobe.dast.tools.dast_tools import DASTTools
from naviprobe.shared.audit import AuditLog
from naviprobe.shared.contracts import TargetScope
from naviprobe.shared.tool_types import ToolDef, ToolResult
from naviprobe.shared.validation import record_verdict

_NETWORK_TOOLS = ("http_request", "analyze_response")


class DASTValidatorTools:
    """ToolSet for the DAST validator. Implements the runner's ToolSet protocol.

    findings_buffer holds the recorded *verdicts* (as dicts); the orchestrator
    maps these onto the real findings after the agent finishes.
    """

    def __init__(
        self,
        scope: TargetScope,
        finding_ids: list[str],
        audit: AuditLog | None = None,
        agent_name: str = "dast_validator",
    ) -> None:
        # Compose DASTTools so http_request/analyze_response stay scope-checked
        # and audit-logged through the exact same enforcement path.
        self._net = DASTTools(scope, audit=audit, agent_name=agent_name)
        self._verdicts: list[dict[str, Any]] = []
        self._valid_ids = set(finding_ids)
        self._seen_ids: set[str] = set()

    @property
    def executor(self):
        """Expose the underlying executor so the orchestrator can read scope stats."""
        return self._net.executor

    @property
    def findings_buffer(self) -> list[dict[str, Any]]:
        return self._verdicts

    def definitions(self) -> list[ToolDef]:
        defs = [d for d in self._net.definitions() if d.name in _NETWORK_TOOLS]
        defs.append(
            ToolDef(
                name="record_validation",
                description=(
                    "Record your adversarial verdict on ONE finding, after you've re-tested "
                    "it with a confirmation request and a benign control request."
                ),
                parameters={
                    "finding_id": "The id of the finding being validated (copy exactly)",
                    "status": "validated, rejected, needs_runtime_proof, or inconclusive",
                    "confidence_delta": "Confidence adjustment from -1.0 to 1.0",
                    "rationale": "One or two sentences: the differential you observed",
                    "evidence": "The concrete difference between confirmation and control",
                },
            )
        )
        return defs

    async def execute(self, tool_name: str, params: dict[str, Any]) -> ToolResult:
        if tool_name == "record_validation":
            return self._record_validation(params)
        if tool_name in _NETWORK_TOOLS:
            return await self._net.execute(tool_name, params)
        return ToolResult(
            tool=tool_name,
            success=False,
            error=(
                f"Tool '{tool_name}' is not available to the validator. "
                f"Available: {', '.join([*_NETWORK_TOOLS, 'record_validation'])}"
            ),
        )

    def _record_validation(self, params: dict[str, Any]) -> ToolResult:
        return record_verdict(params, self._verdicts, self._seen_ids, self._valid_ids)
