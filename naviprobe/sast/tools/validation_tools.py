"""Tool set for the adversarial SAST validator agent.

The validator re-examines findings produced by the detection agents. It reuses
the read-only inspection tools (read_source_file, search_code_pattern,
trace_data_flow) from SASTTools so it can verify each claim from source, and
adds a single write tool — record_validation — that records a verdict per
finding.

It deliberately does NOT expose record_finding or the dependency/manifest tools:
the validator's job is to judge existing findings, not to create new ones.
"""

from __future__ import annotations

from typing import Any

from naviprobe.sast.tools.code_tools import SASTTools
from naviprobe.sast.workspace import ScanWorkspace
from naviprobe.shared.tool_types import ToolDef, ToolResult
from naviprobe.shared.validation import record_verdict

_INSPECTION_TOOLS = ("read_source_file", "search_code_pattern", "trace_data_flow")


class SASTValidatorTools:
    """ToolSet for the SAST validator. Implements the runner's ToolSet protocol.

    findings_buffer holds the recorded *verdicts* (as dicts). The orchestrator
    maps these onto the real findings after the agent finishes.
    """

    def __init__(self, workspace: ScanWorkspace, finding_ids: list[str], repo_map=None) -> None:
        self._inspect = SASTTools(workspace, repo_map=repo_map)
        self._verdicts: list[dict[str, Any]] = []
        # The set of ids the validator is allowed to record verdicts for.
        self._valid_ids = set(finding_ids)
        self._seen_ids: set[str] = set()

    @property
    def findings_buffer(self) -> list[dict[str, Any]]:
        """Recorded verdicts (the runner reads this to collect results)."""
        return self._verdicts

    def definitions(self) -> list[ToolDef]:
        defs = [d for d in self._inspect.definitions() if d.name in _INSPECTION_TOOLS]
        defs.append(
            ToolDef(
                name="record_validation",
                description=(
                    "Record your adversarial verdict on ONE finding. Call this exactly "
                    "once per finding id you were given, after you've verified it against "
                    "the source."
                ),
                parameters={
                    "finding_id": "The id of the finding being validated (copy exactly)",
                    "status": "validated, rejected, needs_runtime_proof, or inconclusive",
                    "confidence_delta": "Confidence adjustment from -1.0 to 1.0",
                    "rationale": "One or two sentences: why this verdict",
                    "evidence": "The specific code you relied on",
                },
            )
        )
        return defs

    async def execute(self, tool_name: str, params: dict[str, Any]) -> ToolResult:
        if tool_name == "record_validation":
            return self._record_validation(params)
        if tool_name in _INSPECTION_TOOLS:
            return await self._inspect.execute(tool_name, params)
        return ToolResult(
            tool=tool_name,
            success=False,
            error=(
                f"Tool '{tool_name}' is not available to the validator. "
                f"Available: {', '.join([*_INSPECTION_TOOLS, 'record_validation'])}"
            ),
        )

    def _record_validation(self, params: dict[str, Any]) -> ToolResult:
        return record_verdict(params, self._verdicts, self._seen_ids, self._valid_ids)
