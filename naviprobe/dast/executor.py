"""DAST ToolExecutor — scope-enforced tool dispatch.

Every DAST tool call passes through ToolExecutor. For tools that
make outbound requests (HttpRequest, RunScanner), the executor
validates the target URL against the TargetScope BEFORE allowing
the call. Non-HTTP tools (RecordFinding, ReadResponse) pass through
without scope checks.

This is the single enforcement point. If it's wrong, the scanner
escapes its sandbox. Built conservatively:
  - Default deny: if the scope check can't determine safety, block.
  - Every request logged: allowed and blocked, with reasons.
  - No bypass: tools can't reach the network without going through this.

Usage:
    scope = TargetScope(approved_hosts=["juice-shop"], approved_ports=[3001])
    executor = ToolExecutor(scope)

    # This passes — host and port are approved
    result = await executor.execute("http_request", {
        "url": "http://juice-shop:3001/api/search?q=test",
        "method": "GET"
    })

    # This blocks — host not approved
    result = await executor.execute("http_request", {
        "url": "http://production.internal:8080/api/users",
        "method": "GET"
    })
    # result.success == False, result.error == "Scope violation: ..."
"""

from __future__ import annotations

import logging
from typing import Any, Awaitable, Callable

from naviprobe.dast.scope import ScopeValidator, ScopeVerdict
from naviprobe.shared.contracts import TargetScope
from naviprobe.shared.tool_types import ToolResult

logger = logging.getLogger(__name__)

NETWORK_TOOLS = {"http_request", "run_scanner"}
LOCAL_TOOLS = {"record_finding", "read_response", "analyze_response", "load_sast_intel"}


class ToolExecutor:
    """Scope-enforced DAST tool dispatcher.

    Sits between the DAST agent and the actual tool implementations.
    For network tools, validates the target against TargetScope before
    allowing execution. For local tools, passes through directly.
    """

    def __init__(self, scope: TargetScope) -> None:
        self.scope = scope
        self.validator = ScopeValidator(scope)
        self._tools: dict[str, Callable[..., Awaitable[ToolResult]]] = {}

    def register(self, name: str, handler: Callable[..., Awaitable[ToolResult]]) -> None:
        """Register a tool handler."""
        self._tools[name] = handler

    async def execute(self, tool_name: str, params: dict[str, Any]) -> ToolResult:
        """Execute a tool with scope enforcement.

        For network tools: validates URL/target against scope first.
        For local tools: passes through directly.
        For unknown tools: returns an error.
        """
        if tool_name not in self._tools:
            return ToolResult(
                tool=tool_name,
                success=False,
                error=f"Unknown tool: {tool_name}. Available: {list(self._tools.keys())}",
            )

        # ── Scope check for network tools ──
        if tool_name in NETWORK_TOOLS:
            verdict = self._check_scope(tool_name, params)
            if not verdict.allowed:
                logger.warning(
                    f"SCOPE BLOCKED tool={tool_name}: {verdict.reason}"
                )
                return ToolResult(
                    tool=tool_name,
                    success=False,
                    error=f"Scope violation: {verdict.reason}",
                )

        # ── Execute the tool ──
        try:
            result = await self._tools[tool_name](params)
            return result
        except Exception as e:
            logger.error(f"Tool {tool_name} crashed: {e}", exc_info=True)
            return ToolResult(
                tool=tool_name,
                success=False,
                error=f"Tool execution error: {e}",
            )

    def _check_scope(self, tool_name: str, params: dict[str, Any]) -> ScopeVerdict:
        """Run scope validation for a network tool call."""
        if tool_name == "http_request":
            url = str(params.get("url", ""))
            method = str(params.get("method", "GET"))
            if not url:
                return ScopeVerdict(allowed=False, reason="No URL provided", check="url")
            return self.validator.check(url, method)

        elif tool_name == "run_scanner":
            target = str(params.get("target", ""))
            if not target:
                return ScopeVerdict(allowed=False, reason="No target provided", check="target")
            # For scanners, check the target host
            # Target might be "juice-shop:3001" or "http://juice-shop:3001"
            if "://" not in target:
                target = f"http://{target}"
            return self.validator.check(target, "GET")

        # Unknown network tool — block by default
        return ScopeVerdict(
            allowed=False,
            reason=f"No scope check defined for network tool: {tool_name}",
            check="unknown",
        )

    @property
    def stats(self) -> dict[str, Any]:
        """Scope enforcement statistics."""
        return {
            **self.validator.stats,
            "registered_tools": list(self._tools.keys()),
        }
