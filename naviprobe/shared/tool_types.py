"""Shared tool types for SAST and DAST agents.

Single source of truth — both modules import from here.
No more duplicate ToolDef/ToolResult definitions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, runtime_checkable


@dataclass
class ToolDef:
    """Tool definition shown to the LLM in the system prompt."""
    name: str
    description: str
    parameters: dict[str, str]  # param_name → description


@dataclass
class ToolResult:
    """Standardized result from any tool call."""
    tool: str
    success: bool
    data: Any = None
    error: str = ""


@dataclass
class AgentResult:
    """What an agent returns: findings + metered usage."""
    findings: list[dict[str, Any]] = field(default_factory=list)
    usage: Any = None          # AgentUsage, kept as Any to avoid circular import
    error: str = ""
    completed: bool = True
    agent_run_id: str = ""     # unique ID per agent run (e.g. injection_tracer-a3f2)


@runtime_checkable
class ToolSet(Protocol):
    """Interface that both SASTTools and DASTTools implement.

    The runner uses this protocol — it doesn't import SAST or DAST directly.
    """

    @property
    def findings_buffer(self) -> list[dict[str, Any]]:
        """All findings recorded so far."""
        ...

    def definitions(self) -> list[ToolDef]:
        """Tool definitions for the LLM system prompt."""
        ...

    async def execute(self, tool_name: str, params: dict[str, Any]) -> ToolResult:
        """Execute a tool and return the result."""
        ...
