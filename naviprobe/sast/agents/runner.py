"""SAST agent runner — delegates to the shared generic runner."""

from naviprobe.shared.runner import DEFAULT_MAX_ITERATIONS, run_agent
from naviprobe.shared.tool_types import AgentResult

__all__ = ["run_agent", "AgentResult", "DEFAULT_MAX_ITERATIONS"]
