"""Activity tracker — customer-facing event stream.

This is separate from Python logging. Logging goes to the debug file.
Activity events go to the CLI for real-time display.

The orchestrator and agent runner emit activity events. The CLI
subscribes and renders them as a live progress display.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Callable

logger = logging.getLogger(__name__)


class ActivityType(str, Enum):
    # Scan lifecycle
    SCAN_STARTED = "scan_started"
    SCAN_COMPLETED = "scan_completed"
    SCAN_FAILED = "scan_failed"

    # Agent lifecycle
    AGENT_STARTED = "agent_started"
    AGENT_THINKING = "agent_thinking"
    AGENT_COMPLETED = "agent_completed"

    # Tool calls
    TOOL_CALLED = "tool_called"
    TOOL_RESULT = "tool_result"

    # Findings
    FINDING_RECORDED = "finding_recorded"

    # Validation (adversarial validator)
    VALIDATION_RECORDED = "validation_recorded"

    # LLM
    LLM_CALL_START = "llm_call_start"
    LLM_CALL_DONE = "llm_call_done"


@dataclass
class Activity:
    """A single activity event."""
    type: ActivityType
    agent: str = ""
    agent_run_id: str = ""
    message: str = ""
    data: dict[str, Any] = field(default_factory=dict)
    timestamp: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


# Type for activity listeners
ActivityListener = Callable[[Activity], None]


class ActivityTracker:
    """Tracks and broadcasts activity events.

    Usage:
        tracker = ActivityTracker()
        tracker.on_activity(my_callback)   # CLI subscribes
        tracker.emit(Activity(...))        # agents/orchestrator emit
    """

    def __init__(self) -> None:
        self._listeners: list[ActivityListener] = []
        self.history: list[Activity] = []

    def on_activity(self, listener: ActivityListener) -> None:
        """Subscribe to activity events."""
        self._listeners.append(listener)

    def emit(self, activity: Activity) -> None:
        """Emit an activity event to all listeners."""
        self.history.append(activity)
        for listener in self._listeners:
            try:
                listener(activity)
            except Exception as e:
                # Never let a listener crash the scan, but do log it
                logger.warning(f"Activity listener raised {type(e).__name__}: {e}")

    # ── Convenience emitters ──

    def scan_started(self, repo_path: str, agents: list[str]) -> None:
        self.emit(Activity(
            type=ActivityType.SCAN_STARTED,
            message=f"Scanning {repo_path}",
            data={"repo_path": repo_path, "agents": agents},
        ))

    def scan_completed(self, finding_count: int, duration_secs: float) -> None:
        self.emit(Activity(
            type=ActivityType.SCAN_COMPLETED,
            message=f"Scan complete: {finding_count} findings in {duration_secs:.1f}s",
            data={"finding_count": finding_count, "duration_secs": duration_secs},
        ))

    def scan_failed(self, error: str) -> None:
        self.emit(Activity(
            type=ActivityType.SCAN_FAILED,
            message=f"Scan failed: {error}",
            data={"error": error},
        ))

    def agent_started(self, agent: str, run_id: str = "") -> None:
        self.emit(Activity(
            type=ActivityType.AGENT_STARTED,
            agent=agent, agent_run_id=run_id,
            message=f"Agent started: {run_id or agent}",
        ))

    def agent_thinking(self, agent: str, thought: str, iteration: int, run_id: str = "") -> None:
        self.emit(Activity(
            type=ActivityType.AGENT_THINKING,
            agent=agent, agent_run_id=run_id,
            message=thought,
            data={"iteration": iteration},
        ))

    def agent_completed(self, agent: str, finding_count: int, run_id: str = "") -> None:
        self.emit(Activity(
            type=ActivityType.AGENT_COMPLETED,
            agent=agent, agent_run_id=run_id,
            message=f"Agent completed: {finding_count} findings",
            data={"finding_count": finding_count},
        ))

    def tool_called(self, agent: str, tool: str, params: dict[str, Any], run_id: str = "") -> None:
        summary = {}
        for k, v in params.items():
            v_str = str(v) if not isinstance(v, str) else v
            summary[k] = v_str[:80] + "..." if len(v_str) > 80 else v_str
        self.emit(Activity(
            type=ActivityType.TOOL_CALLED,
            agent=agent, agent_run_id=run_id,
            message=f"→ {tool}({', '.join(f'{k}={v!r}' for k, v in summary.items())})",
            data={"tool": tool, "params": summary},
        ))

    def tool_result(self, agent: str, tool: str, success: bool, summary: str, run_id: str = "") -> None:
        status = "✓" if success else "✗"
        self.emit(Activity(
            type=ActivityType.TOOL_RESULT,
            agent=agent, agent_run_id=run_id,
            message=f"  {status} {summary}",
            data={"tool": tool, "success": success},
        ))

    def finding_recorded(self, agent: str, title: str, severity: str, run_id: str = "") -> None:
        self.emit(Activity(
            type=ActivityType.FINDING_RECORDED,
            agent=agent, agent_run_id=run_id,
            message=f"🔴 Found: {title} [{severity.upper()}]",
            data={"title": title, "severity": severity},
        ))

    def validation_recorded(
        self, agent: str, finding_id: str, status: str, title: str = "", run_id: str = ""
    ) -> None:
        icon = {"validated": "✅", "rejected": "🚫", "needs_runtime_proof": "🔎"}.get(status, "•")
        label = title or finding_id
        self.emit(Activity(
            type=ActivityType.VALIDATION_RECORDED,
            agent=agent, agent_run_id=run_id,
            message=f"{icon} Validated: {label} → {status}",
            data={"finding_id": finding_id, "status": status, "title": title},
        ))

    def llm_call_start(self, agent: str, run_id: str = "") -> None:
        self.emit(Activity(
            type=ActivityType.LLM_CALL_START,
            agent=agent, agent_run_id=run_id,
            message="Thinking...",
        ))

    def llm_call_done(self, agent: str, input_tokens: int, output_tokens: int, latency_ms: int, run_id: str = "") -> None:
        self.emit(Activity(
            type=ActivityType.LLM_CALL_DONE,
            agent=agent, agent_run_id=run_id,
            message=f"  tokens: {input_tokens} in / {output_tokens} out ({latency_ms}ms)",
            data={"input_tokens": input_tokens, "output_tokens": output_tokens, "latency_ms": latency_ms},
        ))
