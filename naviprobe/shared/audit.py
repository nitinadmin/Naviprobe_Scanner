"""Audit logger — complete evidence trail for customer review.

Records every action the DAST scanner takes:
  - Every HTTP request and response (URL, method, headers, body, status, timing)
  - Every scope decision (allowed/blocked with reason)
  - Every finding with full exploit evidence
  - Every agent action and reasoning
  - Timestamps on everything

Outputs:
  - JSON audit log (machine-readable, for compliance systems)
  - Markdown report (human-readable, for security teams)

Usage:
    audit = AuditLog(engagement_id="eng-001", target="http://localhost:3001")
    audit.log_request(method="GET", url="...", status=200, ...)
    audit.log_scope_decision(url="...", allowed=True, ...)
    audit.log_finding(title="SQLi", ...)
    audit.write_json("audit.json")
    audit.write_report("audit.md")
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from naviprobe.shared.io import write_json_file, write_text_file

logger = logging.getLogger(__name__)


@dataclass
class RequestEntry:
    """A single HTTP request/response pair."""
    timestamp: str
    agent: str
    method: str
    url: str
    request_headers: dict[str, str] = field(default_factory=dict)
    request_body: str = ""
    response_status: int = 0
    response_headers: dict[str, str] = field(default_factory=dict)
    response_body: str = ""
    timing_ms: int = 0
    error: str = ""
    scope_allowed: bool = True


@dataclass
class ScopeEntry:
    """A scope enforcement decision."""
    timestamp: str
    url: str
    method: str
    allowed: bool
    check: str = ""
    reason: str = ""
    agent: str = ""


@dataclass
class FindingEntry:
    """A recorded finding with evidence."""
    timestamp: str
    agent: str
    title: str
    severity: str
    endpoint: str = ""
    payload: str = ""
    evidence: str = ""
    curl_command: str = ""
    reproduction_steps: str = ""
    request_url: str = ""
    response_status: int = 0
    response_body: str = ""
    correlation_status: str = ""
    sast_finding_id: str = ""


@dataclass
class AgentEntry:
    """An agent thinking/action step."""
    timestamp: str
    agent: str
    step: int
    thought: str = ""
    action: str = ""
    tool_result: str = ""


class AuditLog:
    """Complete audit trail for a DAST scan."""

    def __init__(self, engagement_id: str = "", target: str = "", scope_config: dict | None = None) -> None:
        self.engagement_id = engagement_id
        self.target = target
        self.scope_config = scope_config or {}
        self.started_at = datetime.now(timezone.utc).isoformat()
        self.completed_at = ""
        self.exploitation_level = 0

        self.requests: list[RequestEntry] = []
        self.scope_decisions: list[ScopeEntry] = []
        self.findings: list[FindingEntry] = []
        self.agent_actions: list[AgentEntry] = []
        self.summary: dict[str, Any] = {}

    def _now(self) -> str:
        return datetime.now(timezone.utc).isoformat()

    def log_request(
        self,
        agent: str,
        method: str,
        url: str,
        request_headers: dict | None = None,
        request_body: str = "",
        response_status: int = 0,
        response_headers: dict | None = None,
        response_body: str = "",
        timing_ms: int = 0,
        error: str = "",
        scope_allowed: bool = True,
    ) -> None:
        """Log an HTTP request/response pair."""
        self.requests.append(RequestEntry(
            timestamp=self._now(),
            agent=agent,
            method=method,
            url=url,
            request_headers=request_headers or {},
            request_body=request_body[:2000],
            response_status=response_status,
            response_headers=response_headers or {},
            response_body=response_body[:2000],
            timing_ms=timing_ms,
            error=error,
            scope_allowed=scope_allowed,
        ))

    def log_scope_decision(
        self, url: str, method: str, allowed: bool, check: str = "", reason: str = "", agent: str = "",
    ) -> None:
        """Log a scope enforcement decision."""
        self.scope_decisions.append(ScopeEntry(
            timestamp=self._now(), url=url, method=method,
            allowed=allowed, check=check, reason=reason, agent=agent,
        ))

    def log_finding(
        self,
        agent: str,
        title: str,
        severity: str,
        **kwargs: Any,
    ) -> None:
        """Log a recorded finding with evidence."""
        self.findings.append(FindingEntry(
            timestamp=self._now(),
            agent=agent,
            title=title,
            severity=severity,
            endpoint=str(kwargs.get("endpoint", "")),
            payload=str(kwargs.get("payload", "")),
            evidence=str(kwargs.get("evidence", "")),
            curl_command=str(kwargs.get("curl_command", "")),
            reproduction_steps=str(kwargs.get("reproduction_steps", "")),
            request_url=str(kwargs.get("request_url", "")),
            response_status=int(kwargs.get("response_status", 0)) if kwargs.get("response_status") else 0,
            response_body=str(kwargs.get("response_body", ""))[:2000],
            correlation_status=str(kwargs.get("correlation_status", "")),
            sast_finding_id=str(kwargs.get("sast_finding_id", "")),
        ))

    def log_agent_action(
        self, agent: str, step: int, thought: str = "", action: str = "", tool_result: str = "",
    ) -> None:
        """Log an agent's thinking/action step."""
        self.agent_actions.append(AgentEntry(
            timestamp=self._now(), agent=agent, step=step,
            thought=thought[:500], action=action, tool_result=tool_result[:500],
        ))

    def complete(self, total_findings: int = 0, total_tokens: int = 0, cost_usd: float = 0.0) -> None:
        """Mark the audit as complete and generate summary."""
        self.completed_at = self._now()
        self.summary = {
            "total_requests": len(self.requests),
            "total_scope_allowed": sum(1 for s in self.scope_decisions if s.allowed),
            "total_scope_blocked": sum(1 for s in self.scope_decisions if not s.allowed),
            "total_findings": total_findings,
            "findings_by_severity": {},
            "confirmed_findings": sum(1 for f in self.findings if f.correlation_status == "confirmed"),
            "total_tokens": total_tokens,
            "estimated_cost_usd": cost_usd,
            "exploitation_level": self.exploitation_level,
        }
        for f in self.findings:
            sev = f.severity
            self.summary["findings_by_severity"][sev] = self.summary["findings_by_severity"].get(sev, 0) + 1

    def write_json(self, path: str) -> None:
        """Write the complete audit log as JSON."""
        data = {
            "audit_version": "1.0",
            "engagement_id": self.engagement_id,
            "target": self.target,
            "scope": self.scope_config,
            "exploitation_level": self.exploitation_level,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "summary": self.summary,
            "findings": [vars(f) for f in self.findings],
            "requests": [vars(r) for r in self.requests],
            "scope_decisions": [vars(s) for s in self.scope_decisions],
            "agent_actions": [vars(a) for a in self.agent_actions],
        }
        write_json_file(path, data)
        logger.info(f"Audit log written: {path}")

    def write_report(self, path: str) -> None:
        """Write a human-readable Markdown audit report."""
        lines = []
        lines.append("# NAVIPROBE DAST Audit Report")
        lines.append("")
        lines.append(f"**Engagement ID:** {self.engagement_id}")
        lines.append(f"**Target:** {self.target}")
        lines.append(f"**Exploitation Level:** {self.exploitation_level}")
        lines.append(f"**Started:** {self.started_at}")
        lines.append(f"**Completed:** {self.completed_at}")
        lines.append("")

        # Scope configuration
        lines.append("## Scope Configuration")
        lines.append("")
        if self.scope_config:
            lines.append(f"- **Approved hosts:** {', '.join(self.scope_config.get('approved_hosts', []))}")
            lines.append(f"- **Approved ports:** {', '.join(str(p) for p in self.scope_config.get('approved_ports', []))}")
            lines.append(f"- **Excluded paths:** {', '.join(self.scope_config.get('excluded_paths', []))}")
            lines.append(f"- **Destructive writes:** {'allowed' if self.scope_config.get('allow_destructive_writes') else 'blocked'}")
            lines.append(f"- **Rate limit:** {self.scope_config.get('max_request_rate', 'unlimited')} req/s")
        lines.append("")

        # Summary
        lines.append("## Summary")
        lines.append("")
        if self.summary:
            lines.append(f"- **Total HTTP requests:** {self.summary.get('total_requests', 0)}")
            lines.append(f"- **Scope allowed:** {self.summary.get('total_scope_allowed', 0)}")
            lines.append(f"- **Scope blocked:** {self.summary.get('total_scope_blocked', 0)}")
            lines.append(f"- **Total findings:** {self.summary.get('total_findings', 0)}")
            lines.append(f"- **Confirmed (SAST+DAST):** {self.summary.get('confirmed_findings', 0)}")
            lines.append(f"- **Token usage:** {self.summary.get('total_tokens', 0):,}")
            lines.append(f"- **Estimated cost:** ${self.summary.get('estimated_cost_usd', 0):.4f}")
            if self.summary.get("findings_by_severity"):
                lines.append(f"- **By severity:** {', '.join(f'{v} {k}' for k, v in sorted(self.summary['findings_by_severity'].items()))}")
        lines.append("")

        # Findings detail
        lines.append("## Findings")
        lines.append("")
        if not self.findings:
            lines.append("No vulnerabilities found.")
        for i, f in enumerate(self.findings, 1):
            confirmed_tag = " ✓ CONFIRMED" if f.correlation_status == "confirmed" else ""
            lines.append(f"### {i}. [{f.severity.upper()}] {f.title}{confirmed_tag}")
            lines.append("")
            lines.append(f"**Agent:** {f.agent}")
            if f.endpoint:
                lines.append(f"**Endpoint:** {f.endpoint}")
            if f.payload:
                lines.append(f"**Payload:** `{f.payload}`")
            if f.evidence:
                lines.append(f"**Evidence:** {f.evidence}")
            if f.sast_finding_id:
                lines.append(f"**SAST Correlation:** {f.sast_finding_id}")
            lines.append("")

            if f.curl_command:
                lines.append("**Reproduce:**")
                lines.append("```bash")
                lines.append(f"{f.curl_command}")
                lines.append("```")
                lines.append("")

            if f.reproduction_steps:
                lines.append(f"{f.reproduction_steps}")
                lines.append("")

            lines.append("---")
            lines.append("")

        # Scope enforcement log
        blocked = [s for s in self.scope_decisions if not s.allowed]
        if blocked:
            lines.append("## Scope Enforcement — Blocked Requests")
            lines.append("")
            lines.append(f"The following {len(blocked)} requests were blocked by scope enforcement:")
            lines.append("")
            for s in blocked[:20]:
                lines.append(f"- **{s.method} {s.url}** — {s.reason} [{s.check}]")
            if len(blocked) > 20:
                lines.append(f"- ... and {len(blocked) - 20} more")
            lines.append("")

        # HTTP request log
        lines.append("## HTTP Request Log")
        lines.append("")
        lines.append(f"Total: {len(self.requests)} requests")
        lines.append("")
        for r in self.requests[:50]:
            status = f"{r.response_status}" if r.response_status else "ERR"
            error_tag = f" — {r.error[:60]}" if r.error else ""
            lines.append(f"- `{r.method} {r.url}` → **{status}** ({r.timing_ms}ms) [{r.agent}]{error_tag}")
        if len(self.requests) > 50:
            lines.append(f"- ... and {len(self.requests) - 50} more (see audit.json for full log)")
        lines.append("")

        # Footer
        lines.append("---")
        lines.append("*Generated by NAVIPROBE DAST Scanner*")

        write_text_file(path, "\n".join(lines))
        logger.info(f"Audit report written: {path}")
