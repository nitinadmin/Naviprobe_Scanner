"""DAST typed tools — registered with the ToolExecutor for scope enforcement.

Every network tool goes through scope enforcement.
Local tools (record_finding, analyze_response) pass through directly.

Uses shared ToolDef/ToolResult — same types as SAST tools.
"""

from __future__ import annotations

from typing import Any

from naviprobe.dast.executor import ToolExecutor
from naviprobe.dast.tools.finding_tool import DASTFindingsBuffer, record_finding
from naviprobe.dast.tools.http_tool import _apply_auth, http_request
from naviprobe.dast.tools.response_tool import analyze_response
from naviprobe.dast.tools.scanner_tool import run_scanner
from naviprobe.shared.audit import AuditLog
from naviprobe.shared.contracts import TargetScope
from naviprobe.shared.tool_types import ToolDef, ToolResult


class DASTTools:
    """All typed DAST tools, bound to a ToolExecutor for scope enforcement.

    Implements the same interface as SASTTools so the shared runner works
    with both: definitions(), execute(), and findings_buffer (as list).
    """

    def __init__(self, scope: TargetScope, audit: AuditLog | None = None, agent_name: str = "") -> None:
        self.scope = scope
        self.executor = ToolExecutor(scope)
        self._findings = DASTFindingsBuffer()
        self._audit = audit
        self._agent_name = agent_name

        # Register tools with the executor
        self.executor.register("http_request", self._http_request)
        self.executor.register("run_scanner", self._run_scanner)
        self.executor.register("record_finding", self._record_finding)
        self.executor.register("analyze_response", self._analyze_response)

    @property
    def findings_buffer(self) -> list[dict[str, Any]]:
        """Consistent interface with SASTTools — returns list[dict]."""
        return self._findings.findings

    @staticmethod
    def definitions() -> list[ToolDef]:
        """Tool definitions for the LLM system prompt."""
        return [
            ToolDef(
                name="http_request",
                description=(
                    "Make an HTTP request to the target. Every request is validated "
                    "against the scan scope. Returns status code, headers, body, timing."
                ),
                parameters={
                    "url": "Full target URL (required)",
                    "method": "HTTP method: GET, POST, PUT, DELETE, PATCH (default: GET)",
                    "headers": "Custom headers as JSON object (optional)",
                    "body": "Request body for POST/PUT/PATCH (optional)",
                    "cookies": "Cookies as JSON object (optional)",
                },
            ),
            ToolDef(
                name="run_scanner",
                description=(
                    "Run nmap or nuclei against the target. nmap discovers open ports "
                    "and services. nuclei runs vulnerability templates."
                ),
                parameters={
                    "scanner": "'nmap' or 'nuclei' (required)",
                    "target": "Target host or URL (required)",
                    "ports": "Port range for nmap, e.g. '1-1000' (optional)",
                    "templates": "Nuclei template tags, e.g. 'cve,oast' (optional)",
                },
            ),
            ToolDef(
                name="record_finding",
                description=(
                    "Record a confirmed DAST vulnerability with FULL EXPLOIT EVIDENCE. "
                    "You MUST include the request that triggered it and the response that "
                    "proves it. A curl command and reproduction steps are auto-generated."
                ),
                parameters={
                    "title": "Short title (required)",
                    "description": "Detailed description of what you exploited",
                    "severity": "critical, high, medium, low, or info",
                    "confidence": "0.0 to 1.0",
                    "cwe_id": "CWE identifier, e.g. CWE-89",
                    "endpoint": "HTTP endpoint exploited, e.g. POST /api/login",
                    "payload": "The exact payload string that worked",
                    "evidence": "What in the response PROVES exploitation succeeded",
                    "request_url": "The FULL URL you sent (including payload in query if applicable)",
                    "request_method": "HTTP method: GET, POST, etc.",
                    "request_body": "The body you sent (for POST/PUT)",
                    "response_status": "HTTP status code the server returned",
                    "response_body": "The relevant part of the response (first 500 chars)",
                    "sast_finding_id": "SAST finding ID this confirms (from intel, optional)",
                    "remediation": "How to fix this vulnerability",
                    "reasoning": "Your exploitation reasoning chain",
                },
            ),
            ToolDef(
                name="analyze_response",
                description=(
                    "Analyze an HTTP response for security issues: missing headers, "
                    "cookie flags, error disclosures, forms/inputs, and links."
                ),
                parameters={
                    "status": "HTTP status code (required)",
                    "headers": "Response headers as JSON object (required)",
                    "body": "Response body string (required)",
                    "url": "The URL this response came from (optional)",
                },
            ),
        ]

    async def execute(self, tool_name: str, params: dict[str, Any]) -> ToolResult:
        """Execute a tool through the ToolExecutor with audit logging."""
        result = await self.executor.execute(tool_name, params)

        # Log scope decisions for network tools
        if self._audit and tool_name in ("http_request", "run_scanner"):
            url = str(params.get("url", params.get("target", "")))
            method = str(params.get("method", "GET"))
            allowed = result.success or "Scope violation" not in (result.error or "")
            reason = result.error if "Scope violation" in (result.error or "") else ""
            self._audit.log_scope_decision(
                url=url, method=method, allowed=allowed, reason=reason,
                agent=self._agent_name,
            )

        return result

    async def _http_request(self, params):
        params = _apply_auth(params, getattr(self.scope, "auth", None))
        data = await http_request(params)
        success = data.get("success", False)

        # Audit log every HTTP request/response
        if self._audit:
            self._audit.log_request(
                agent=self._agent_name,
                method=str(data.get("method", params.get("method", "GET"))),
                url=str(data.get("url", params.get("url", ""))),
                request_headers=params.get("headers", {}),
                request_body=str(params.get("body", "")),
                response_status=data.get("status", 0),
                response_headers=data.get("headers", {}),
                response_body=str(data.get("body", ""))[:2000],
                timing_ms=data.get("timing_ms", 0),
                error=str(data.get("error", "")),
            )

        return ToolResult(tool="http_request", success=success, data=data, error=str(data.get("error", "")) if not success else "")

    async def _run_scanner(self, params):
        data = await run_scanner(params)
        success = data.get("success", False)

        if self._audit:
            self._audit.log_request(
                agent=self._agent_name,
                method="SCAN",
                url=str(params.get("target", "")),
                response_body=str(data.get("raw_output", ""))[:2000],
                timing_ms=0,
                error=str(data.get("error", "")),
            )

        return ToolResult(tool="run_scanner", success=success, data=data, error=str(data.get("error", "")) if not success else "")

    async def _record_finding(self, params):
        result = await record_finding(params, self._findings)

        # Audit log every recorded finding
        if self._audit and result.get("success"):
            last_finding = self._findings.findings[-1] if self._findings.findings else {}
            self._audit.log_finding(
                agent=self._agent_name,
                title=last_finding.get("title", ""),
                severity=last_finding.get("severity", ""),
                endpoint=last_finding.get("endpoint", ""),
                payload=last_finding.get("payload", ""),
                evidence=last_finding.get("evidence", ""),
                curl_command=last_finding.get("curl_command", ""),
                reproduction_steps=last_finding.get("reproduction_steps", ""),
                request_url=last_finding.get("request_url", ""),
                response_status=last_finding.get("response_status", 0),
                response_body=last_finding.get("response_body", ""),
                correlation_status=last_finding.get("correlation_status", ""),
                sast_finding_id=last_finding.get("sast_finding_id", ""),
            )

        return ToolResult(tool="record_finding", success=result.get("success", False), data=result.get("data", ""))

    async def _analyze_response(self, params):
        data = await analyze_response(params)
        return ToolResult(tool="analyze_response", success=data.get("success", False), data=data)
