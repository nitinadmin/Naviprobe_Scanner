"""Finding, TargetScope, and core domain contracts.

These Pydantic models are the shared language between all modules.
Same models in prototype and production — this is what prevents rewrites.
"""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

# ─── Enums ───────────────────────────────────────────────────────────────────


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class FindingSource(str, Enum):
    SAST = "sast"
    DAST = "dast"


class CorrelationStatus(str, Enum):
    """How SAST and DAST findings relate after correlation."""
    CONFIRMED = "confirmed"       # DAST proved the SAST finding
    SAST_ONLY = "sast_only"       # SAST found it, DAST couldn't exploit
    DAST_ONLY = "dast_only"       # runtime/config issue SAST missed
    UNCORRELATED = "uncorrelated" # not yet correlated


class ValidationStatus(str, Enum):
    """Verdict from an adversarial validator agent on a finding.

    The validator's job is to attack the finding — assume it's a false
    positive and try to prove it. Only findings it cannot disprove are
    validated.
    """
    VALIDATED = "validated"                   # taint/evidence holds; real as claimed
    REJECTED = "rejected"                     # false positive (sanitized, unreachable, benign)
    NEEDS_RUNTIME_PROOF = "needs_runtime_proof"  # plausible, but only DAST can confirm
    INCONCLUSIVE = "inconclusive"             # not enough signal to decide
    UNVALIDATED = "unvalidated"               # validator did not reach this finding


class EngagementStatus(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ScanType(str, Enum):
    SAST_QUICK = "sast_quick"
    SAST_FULL = "sast_full"
    DAST = "dast"
    FULL_PIPELINE = "full_pipeline"    # SAST → intel export → DAST


# ─── Finding ─────────────────────────────────────────────────────────────────


class SinkInfo(BaseModel):
    """Tainted data flow from HTTP parameter to dangerous sink."""
    model_config = ConfigDict(extra="forbid")

    sink_type: str                        # sql_query, os_command, file_read, etc.
    file_path: str
    line_number: int
    function_name: str = ""
    tainted_params: list[str] = []        # HTTP parameters that flow into this sink
    endpoint: str = ""                    # e.g. "POST /api/users/search"
    suggested_payloads: list[str] = []    # payloads to test in DAST


class ValidationVerdict(BaseModel):
    """An adversarial validator's verdict on a single finding.

    Produced by the SAST validator (input side: does tainted input really
    reach the sink?) or the DAST validator (output side: does the evidence
    really prove exploitation?). Stamped onto Finding.validation.
    """
    model_config = ConfigDict(extra="forbid")

    finding_id: str = ""
    status: ValidationStatus = ValidationStatus.INCONCLUSIVE
    # Applied to the finding's confidence, clamped to [0, 1]. Negative for
    # rejected/weakened findings, positive when the validator corroborates.
    confidence_delta: float = Field(ge=-1.0, le=1.0, default=0.0)
    rationale: str = ""                  # why the validator reached this verdict
    evidence: str = ""                   # concrete code/response evidence it relied on
    validator_agent: str = ""            # e.g. "sast_validator" / "dast_validator"
    validated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class Finding(BaseModel):
    """A security finding from SAST or DAST.

    This is the core data model of NAVIPROBE. Every module reads and writes
    these. The contract is the same in prototype and production.
    """
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: str(uuid4()))
    source: FindingSource
    title: str
    description: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0, default=0.8)
    cwe_id: str = ""                      # e.g. "CWE-89"
    cwe_name: str = ""                    # e.g. "SQL Injection"

    # Location (SAST)
    file_path: str = ""
    line_number: int = 0
    code_snippet: str = ""

    # Endpoint (DAST)
    endpoint: str = ""                    # e.g. "POST /api/login"
    method: str = ""
    evidence: str = ""                    # exploit evidence / proof

    # Reproduction (DAST — auto-generated)
    curl_command: str = ""                # copy-paste curl command
    reproduction_steps: str = ""          # step-by-step reproduction guide

    # Taint data (SAST → DAST handoff)
    sink_info: SinkInfo | None = None

    # Correlation
    correlation_status: CorrelationStatus = CorrelationStatus.UNCORRELATED
    correlated_finding_id: str = ""       # ID of the linked SAST/DAST finding

    # Validation (adversarial validator post-pass)
    validation: ValidationVerdict | None = None

    # Remediation
    remediation: str = ""
    reasoning: str = ""                   # LLM reasoning trace (the demo moment)

    # Metadata
    agent_name: str = ""                  # which agent found this
    agent_run_id: str = ""                # unique ID per agent run (e.g. injection_tracer-a3f2)
    engagement_id: str = ""
    customer_id: str = "default"          # tenant partition key
    project_id: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


# ─── TargetScope ─────────────────────────────────────────────────────────────


class AuthConfig(BaseModel):
    """Session/credentials for scanning an app behind a login.

    Provide a ready session (headers/cookies/bearer token) that gets attached to
    every in-scope request, or a scripted login (post credentials, capture the
    session) that runs once before the scan. Agent-supplied headers on a specific
    request take precedence, so auth-testing still works.
    """
    model_config = ConfigDict(extra="forbid")

    headers: dict[str, str] = {}          # attached to every request
    cookies: dict[str, str] = {}          # attached to every request
    bearer_token: str = ""                # convenience -> Authorization: Bearer <token>

    # Optional scripted login (run once before the scan to capture a session)
    login_url: str = ""
    login_method: str = "POST"
    login_body: str = ""                  # request body carrying credentials
    login_content_type: str = "json"      # "json" or "form"
    token_json_field: str = ""            # dotted path to a token in the login JSON response
    token_header: str = "Authorization"   # header to set from the extracted token
    token_prefix: str = "Bearer "         # prefix for the extracted token

    def resolved_headers(self) -> dict[str, str]:
        """Headers to attach, folding in the bearer token if set."""
        h = dict(self.headers)
        if self.bearer_token and not any(k.lower() == "authorization" for k in h):
            h["Authorization"] = f"Bearer {self.bearer_token}"
        return h

    @property
    def is_active(self) -> bool:
        return bool(self.headers or self.cookies or self.bearer_token or self.login_url)


class TargetScope(BaseModel):
    """Defines what a DAST engagement is authorized to test.

    In the prototype, this is loaded from a YAML file.
    In production, it goes through an approval workflow.
    """
    model_config = ConfigDict(extra="forbid")

    approved_hosts: list[str] = []        # hostnames or CIDRs
    approved_ports: list[int] = []
    approved_protocols: list[str] = ["http", "https"]
    excluded_paths: list[str] = []        # paths to never test
    max_request_rate: int = 50            # requests per second
    allow_destructive_writes: bool = False
    time_budget_seconds: int = 3600
    token_budget: int = 500_000

    # Exploitation level:
    #   1 = Proof of Concept (detect only, no exploitation)
    #   2 = Safe exploitation (harmless commands like id/whoami, read one row)
    #   3 = Full exploitation (data dump, credential extraction, reverse shell attempt)
    exploitation_level: int = 2

    # Session/credentials for scanning behind a login (None = unauthenticated).
    auth: AuthConfig | None = None


# ─── Engagement ──────────────────────────────────────────────────────────────


class LLMCallRecord(BaseModel):
    """A single metered LLM call. Every inference goes through this."""
    model_config = ConfigDict(extra="forbid")

    call_id: str = Field(default_factory=lambda: str(uuid4()))
    agent_name: str = ""
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    latency_ms: int = 0
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentUsage(BaseModel):
    """Token usage for a single agent run. Aggregated from LLMCallRecords."""
    model_config = ConfigDict(extra="forbid")

    agent_name: str
    call_count: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    duration_secs: float = 0.0
    calls: list[LLMCallRecord] = []       # every individual LLM call

    @property
    def estimated_cost_usd(self) -> float:
        """Rough cost estimate. Adjust rates per model in production."""
        # Default: $3/M input, $15/M output (Claude Sonnet-class pricing)
        return (self.input_tokens * 3 + self.output_tokens * 15) / 1_000_000


class EngagementUsage(BaseModel):
    """Token usage for the entire engagement. This is what billing uses."""
    model_config = ConfigDict(extra="forbid")

    total_input_tokens: int = 0
    total_output_tokens: int = 0
    total_tokens: int = 0
    total_llm_calls: int = 0
    total_duration_secs: float = 0.0
    agents: list[AgentUsage] = []         # per-agent breakdown

    @property
    def estimated_cost_usd(self) -> float:
        return (self.total_input_tokens * 3 + self.total_output_tokens * 15) / 1_000_000

    def add_agent(self, agent_usage: AgentUsage) -> None:
        """Add an agent's usage to the engagement total."""
        self.agents.append(agent_usage)
        self.total_input_tokens += agent_usage.input_tokens
        self.total_output_tokens += agent_usage.output_tokens
        self.total_tokens += agent_usage.total_tokens
        self.total_llm_calls += agent_usage.call_count
        self.total_duration_secs += agent_usage.duration_secs


class EngagementRequest(BaseModel):
    """Request to start a SAST or DAST engagement."""
    model_config = ConfigDict(extra="forbid")

    scan_type: ScanType
    customer_id: str = "default"          # tenant partition key (isolates all data)
    project_id: str = Field(default_factory=lambda: str(uuid4()))
    repo_path: str = ""                   # local path for SAST
    repo_url: str = ""                    # remote URL for SAST
    target_url: str = ""                  # for DAST
    target_scope: TargetScope | None = None
    sast_findings: list[Finding] = []     # SAST intel for DAST handoff
    config: dict[str, Any] = {}


class Engagement(BaseModel):
    """An engagement (scan) tracked by orchestration."""
    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=lambda: str(uuid4()))
    request: EngagementRequest
    status: EngagementStatus = EngagementStatus.QUEUED
    findings: list[Finding] = []
    usage: EngagementUsage = Field(default_factory=EngagementUsage)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    error: str = ""
    agent_log: list[str] = []             # decision trace for demo
