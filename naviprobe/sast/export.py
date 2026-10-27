"""SAST→DAST intel export — structured handoff for DAST agents.

Transforms SAST findings into a DAST-consumable intel package:
  - Per-endpoint attack surface map
  - Tainted parameters with sink types
  - Suggested payloads organized by attack class
  - Priority ordering so DAST hits the high-value targets first

The DAST agents load this intel to know WHERE to attack and
WHAT payloads to try, rather than starting from scratch.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field

from naviprobe.shared.constants import AgentName
from naviprobe.shared.contracts import Finding

logger = logging.getLogger(__name__)


# ─── Intel models ────────────────────────────────────────────────────────────


class TaintedParam(BaseModel):
    """A single tainted parameter flowing into a dangerous sink."""
    model_config = ConfigDict(extra="forbid")

    param_name: str                       # e.g. "q", "username", "host"
    source: str = ""                      # query, body, path, header
    sink_type: str = ""                   # sql_query, os_command, file_read, html_output
    sink_file: str = ""                   # file where the sink is
    sink_line: int = 0                    # line number of the sink
    sink_function: str = ""               # function containing the sink


class EndpointIntel(BaseModel):
    """Attack surface intel for a single HTTP endpoint."""
    model_config = ConfigDict(extra="forbid")

    endpoint: str                         # e.g. "POST /api/login"
    method: str = ""                      # GET, POST, PUT, etc.
    path: str = ""                        # /api/login
    tainted_params: list[TaintedParam] = []
    sink_types: list[str] = []            # deduplicated sink types
    suggested_payloads: list[str] = []    # all payloads for this endpoint
    attack_classes: list[str] = []        # sql_injection, command_injection, etc.
    severity: str = "medium"              # highest severity across findings
    confidence: float = 0.0               # highest finding confidence on this endpoint
    low_confidence: bool = False          # all findings here are low-confidence (< 0.1)
    sast_rejected: bool = False           # SAST validator rejected all findings here
    finding_ids: list[str] = []           # SAST finding IDs for correlation
    notes: str = ""                       # aggregated context for DAST agent


class SecretIntel(BaseModel):
    """A discovered secret that DAST might use or verify."""
    model_config = ConfigDict(extra="forbid")

    secret_type: str                      # aws_key, db_password, jwt_secret, etc.
    file_path: str = ""
    line_number: int = 0
    description: str = ""
    finding_id: str = ""


class WeaknessIntel(BaseModel):
    """A non-endpoint SAST signal DAST should be aware of but can't directly hit.

    e.g. weak/hardcoded crypto secrets (a weak JWT signing key means DAST may be
    able to forge tokens), weak hashing, insecure randomness. Surfaced as context
    to the DAST agents rather than as a direct attack target.
    """
    model_config = ConfigDict(extra="forbid")

    category: str = "weakness"            # weak_crypto, access_control, broken_auth, deserialization
    title: str = ""
    file_path: str = ""
    line_number: int = 0
    severity: str = "medium"
    note: str = ""                        # why DAST should care / how it can be used
    finding_id: str = ""


class DependencyIntel(BaseModel):
    """A vulnerable dependency that might have runtime impact."""
    model_config = ConfigDict(extra="forbid")

    package: str
    version: str = ""
    cve_id: str = ""
    description: str = ""
    severity: str = "medium"
    finding_id: str = ""


SINK_TO_ATTACK_CLASS = {
    "sql_query": "sql_injection",
    "os_command": "command_injection",
    "file_read": "path_traversal",
    "file_write": "path_traversal",
    "html_output": "xss",
    "html_render": "xss",
    "ldap_query": "ldap_injection",
    "xpath_query": "xpath_injection",
    "http_request": "ssrf",
    "deserialization": "insecure_deserialization",
    "access_control": "idor",
    "broken_auth": "broken_authentication",
    "redirect": "open_redirect",
}


class SASTIntelPackage(BaseModel):
    """Complete SAST intelligence package for DAST consumption.

    This is what gets written to disk and loaded by the DAST agents.
    It transforms raw findings into actionable attack surface data.
    """
    model_config = ConfigDict(extra="forbid")

    version: str = "1.0"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    engagement_id: str = ""
    repo_path: str = ""

    # Attack surface
    endpoints: list[EndpointIntel] = []   # prioritized — high severity first
    total_endpoints: int = 0
    total_tainted_params: int = 0

    # Supporting intel
    secrets: list[SecretIntel] = []
    vulnerable_deps: list[DependencyIntel] = []
    weaknesses: list[WeaknessIntel] = []  # non-endpoint signals (weak crypto, etc.)

    # Summary stats
    finding_count: int = 0
    severity_counts: dict[str, int] = {}
    attack_class_counts: dict[str, int] = {}


# ─── Export logic ────────────────────────────────────────────────────────────


def _parse_endpoint(raw: str) -> tuple[str, str]:
    """Parse 'POST /api/login' into ('POST', '/api/login')."""
    parts = raw.strip().split(None, 1)
    if len(parts) == 2:
        return parts[0].upper(), parts[1]
    if len(parts) == 1:
        # Might be just a path
        if parts[0].startswith("/"):
            return "GET", parts[0]
        return parts[0].upper(), ""
    return "", ""


def _infer_param_source(endpoint: str, param_name: str) -> str:
    """Infer where a parameter comes from based on HTTP method and name."""
    method, _ = _parse_endpoint(endpoint)
    # POST body params
    if method in ("POST", "PUT", "PATCH"):
        return "body"
    # Common path params
    if param_name in ("id", "user_id", "slug"):
        return "path"
    # Default to query for GET
    return "query"


def export_sast_intel(
    findings: list[Finding],
    engagement_id: str = "",
    repo_path: str = "",
) -> SASTIntelPackage:
    """Transform SAST findings into a DAST intel package.

    Groups findings by endpoint, deduplicates params and payloads,
    and orders by severity so DAST attacks the highest-value targets first.
    """
    endpoints_map: dict[str, EndpointIntel] = {}
    ep_has_nonrejected: dict[str, bool] = {}   # endpoint_key -> has ≥1 non-rejected finding
    secrets: list[SecretIntel] = []
    deps: list[DependencyIntel] = []
    weaknesses: list[WeaknessIntel] = []
    severity_counts: dict[str, int] = {}
    attack_class_counts: dict[str, int] = {}

    def _mark_endpoint(key: str, finding: Finding) -> None:
        """Track confidence + whether any finding here survived validation."""
        ep = endpoints_map[key]
        ep.confidence = max(ep.confidence, finding.confidence)
        is_rejected = bool(
            finding.validation and finding.validation.status.value == "rejected"
        )
        ep_has_nonrejected[key] = ep_has_nonrejected.get(key, False) or (not is_rejected)

    severity_priority = {
        "critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
    }

    for finding in findings:
      try:
        sev = finding.severity.value
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

        # ── Injection / taint findings → endpoint intel ──
        if finding.sink_info and finding.sink_info.endpoint:
            endpoint_key = finding.sink_info.endpoint
            method, path = _parse_endpoint(endpoint_key)

            if endpoint_key not in endpoints_map:
                endpoints_map[endpoint_key] = EndpointIntel(
                    endpoint=endpoint_key,
                    method=method,
                    path=path,
                    severity=sev,
                )

            ep = endpoints_map[endpoint_key]
            ep.finding_ids.append(finding.id)
            _mark_endpoint(endpoint_key, finding)
            if severity_priority.get(sev, 5) < severity_priority.get(ep.severity, 5):
                ep.severity = sev

            # Add tainted params
            for param_name in finding.sink_info.tainted_params:
                if not any(tp.param_name == param_name for tp in ep.tainted_params):
                    ep.tainted_params.append(TaintedParam(
                        param_name=param_name,
                        source=_infer_param_source(endpoint_key, param_name),
                        sink_type=finding.sink_info.sink_type,
                        sink_file=finding.sink_info.file_path,
                        sink_line=finding.sink_info.line_number,
                        sink_function=finding.sink_info.function_name,
                    ))

            # Add sink type
            if finding.sink_info.sink_type and finding.sink_info.sink_type not in ep.sink_types:
                ep.sink_types.append(finding.sink_info.sink_type)

            # Map to attack class
            attack_class = SINK_TO_ATTACK_CLASS.get(finding.sink_info.sink_type, "")
            if attack_class and attack_class not in ep.attack_classes:
                ep.attack_classes.append(attack_class)
                attack_class_counts[attack_class] = attack_class_counts.get(attack_class, 0) + 1

            # Add payloads (deduplicated)
            for payload in finding.sink_info.suggested_payloads:
                if payload not in ep.suggested_payloads:
                    ep.suggested_payloads.append(payload)

            # Build notes from reasoning
            if finding.reasoning:
                note = f"[{finding.agent_name}] {finding.title}: {finding.reasoning[:200]}"
                if ep.notes:
                    ep.notes += "\n"
                ep.notes += note

        # ── Endpoint-only findings (no sink_info but has endpoint) ──
        elif finding.endpoint:
            endpoint_key = finding.endpoint
            method, path = _parse_endpoint(endpoint_key)

            if endpoint_key not in endpoints_map:
                endpoints_map[endpoint_key] = EndpointIntel(
                    endpoint=endpoint_key,
                    method=method,
                    path=path,
                    severity=sev,
                )

            ep = endpoints_map[endpoint_key]
            ep.finding_ids.append(finding.id)
            _mark_endpoint(endpoint_key, finding)

        # ── Secrets findings ──
        elif finding.agent_name == AgentName.SECRETS_SCANNER:
            secrets.append(SecretIntel(
                secret_type=finding.cwe_name or "unknown",
                file_path=finding.file_path,
                line_number=finding.line_number,
                description=finding.title,
                finding_id=finding.id,
            ))

        # ── Dependency findings ──
        elif finding.agent_name == AgentName.DEPENDENCY_AUDITOR:
            deps.append(DependencyIntel(
                package=finding.title,
                cve_id=finding.cwe_id,
                description=finding.description,
                severity=sev,
                finding_id=finding.id,
            ))

        # ── Non-endpoint signals (weak crypto, or untagged access/auth/integrity) ──
        # Never dropped: surfaced to DAST as context. A weak/hardcoded crypto
        # secret in particular tells DAST it may be able to forge tokens.
        else:
            category = {
                AgentName.CRYPTO_AUDITOR: "weak_crypto",
                AgentName.ACCESS_CONTROL_AUDITOR: "access_control",
                AgentName.AUTH_SESSION_AUDITOR: "broken_auth",
                AgentName.INTEGRITY_AUDITOR: "deserialization",
            }.get(finding.agent_name, "weakness")
            note = finding.reasoning[:200] if finding.reasoning else finding.description[:200]
            if category == "weak_crypto":
                note = (f"Weak/misused crypto — {note} "
                        "If this is a signing/JWT/session secret, DAST may be able to forge "
                        "valid tokens or predict values to bypass authentication.")
            weaknesses.append(WeaknessIntel(
                category=category,
                title=finding.title,
                file_path=finding.file_path,
                line_number=finding.line_number,
                severity=sev,
                note=note,
                finding_id=finding.id,
            ))
      except Exception as e:
        # A single malformed finding must not sink the whole intel export.
        logger.warning(
            "Skipping finding %s during intel export: %s",
            getattr(finding, "id", "?"), e,
        )
        continue

    # Flag low-confidence / SAST-rejected endpoints and annotate them for DAST.
    # These are kept (not dropped) so DAST can still confirm-or-deny them, but
    # they carry a warning and sort to the back of the queue.
    LOW_CONFIDENCE = 0.1
    for key, ep in endpoints_map.items():
        ep.low_confidence = ep.confidence < LOW_CONFIDENCE
        ep.sast_rejected = not ep_has_nonrejected.get(key, True)
        if ep.low_confidence or ep.sast_rejected:
            warn = (
                "LOW CONFIDENCE — the SAST validator rejected these findings "
                "(confidence < 0.1), likely false positives. Test LAST, only if "
                "budget remains; a confirmation here means SAST was wrong."
            )
            ep.notes = f"{ep.notes}\n{warn}" if ep.notes else warn

    # Sort: real targets first (by severity), low-confidence/rejected endpoints last.
    sorted_endpoints = sorted(
        endpoints_map.values(),
        key=lambda ep: (
            ep.low_confidence,
            severity_priority.get(ep.severity, 5),
            -ep.confidence,
        ),
    )

    total_params = sum(len(ep.tainted_params) for ep in sorted_endpoints)

    package = SASTIntelPackage(
        engagement_id=engagement_id,
        repo_path=repo_path,
        endpoints=sorted_endpoints,
        total_endpoints=len(sorted_endpoints),
        total_tainted_params=total_params,
        secrets=secrets,
        vulnerable_deps=deps,
        weaknesses=weaknesses,
        finding_count=len(findings),
        severity_counts=severity_counts,
        attack_class_counts=attack_class_counts,
    )

    logger.info(
        f"SAST intel exported: {package.total_endpoints} endpoints, "
        f"{total_params} tainted params, "
        f"{len(secrets)} secrets, {len(deps)} vulnerable deps"
    )

    return package


def write_intel_json(package: SASTIntelPackage, output_path: str | Path) -> Path:
    """Write the intel package to a JSON file.

    Uses the shared writer so ``~`` expansion and parent-directory creation
    behave identically to every other output the tool writes.
    """
    from naviprobe.shared.io import write_json_file
    path = write_json_file(output_path, package.model_dump(mode="json"))
    logger.info(f"SAST intel written to {path.resolve()}")
    return path


def load_intel_json(input_path: str | Path) -> SASTIntelPackage:
    """Load an intel package from a JSON file (for DAST consumption)."""
    path = Path(input_path).expanduser()
    data = json.loads(path.read_text())
    return SASTIntelPackage.model_validate(data)
