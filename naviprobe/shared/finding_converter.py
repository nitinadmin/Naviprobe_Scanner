"""Shared finding converter — transforms raw agent dicts into typed Finding models.

Handles mixed types from LLM output safely. Both SAST and DAST
orchestrators use this instead of maintaining duplicate converters.
"""

from __future__ import annotations

from typing import Any

from naviprobe.shared.contracts import (
    Finding,
    FindingSource,
    Severity,
    SinkInfo,
)


def _safe_str(value: Any, default: str = "") -> str:
    """Safely convert any value to string."""
    if value is None:
        return default
    return str(value)


def _safe_int(value: Any, default: int = 0) -> int:
    """Safely convert any value to int."""
    try:
        return int(value)
    except (ValueError, TypeError):
        return default


def _safe_float(value: Any, default: float = 0.8) -> float:
    """Safely convert any value to float."""
    try:
        return float(value)
    except (ValueError, TypeError):
        return default


def _safe_str_list(value: Any) -> list[str]:
    """Safely convert a value to a list of strings.

    Handles: "a,b,c" (comma-separated string), ["a","b","c"] (list),
    42 (single value), None (empty list).
    """
    if value is None:
        return []
    if isinstance(value, list):
        return [str(v).strip() for v in value if str(v).strip()]
    return [v.strip() for v in str(value).split(",") if v.strip()]


def raw_to_finding(
    raw: dict[str, Any],
    agent_name: str,
    engagement_id: str,
    source: FindingSource = FindingSource.SAST,
) -> Finding:
    """Convert a raw finding dict from any agent into a typed Finding.

    Safe with mixed types — the LLM might send:
      {"confidence": 0.9}      (float instead of string)
      {"line_number": 42}      (int instead of string)
      {"tainted_params": ["q"]} (list instead of comma-separated string)
    """
    tainted = _safe_str_list(raw.get("tainted_params"))
    payloads = _safe_str_list(raw.get("suggested_payloads"))

    # Build SinkInfo if sink_type is present
    sink_info = None
    sink_type = _safe_str(raw.get("sink_type"))
    if sink_type:
        sink_info = SinkInfo(
            sink_type=sink_type,
            file_path=_safe_str(raw.get("file_path")),
            line_number=_safe_int(raw.get("line_number")),
            tainted_params=tainted,
            endpoint=_safe_str(raw.get("endpoint")),
            suggested_payloads=payloads,
        )

    try:
        severity = Severity(_safe_str(raw.get("severity"), "medium").lower())
    except ValueError:
        severity = Severity.MEDIUM

    # Determine correlation status for DAST findings
    sast_finding_id = _safe_str(raw.get("sast_finding_id"))
    correlation_status = "uncorrelated"
    if source == FindingSource.DAST:
        correlation_status = "confirmed" if sast_finding_id else "dast_only"

    return Finding(
        source=source,
        title=_safe_str(raw.get("title"), "Untitled finding"),
        description=_safe_str(raw.get("description")),
        severity=severity,
        confidence=_safe_float(raw.get("confidence"), 0.8),
        cwe_id=_safe_str(raw.get("cwe_id")),
        cwe_name=_safe_str(raw.get("cwe_name")),
        file_path=_safe_str(raw.get("file_path")),
        line_number=_safe_int(raw.get("line_number")),
        code_snippet=_safe_str(raw.get("code_snippet")),
        endpoint=_safe_str(raw.get("endpoint")),
        method=_safe_str(raw.get("method")),
        evidence=_safe_str(raw.get("evidence")),
        curl_command=_safe_str(raw.get("curl_command")),
        reproduction_steps=_safe_str(raw.get("reproduction_steps")),
        sink_info=sink_info,
        remediation=_safe_str(raw.get("remediation")),
        reasoning=_safe_str(raw.get("reasoning")),
        agent_name=agent_name,
        agent_run_id=_safe_str(raw.get("agent_run_id")),
        engagement_id=engagement_id,
        correlation_status=correlation_status,
        correlated_finding_id=sast_finding_id,
    )
