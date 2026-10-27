"""Shared primitives for the adversarial validators (SAST and DAST).

Both validators follow the same shape — an agent records per-finding verdicts via
a `record_validation` tool, and a post-pass applies those verdicts back onto the
findings. This module holds the pieces common to both so the two sides stay
consistent:

  - REJECTED_CONFIDENCE_CAP  : demote-not-drop policy for rejected findings
  - ValidationSummary        : roll-up of a validation pass
  - coerce_status()          : str -> ValidationStatus
  - record_verdict()         : the record_validation tool body (used by both tool sets)
  - apply_verdicts()         : apply raw verdicts onto findings + build summary/lines
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

from naviprobe.shared.contracts import Finding, ValidationStatus, ValidationVerdict
from naviprobe.shared.tool_types import ToolResult

# Rejected findings are not dropped — they are demoted to a confidence below this
# cap so downstream consumers (DAST intel, humans) treat them as least-trustworthy
# / test-last, while the finding stays visible for review.
REJECTED_CONFIDENCE_CAP = 0.05

_VALID_STATUSES = {s.value for s in ValidationStatus}


@dataclass
class ValidationSummary:
    """Roll-up of a validation pass (SAST or DAST)."""
    total: int = 0
    validated: int = 0
    rejected: int = 0
    needs_runtime_proof: int = 0
    inconclusive: int = 0
    unvalidated: int = 0
    error: str = ""
    per_status: dict[str, int] = field(default_factory=dict)
    usage: object | None = None   # AgentUsage from the validator run (for billing)
    lines: list[str] = field(default_factory=list)  # human-readable per-finding results

    @property
    def summary_line(self) -> str:
        return (
            f"validated={self.validated}, rejected={self.rejected}, "
            f"needs_runtime_proof={self.needs_runtime_proof}, "
            f"inconclusive={self.inconclusive}, unvalidated={self.unvalidated}"
        )


def coerce_status(value) -> ValidationStatus:
    """Best-effort coerce a raw string into a ValidationStatus."""
    try:
        return ValidationStatus(str(value).strip().lower())
    except (ValueError, TypeError):
        return ValidationStatus.INCONCLUSIVE


def record_verdict(
    params: dict,
    verdicts: list[dict],
    seen_ids: set[str],
    valid_ids: set[str],
) -> ToolResult:
    """Body of the `record_validation` tool, shared by both validator tool sets.

    Validates the finding_id against the allowed set, prevents duplicate verdicts,
    coerces status/confidence_delta, and appends the verdict to `verdicts`.
    """
    finding_id = str(params.get("finding_id", "")).strip()
    if not finding_id:
        return ToolResult(tool="record_validation", success=False, error="finding_id is required")
    if valid_ids and finding_id not in valid_ids:
        return ToolResult(
            tool="record_validation",
            success=False,
            error=f"Unknown finding_id '{finding_id}' — record verdicts only for the ids provided.",
        )
    if finding_id in seen_ids:
        return ToolResult(
            tool="record_validation",
            success=False,
            error=f"Finding '{finding_id}' already has a verdict. Move to the next one.",
        )

    status = str(params.get("status", "inconclusive")).strip().lower()
    if status not in _VALID_STATUSES:
        status = ValidationStatus.INCONCLUSIVE.value

    try:
        delta = float(params.get("confidence_delta", 0.0))
    except (ValueError, TypeError):
        delta = 0.0
    delta = max(-1.0, min(1.0, delta))

    seen_ids.add(finding_id)
    verdicts.append(
        {
            "finding_id": finding_id,
            "status": status,
            "confidence_delta": delta,
            "rationale": str(params.get("rationale", "")),
            "evidence": str(params.get("evidence", "")),
        }
    )
    return ToolResult(
        tool="record_validation",
        success=True,
        data=f"Verdict recorded for {finding_id}: {status} ({delta:+.2f})",
    )


def apply_verdicts(
    findings: list[Finding],
    verdicts: list[dict],
    agent_name: str,
    summary: ValidationSummary,
    logger: logging.Logger | None = None,
    rejected_cap: float = REJECTED_CONFIDENCE_CAP,
) -> None:
    """Apply raw verdicts onto `findings` in place, and fill `summary`.

    Stamps Finding.validation, adjusts Finding.confidence by the verdict's
    confidence_delta (rejected findings capped below `rejected_cap`, demoted not
    dropped), appends a human-readable line per finding, and tallies per-status
    counts. Shared by both the SAST and DAST validation passes.
    """
    by_id = {f.id: f for f in findings}
    verdicts_by_id = {v.get("finding_id"): v for v in verdicts if v.get("finding_id")}

    for fid, raw in verdicts_by_id.items():
        finding = by_id.get(fid)
        if finding is None:
            continue
        status = coerce_status(raw.get("status"))
        try:
            delta = float(raw.get("confidence_delta", 0.0))
        except (ValueError, TypeError):
            delta = 0.0
        delta = max(-1.0, min(1.0, delta))

        before = finding.confidence
        finding.validation = ValidationVerdict(
            finding_id=fid,
            status=status,
            confidence_delta=delta,
            rationale=str(raw.get("rationale", "")),
            evidence=str(raw.get("evidence", "")),
            validator_agent=agent_name,
        )
        after = max(0.0, min(1.0, before + delta))
        if status == ValidationStatus.REJECTED:
            after = min(after, rejected_cap)
        finding.confidence = after

        rationale = str(raw.get("rationale", "")).strip()
        line = (
            f"[{status.value}] {finding.title} "
            f"(conf {before:.2f}→{finding.confidence:.2f})"
            + (f" — {rationale}" if rationale else "")
        )
        summary.lines.append(line)
        if logger:
            logger.info(f"  {agent_name} · {line}")

    for f in findings:
        if f.validation is None:
            line = f"[unvalidated] {f.title} (conf {f.confidence:.2f}) — validator did not reach this finding"
            summary.lines.append(line)
            if logger:
                logger.info(f"  {agent_name} · {line}")

    for f in findings:
        status = f.validation.status if f.validation else ValidationStatus.UNVALIDATED
        summary.per_status[status.value] = summary.per_status.get(status.value, 0) + 1
    summary.validated = summary.per_status.get(ValidationStatus.VALIDATED.value, 0)
    summary.rejected = summary.per_status.get(ValidationStatus.REJECTED.value, 0)
    summary.needs_runtime_proof = summary.per_status.get(ValidationStatus.NEEDS_RUNTIME_PROOF.value, 0)
    summary.inconclusive = summary.per_status.get(ValidationStatus.INCONCLUSIVE.value, 0)
    summary.unvalidated = summary.per_status.get(ValidationStatus.UNVALIDATED.value, 0)
