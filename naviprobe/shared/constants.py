"""Project-wide constants — single source of truth.

Kept dependency-free so any module (including config/model modules) can import
it without pulling in heavy runtime deps or risking import cycles.
"""

from __future__ import annotations

# ── Agent iteration limits ──
# Previously the literal 25 was hardcoded at ~a dozen call sites while a
# DEFAULT_MAX_ITERATIONS constant sat unused; changing the constant changed
# nothing. Reference these everywhere instead.
DEFAULT_MAX_ITERATIONS = 25
DEFAULT_VALIDATOR_MAX_ITERATIONS = 60

# ── Token budget allocation ──
# A DAST phase is a ReAct loop: every iteration resends the whole growing
# transcript and can fold in HTTP response bodies (tool results) up to ~12k
# tokens each, so per-iteration token cost is high and rises across the loop.
# A flat default (the old 200k) is too small for the default 25 iterations and
# trips "Budget exhausted" partway through. Instead we size the budget from the
# work: iterations x a generous per-iteration estimate x an exploitation-level
# factor (higher levels run more/longer tool interactions).
_TOKENS_PER_ITERATION = 12_000
_EXPLOITATION_BUDGET_FACTOR = {1: 1.0, 2: 1.25, 3: 1.6}
MIN_DAST_PHASE_BUDGET = 150_000
MAX_DAST_PHASE_BUDGET = 2_000_000


def recommended_dast_budget(max_iterations: int, exploitation_level: int = 2) -> int:
    """Per-phase token budget sized to the scan's iterations and aggressiveness.

    Returns a value rounded up to the nearest 50k and clamped to a sane range.
    Used whenever a scan doesn't specify an explicit budget (budget <= 0).
    """
    import math

    iters = max(1, int(max_iterations or DEFAULT_MAX_ITERATIONS))
    factor = _EXPLOITATION_BUDGET_FACTOR.get(int(exploitation_level or 2), 1.25)
    raw = iters * _TOKENS_PER_ITERATION * factor
    rounded = int(math.ceil(raw / 50_000.0) * 50_000)
    return max(MIN_DAST_PHASE_BUDGET, min(rounded, MAX_DAST_PHASE_BUDGET))


class AgentName:
    """Canonical agent names.

    These strings are a contract shared between the agent specs
    (PROTOTYPE_AGENTS) and the intel exporter's routing logic. Referencing
    them from one place means a rename can't silently misroute findings into
    the generic "weakness" bucket.
    """

    INJECTION_TRACER = "injection_tracer"
    SECRETS_SCANNER = "secrets_scanner"
    DEPENDENCY_AUDITOR = "dependency_auditor"
    ACCESS_CONTROL_AUDITOR = "access_control_auditor"
    AUTH_SESSION_AUDITOR = "auth_session_auditor"
    CRYPTO_AUDITOR = "crypto_auditor"
    INTEGRITY_AUDITOR = "integrity_auditor"
    VALIDATOR = "sast_validator"
