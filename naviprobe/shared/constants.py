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
