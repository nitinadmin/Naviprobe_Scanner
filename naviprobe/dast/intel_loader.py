"""SAST intel loader — transforms SAST findings into DAST attack instructions.

Reads the intel.json produced by `naviprobe sast scan --export-intel` and
generates targeted prompts for each DAST kill chain phase:

  - Recon agent:       endpoint list to verify + service fingerprints
  - Application agent: per-endpoint attack plan with payloads and sink types
  - Chaining agent:    cross-endpoint relationships + secrets for multi-step attacks

The loader doesn't just dump raw data — it structures it as actionable
instructions that tell each agent exactly what to do. This is the bridge
between "SAST found a tainted parameter" and "DAST, try this payload here."

Usage:
    loader = IntelLoader("intel.json")
    recon_context = loader.for_recon()
    app_context = loader.for_application()
    chain_context = loader.for_chaining()
"""

from __future__ import annotations

import logging

from naviprobe.sast.export import (
    EndpointIntel,
    SASTIntelPackage,
    load_intel_json,
)

logger = logging.getLogger(__name__)


# Maps sink types to DAST attack strategies
SINK_TO_ATTACK_STRATEGY: dict[str, dict[str, str]] = {
    "sql_query": {
        "attack": "SQL Injection",
        "technique": "Inject SQL tautologies, UNION queries, and time-based blind payloads into the tainted parameter.",
        "confirm": "Look for: all records returned (auth bypass), error messages with SQL syntax, or response time differences.",
    },
    "os_command": {
        "attack": "Command Injection",
        "technique": "Inject shell metacharacters (;, |, &&, ``) and command substitution into the tainted parameter.",
        "confirm": "Look for: command output in response, DNS callback, or time delay from sleep/ping.",
    },
    "html_output": {
        "attack": "Cross-Site Scripting (XSS)",
        "technique": "Inject HTML/JS payloads (<script>, event handlers, SVG) into the tainted parameter.",
        "confirm": "Look for: injected payload reflected in response body without encoding.",
    },
    "file_read": {
        "attack": "Path Traversal / LFI",
        "technique": "Inject directory traversal sequences (../, ....//,  %2e%2e/) to read sensitive files.",
        "confirm": "Look for: file contents in response (/etc/passwd, package.json, .env).",
    },
    "file_write": {
        "attack": "Arbitrary File Write",
        "technique": "Inject path traversal in file upload/write parameters to write outside intended directory.",
        "confirm": "Look for: success response + ability to access the written file.",
    },
    "http_request": {
        "attack": "Server-Side Request Forgery (SSRF)",
        "technique": "Inject internal URLs (http://localhost, http://169.254.169.254) into the tainted parameter.",
        "confirm": "Look for: internal service responses, cloud metadata, or different response timing.",
    },
    "code_eval": {
        "attack": "Code Injection",
        "technique": "Inject language-specific expressions (Python: __import__, Node: require) into the parameter.",
        "confirm": "Look for: evaluated expression result in response.",
    },
    "insecure_deserialization": {
        "attack": "Insecure Deserialization",
        "technique": "Send crafted serialized objects (pickle, Java serialized, JSON with __proto__).",
        "confirm": "Look for: unexpected behavior, command execution, or prototype pollution.",
    },
}


class IntelLoader:
    """Loads SAST intel and generates per-agent attack context.

    Each method returns a formatted string that gets injected into the
    agent's task prompt. The format is designed to be token-efficient
    while giving the agent everything it needs to attack.
    """

    def __init__(self, intel_path: str | None = None, intel: SASTIntelPackage | None = None) -> None:
        """Load intel from a file path or accept a pre-loaded package.

        Args:
            intel_path: Path to intel.json from SAST export
            intel: Pre-loaded SASTIntelPackage (for programmatic use)
        """
        if intel is not None:
            self.intel = intel
        elif intel_path:
            from pathlib import Path
            if not Path(intel_path).expanduser().is_file():
                logger.warning(
                    "SAST intel file not found: %s — running DAST in discovery "
                    "mode (no armed endpoints). Check the SAST run wrote it "
                    "(use an absolute --export-intel path) or omit --sast-intel.",
                    intel_path,
                )
                self.intel = SASTIntelPackage()
            else:
                try:
                    self.intel = load_intel_json(intel_path)
                except Exception as e:
                    logger.warning(
                        "Failed to load SAST intel from %s (%s) — running DAST "
                        "in discovery mode.", intel_path, e,
                    )
                    self.intel = SASTIntelPackage()
        else:
            self.intel = SASTIntelPackage()

        logger.info(
            f"Intel loaded: {self.intel.total_endpoints} endpoints, "
            f"{self.intel.total_tainted_params} tainted params, "
            f"{len(self.intel.secrets)} secrets, "
            f"{len(self.intel.vulnerable_deps)} vulnerable deps"
        )

    @property
    def has_intel(self) -> bool:
        return self.intel.total_endpoints > 0 or len(self.intel.secrets) > 0

    @property
    def endpoint_count(self) -> int:
        return self.intel.total_endpoints

    @property
    def summary(self) -> str:
        """One-line summary for CLI display."""
        parts = []
        if self.intel.total_endpoints:
            parts.append(f"{self.intel.total_endpoints} endpoints")
        if self.intel.total_tainted_params:
            parts.append(f"{self.intel.total_tainted_params} tainted params")
        if self.intel.secrets:
            parts.append(f"{len(self.intel.secrets)} secrets")
        if self.intel.vulnerable_deps:
            parts.append(f"{len(self.intel.vulnerable_deps)} vulnerable deps")
        return ", ".join(parts) if parts else "no intel"

    # ─── Per-agent context builders ──────────────────────────────────────────

    def for_recon(self) -> str:
        """Generate context for the Recon agent.

        Gives the agent a list of endpoints to verify exist on the live target,
        plus any discovered services/ports from SAST analysis.
        """
        if not self.has_intel:
            return "No SAST intel available. Discover endpoints from scratch."

        lines = [
            "SAST INTELLIGENCE — Endpoints to verify on the live target:",
            f"SAST found {self.intel.total_endpoints} endpoints with potential vulnerabilities.",
            "Verify each endpoint exists and is reachable before passing to the Application phase.",
            "",
        ]

        for ep in self.intel.endpoints:
            severity_tag = f"[{ep.severity.upper()}]"
            lc_tag = " [LOW CONFIDENCE — SAST-rejected, verify last]" if ep.low_confidence else ""
            attack_types = ", ".join(ep.attack_classes) if ep.attack_classes else "unknown"
            lines.append(f"  {severity_tag} {ep.endpoint}{lc_tag}")
            lines.append(f"    Attack types: {attack_types}")
            lines.append(f"    Tainted params: {', '.join(p.param_name for p in ep.tainted_params)}")
            lines.append("")

        if self.intel.secrets:
            lines.append("Discovered secrets (may be useful for authentication):")
            for secret in self.intel.secrets:
                lines.append(f"  - {secret.secret_type} in {secret.file_path}")
            lines.append("")

        return "\n".join(lines)

    def for_application(self) -> str:
        """Generate context for the Application agent.

        Gives the agent per-endpoint attack plans: which parameter to inject,
        what sink it hits, which payloads to try, and how to confirm exploitation.
        Each target includes the exact HTTP request shape so the agent can
        construct it without guessing.
        """
        if not self.has_intel:
            return "No SAST intel available. Run standard OWASP attack patterns."

        lines = [
            "SAST INTELLIGENCE — Per-endpoint attack plan:",
            f"SAST analyzed the source code and found {self.intel.total_endpoints} "
            f"endpoints with {self.intel.total_tainted_params} tainted parameters.",
            "",
            "ATTACK EACH TARGET BELOW. For each one:",
            "  1. Construct the HTTP request with the payload in the tainted parameter",
            "  2. Send it via http_request",
            "  3. Check the response against the confirmation pattern",
            "  4. record_finding IMMEDIATELY if confirmed",
            "",
        ]

        for i, ep in enumerate(self.intel.endpoints, 1):
            method, path = ep.method or "GET", ep.path or ""
            lines.append(f"{'─' * 50}")
            lc_tag = " — LOW CONFIDENCE (SAST validator rejected; test last)" if ep.low_confidence else ""
            lines.append(f"TARGET {i}: {ep.endpoint} [{ep.severity.upper()}]{lc_tag}")
            if ep.low_confidence:
                lines.append(
                    "  NOTE: SAST rejected this as a likely false positive. Only test if "
                    "budget remains after the real targets. If you DO confirm it, that's "
                    "high-value — it means the static analysis was wrong."
                )

            # Per-parameter attack instructions with request shape
            for param in ep.tainted_params:
                sink = param.sink_type
                strategy = SINK_TO_ATTACK_STRATEGY.get(sink, {})
                source = param.source  # query, body, path

                lines.append(f"  Tainted param: {param.param_name} (from {source})")
                lines.append(f"  Flows into: {sink} at {param.sink_file}:{param.sink_line}")

                if strategy:
                    lines.append(f"  Attack type: {strategy['attack']}")
                    lines.append(f"  How to confirm: {strategy['confirm']}")

                # Show the exact request shape
                if source == "query":
                    lines.append(f"  Send as: GET {path}?{param.param_name}=<PAYLOAD>")
                elif source == "body":
                    lines.append(f'  Send as: {method} {path} body: {{"{param.param_name}":"<PAYLOAD>"}}')
                elif source == "path":
                    lines.append(f"  Send as: {method} {path} (inject payload in path segment)")

            # Suggested payloads from SAST
            if ep.suggested_payloads:
                lines.append("  Payloads (try in order):")
                for payload in ep.suggested_payloads[:5]:
                    lines.append(f"    {payload}")

            # SAST finding IDs for correlation
            if ep.finding_ids:
                lines.append(f"  sast_finding_id: {ep.finding_ids[0]}")
                lines.append("  (pass this in record_finding to link SAST↔DAST)")

            lines.append("")

        # Add secrets that might be useful during exploitation
        if self.intel.secrets:
            lines.append(f"{'─' * 50}")
            lines.append("SECRETS FROM SOURCE CODE (try as credentials):")
            for secret in self.intel.secrets:
                lines.append(f"  {secret.secret_type}: {secret.description}")
                lines.append(f"    Found in: {secret.file_path}:{secret.line_number}")
            lines.append("")

        # Non-endpoint weaknesses (weak crypto, etc.) — context, not direct targets.
        weaknesses = getattr(self.intel, "weaknesses", None) or []
        if weaknesses:
            lines.append(f"{'─' * 50}")
            lines.append("KNOWN WEAKNESSES FROM SAST (context — may enable attacks below):")
            for w in weaknesses:
                lines.append(f"  [{w.category}] {w.title} ({w.file_path}:{w.line_number})")
                if w.note:
                    lines.append(f"    → {w.note}")
            lines.append("")

        return "\n".join(lines)

    def for_chaining(self) -> str:
        """Generate context for the Chaining agent.

        Gives the agent the full picture: all endpoints, secrets, and
        dependencies to find multi-step attack paths.
        """
        if not self.has_intel:
            return "No SAST intel available. Look for chaining opportunities from DAST findings."

        lines = [
            "SAST INTELLIGENCE — Chaining opportunities:",
            "",
            "Look for multi-step attacks that combine vulnerabilities across endpoints.",
            "Common chains: LFI → config file → credentials → authenticated attack,",
            "               SQLi → data dump → credential reuse → admin access,",
            "               SSRF → internal service → pivot to database.",
            "",
        ]

        # Group endpoints by attack class for chaining analysis
        by_class: dict[str, list[EndpointIntel]] = {}
        for ep in self.intel.endpoints:
            for cls in ep.attack_classes:
                by_class.setdefault(cls, []).append(ep)

        if by_class:
            lines.append("Endpoints by attack class:")
            for cls, eps in by_class.items():
                ep_list = ", ".join(ep.endpoint for ep in eps[:5])
                lines.append(f"  {cls}: {ep_list}")
            lines.append("")

        # Secrets that could be used in chained attacks
        if self.intel.secrets:
            lines.append("Secrets found in source (try as credentials):")
            for secret in self.intel.secrets:
                lines.append(f"  - {secret.secret_type}: {secret.description}")
            lines.append("")

        # Vulnerable deps with runtime impact
        if self.intel.vulnerable_deps:
            lines.append("Vulnerable dependencies (may have runtime exploits):")
            for dep in self.intel.vulnerable_deps:
                lines.append(f"  - {dep.package} {dep.version}: {dep.cve_id}")
            lines.append("")

        # Chaining hints based on what's available
        chains = _suggest_chains(self.intel)
        if chains:
            lines.append("Suggested attack chains to try:")
            for chain in chains:
                lines.append(f"  → {chain}")
            lines.append("")

        return "\n".join(lines)

    def for_agent(self, agent_name: str) -> str:
        """Get intel context for a specific agent by name."""
        dispatch = {
            "recon": self.for_recon,
            "recon_agent": self.for_recon,
            "application": self.for_application,
            "application_agent": self.for_application,
            "chaining": self.for_chaining,
            "chaining_agent": self.for_chaining,
        }
        builder = dispatch.get(agent_name.lower())
        if builder:
            return builder()
        return f"No intel context defined for agent: {agent_name}"


def _suggest_chains(intel: SASTIntelPackage) -> list[str]:
    """Generate chaining suggestions based on available intel."""
    chains = []
    attack_classes = set()
    for ep in intel.endpoints:
        attack_classes.update(ep.attack_classes)

    has_secrets = len(intel.secrets) > 0
    has_lfi = "path_traversal" in attack_classes
    has_sqli = "sql_injection" in attack_classes
    has_ssrf = "ssrf" in attack_classes
    has_xss = "xss" in attack_classes
    has_cmdi = "command_injection" in attack_classes

    if has_lfi and has_secrets:
        chains.append(
            "LFI → read .env or config file → extract credentials → "
            "authenticate as admin → access restricted endpoints"
        )

    if has_lfi:
        chains.append(
            "LFI → read /etc/passwd or package.json → information disclosure → "
            "use disclosed info to target other endpoints"
        )

    if has_sqli:
        chains.append(
            "SQLi → dump user table → extract admin credentials → "
            "login as admin → access admin-only features"
        )

    if has_sqli and has_xss:
        chains.append(
            "SQLi → extract user data → stored XSS via profile update → "
            "session hijacking chain"
        )

    if has_ssrf:
        chains.append(
            "SSRF → probe internal services (localhost, 169.254.169.254) → "
            "cloud metadata or internal API access"
        )

    if has_cmdi:
        chains.append(
            "Command injection → reverse shell or file read → "
            "pivot to internal network or read sensitive data"
        )

    if has_secrets:
        secret_types = [s.secret_type for s in intel.secrets]
        if any("jwt" in st.lower() for st in secret_types):
            chains.append(
                "Hardcoded JWT secret → forge admin token → "
                "access all authenticated endpoints"
            )
        if any("db" in st.lower() or "password" in st.lower() for st in secret_types):
            chains.append(
                "Hardcoded DB password → direct database access → "
                "dump all tables"
            )

    return chains
