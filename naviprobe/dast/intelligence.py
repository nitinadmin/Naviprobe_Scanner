"""DAST Intelligence Engine — strategic attack planning from SAST intel.

This is the brain between SAST output and DAST execution. Instead of always
running recon → application → chaining in a fixed order, the engine analyzes
the SAST intelligence and decides:

  1. WHICH agents to run (skip recon if SAST already mapped endpoints)
  2. In WHAT ORDER (prioritize by exploitability and chain potential)
  3. WHICH exploits are likely to CHAIN (SQLi that dumps creds → auth bypass)
  4. HOW to allocate the token budget across agents

As SAST grows to 6-7 agents (injection tracer, secrets scanner, dependency
auditor, auth analyzer, crypto auditor, access-control checker, etc.), the
intel becomes richer and the planning becomes more valuable. A secrets finding
plus a path-traversal finding is a chain: read the config, extract the secret,
authenticate. The engine detects these opportunities and orders the attack to
exploit them.

Design:
  - Deterministic scoring (not LLM) for the plan skeleton — fast, cheap, testable
  - The LLM agents still do the actual exploitation; the engine decides strategy
  - Output is an AttackPlan that the orchestrator executes
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from enum import Enum

from naviprobe.sast.export import (
    SASTIntelPackage,
)

logger = logging.getLogger(__name__)


# ─── Attack capability taxonomy ──────────────────────────────────────────────
# Each sink type maps to what an exploit of it YIELDS — this is what makes
# chaining possible. If an exploit yields credentials, and another attack
# consumes credentials, they chain.

class Yield(str, Enum):
    """What exploiting a vulnerability produces — the currency of chaining."""
    DATA_READ = "data_read"          # can read arbitrary data (SQLi SELECT, LFI)
    CREDENTIALS = "credentials"      # extracts passwords/tokens/keys
    FILE_CONTENTS = "file_contents"  # reads files (may contain secrets)
    CODE_EXEC = "code_exec"          # runs code/commands
    AUTH_BYPASS = "auth_bypass"      # bypasses authentication
    INTERNAL_ACCESS = "internal"     # reaches internal services (SSRF)
    SESSION = "session"              # hijacks/forges sessions


# What each sink type yields when exploited
SINK_YIELDS: dict[str, list[Yield]] = {
    "sql_query": [Yield.DATA_READ, Yield.CREDENTIALS, Yield.AUTH_BYPASS],
    "os_command": [Yield.CODE_EXEC, Yield.FILE_CONTENTS],
    "file_read": [Yield.FILE_CONTENTS, Yield.CREDENTIALS],
    "file_write": [Yield.CODE_EXEC],
    "html_output": [Yield.SESSION],
    "http_request": [Yield.INTERNAL_ACCESS],
    "code_eval": [Yield.CODE_EXEC],
    "deserialization": [Yield.CODE_EXEC],
    "access_control": [Yield.DATA_READ, Yield.AUTH_BYPASS],   # IDOR reads others' data / bypasses authz
    "broken_auth": [Yield.AUTH_BYPASS, Yield.CREDENTIALS],    # forge/brute → creds / bypass
    "ldap_query": [Yield.AUTH_BYPASS, Yield.DATA_READ],
    "xpath_query": [Yield.DATA_READ],
}

# What each attack CONSUMES — if a prior exploit yields this, this attack is armed
SINK_CONSUMES: dict[str, list[Yield]] = {
    "sql_query": [],                              # needs nothing
    "os_command": [],
    "file_read": [],
    "http_request": [Yield.INTERNAL_ACCESS],      # SSRF chains to more internal
    "broken_auth": [Yield.CREDENTIALS, Yield.AUTH_BYPASS],  # armed by leaked creds / forgeable tokens
    # "auth_endpoint" is synthetic — consumes credentials to bypass auth
    "auth_endpoint": [Yield.CREDENTIALS, Yield.AUTH_BYPASS],
}

# Base exploitability score per sink type (0-100) — how likely a real exploit
EXPLOITABILITY: dict[str, int] = {
    "sql_query": 85,
    "os_command": 90,
    "file_read": 75,
    "code_eval": 90,
    "deserialization": 70,
    "http_request": 60,
    "html_output": 55,
    "file_write": 65,
    "access_control": 70,   # IDOR — high value, DAST-confirmable
    "broken_auth": 65,
    "ldap_query": 50,
    "xpath_query": 45,
}


# ─── Plan data structures ────────────────────────────────────────────────────

@dataclass
class AttackStep:
    """A single step in the attack plan."""
    order: int
    endpoint: str
    method: str
    sink_type: str
    attack_class: str
    exploitability: int              # 0-100
    yields: list[str]                # what this produces if it works
    payloads: list[str]
    sast_finding_ids: list[str]
    tainted_params: list[str]
    rationale: str = ""              # why this step is ordered here


@dataclass
class ChainOpportunity:
    """A detected multi-step attack chain."""
    name: str
    steps: list[str]                 # endpoint sequence
    yield_flow: list[str]            # what flows between steps
    impact: str                      # what the chain achieves
    confidence: int                  # 0-100
    priority: int                    # higher = attack first


@dataclass
class AgentPlan:
    """Plan for a single DAST agent."""
    agent: str
    should_run: bool
    reason: str
    priority: int                    # execution order
    budget_share: float              # fraction of token budget (0-1)
    focus_endpoints: list[str] = field(default_factory=list)


@dataclass
class AttackPlan:
    """Complete strategic attack plan produced by the intelligence engine."""
    agents: list[AgentPlan]
    steps: list[AttackStep]
    chains: list[ChainOpportunity]
    skip_recon: bool
    summary: str
    total_exploitability: int        # aggregate score
    available_yields: list[str]      # all yields available across the surface

    def agents_to_run(self) -> list[str]:
        """Ordered list of agent names to execute."""
        runnable = [a for a in self.agents if a.should_run]
        runnable.sort(key=lambda a: a.priority)
        return [a.agent for a in runnable]

    def budget_for(self, agent: str) -> float:
        """Get the budget share for a specific agent."""
        for a in self.agents:
            if a.agent == agent:
                return a.budget_share
        return 0.0


# ─── The Intelligence Engine ─────────────────────────────────────────────────

class IntelligenceEngine:
    """Analyzes SAST intel and produces a strategic DAST attack plan.

    The engine scores each endpoint's exploitability, detects chain
    opportunities based on what exploits yield vs consume, and decides
    which agents to run and in what order.
    """

    def __init__(self, intel: SASTIntelPackage | None):
        self.intel = intel
        self.has_intel = intel is not None and intel.total_endpoints > 0

    def plan(self, exploitation_level: int = 2) -> AttackPlan:
        """Produce the complete attack plan.

        Args:
            exploitation_level: 1=detect, 2=safe exploit, 3=full chain.
                Level 3 enables aggressive chaining.
        """
        if not self.has_intel:
            return self._blind_plan()

        # 1. Score and order individual attack steps
        steps = self._build_steps()

        # 2. Compute available yields across the whole surface
        available_yields = self._compute_available_yields(steps)

        # 3. Detect chain opportunities
        chains = self._detect_chains(steps, exploitation_level)

        # 4. Decide which agents to run
        agents = self._plan_agents(steps, chains, exploitation_level)

        # 5. Determine if recon can be skipped
        skip_recon = self._can_skip_recon()

        total_exploit = sum(s.exploitability for s in steps)
        summary = self._build_summary(steps, chains, skip_recon)

        return AttackPlan(
            agents=agents,
            steps=steps,
            chains=chains,
            skip_recon=skip_recon,
            summary=summary,
            total_exploitability=total_exploit,
            available_yields=[y.value for y in available_yields],
        )

    def _build_steps(self) -> list[AttackStep]:
        """Score each endpoint and build ordered attack steps."""
        steps: list[AttackStep] = []

        for ep in self.intel.endpoints:
            # Get the highest-exploitability sink for this endpoint
            sink_scores = [(s, EXPLOITABILITY.get(s, 40)) for s in ep.sink_types]
            if not sink_scores:
                continue
            sink_scores.sort(key=lambda x: x[1], reverse=True)
            primary_sink, base_score = sink_scores[0]

            # Boost score by severity and confidence signals
            severity_boost = {"critical": 15, "high": 10, "medium": 5, "low": 0}.get(
                ep.severity, 0
            )
            score = min(100, base_score + severity_boost)

            # Collect yields from all sinks on this endpoint
            yields: list[Yield] = []
            for sink in ep.sink_types:
                yields.extend(SINK_YIELDS.get(sink, []))
            yields = list(dict.fromkeys(yields))  # dedupe, preserve order

            steps.append(AttackStep(
                order=0,  # set after sorting
                endpoint=ep.endpoint,
                method=ep.method,
                sink_type=primary_sink,
                attack_class=ep.attack_classes[0] if ep.attack_classes else "unknown",
                exploitability=score,
                yields=[y.value for y in yields],
                payloads=ep.suggested_payloads[:5],
                sast_finding_ids=ep.finding_ids,
                tainted_params=[p.param_name for p in ep.tainted_params],
            ))

        # Order by exploitability descending — attack the surest wins first,
        # but push credential-yielding attacks earlier since they enable chains
        def sort_key(s: AttackStep) -> tuple:
            yields_creds = Yield.CREDENTIALS.value in s.yields or Yield.FILE_CONTENTS.value in s.yields
            return (yields_creds, s.exploitability)

        steps.sort(key=sort_key, reverse=True)

        # Assign order and rationale
        for i, step in enumerate(steps, 1):
            step.order = i
            if Yield.CREDENTIALS.value in step.yields:
                step.rationale = "High priority: may yield credentials for chaining"
            elif Yield.CODE_EXEC.value in step.yields:
                step.rationale = "High impact: code execution"
            elif step.exploitability >= 80:
                step.rationale = "High exploitability"
            else:
                step.rationale = "Standard attack surface"

        return steps

    def _compute_available_yields(self, steps: list[AttackStep]) -> list[Yield]:
        """What can the whole attack surface produce?"""
        all_yields: list[Yield] = []
        for step in steps:
            for y in step.yields:
                try:
                    all_yields.append(Yield(y))
                except ValueError:
                    pass
        # Add secrets as available credentials
        if self.intel.secrets:
            all_yields.append(Yield.CREDENTIALS)
        # A weak/hardcoded crypto secret means tokens may be forgeable → auth bypass
        weaknesses = getattr(self.intel, "weaknesses", None) or []
        if any(w.category == "weak_crypto" for w in weaknesses):
            all_yields.append(Yield.AUTH_BYPASS)
        return list(dict.fromkeys(all_yields))

    def _detect_chains(self, steps: list[AttackStep], level: int) -> list[ChainOpportunity]:
        """Detect multi-step attack chains from yield→consume relationships.

        A chain exists when one exploit YIELDS something another CONSUMES,
        or when a yield enables a synthetic follow-on (e.g. credentials →
        authenticate → access protected endpoints).
        """
        chains: list[ChainOpportunity] = []

        # Index steps by what they yield
        credential_sources = [s for s in steps if Yield.CREDENTIALS.value in s.yields]
        # Prefer actual file_read sinks; command-exec can also read files but
        # gets its own chain below
        file_sources = [s for s in steps if s.sink_type == "file_read"]
        if not file_sources:
            file_sources = [s for s in steps if Yield.FILE_CONTENTS.value in s.yields]
        ssrf_sources = [s for s in steps if Yield.INTERNAL_ACCESS.value in s.yields]
        code_exec = [s for s in steps if Yield.CODE_EXEC.value in s.yields]

        # ── Chain 1: Credential extraction → auth bypass → data access ──
        if credential_sources:
            src = credential_sources[0]
            chains.append(ChainOpportunity(
                name="Credential dump → account takeover",
                steps=[src.endpoint, "authenticate with extracted creds", "access protected resources"],
                yield_flow=["credentials", "session", "data_read"],
                impact="Full account takeover: dump user table, authenticate as admin, access all protected endpoints",
                confidence=min(90, src.exploitability),
                priority=100,
            ))

        # ── Chain 2: File read → secret extraction → authenticated access ──
        if file_sources:
            fsrc = file_sources[0]
            secret_note = ""
            if self.intel.secrets:
                secret_note = f" SAST found {len(self.intel.secrets)} secrets in source — read config files to extract them."
            chains.append(ChainOpportunity(
                name="File read → secret extraction → lateral movement",
                steps=[fsrc.endpoint, "read .env/config files", "use extracted secrets"],
                yield_flow=["file_contents", "credentials", "internal"],
                impact=f"Read application config, extract DB passwords / API keys / JWT secrets, then connect directly or forge tokens.{secret_note}",
                confidence=min(85, fsrc.exploitability),
                priority=90,
            ))

        # ── Chain 3: SSRF → internal service → cloud metadata ──
        if ssrf_sources:
            src = ssrf_sources[0]
            chains.append(ChainOpportunity(
                name="SSRF → internal services → cloud metadata",
                steps=[src.endpoint, "probe internal network", "hit cloud metadata endpoint"],
                yield_flow=["internal", "internal", "credentials"],
                impact="Reach internal-only services, then hit cloud metadata (169.254.169.254) to steal IAM credentials",
                confidence=min(75, src.exploitability),
                priority=80,
            ))

        # ── Chain 4: Code exec → full compromise ──
        if code_exec and level >= 3:
            src = code_exec[0]
            chains.append(ChainOpportunity(
                name="Command execution → full compromise",
                steps=[src.endpoint, "read sensitive files", "enumerate environment", "establish persistence"],
                yield_flow=["code_exec", "file_contents", "credentials", "internal"],
                impact="Arbitrary command execution — read any file, extract all secrets, map internal network",
                confidence=min(95, src.exploitability),
                priority=110,
            ))

        # ── Chain 5: Weak crypto secret → forge token → auth bypass ──
        weaknesses = getattr(self.intel, "weaknesses", None) or []
        crypto_weaknesses = [w for w in weaknesses if w.category == "weak_crypto"]
        auth_targets = [s for s in steps if s.sink_type in ("broken_auth", "access_control")]
        if crypto_weaknesses:
            first = crypto_weaknesses[0]
            target_ep = auth_targets[0].endpoint if auth_targets else "any authenticated endpoint"
            chains.append(ChainOpportunity(
                name="Weak crypto secret → forge token → auth bypass",
                steps=[f"{first.file_path}:{first.line_number} (weak secret)",
                       "forge or predict a valid token", target_ep],
                yield_flow=["credentials", "auth_bypass", "data_read"],
                impact=(f"SAST flagged weak/hardcoded crypto ({first.title}). If it signs JWTs/sessions, "
                        f"forge an admin token and reach protected functionality without credentials."),
                confidence=70,
                priority=95,
            ))

        # ── Chain 6: IDOR → enumerate → mass data exposure ──
        idor_sources = [s for s in steps if s.sink_type == "access_control"]
        if idor_sources:
            src = idor_sources[0]
            chains.append(ChainOpportunity(
                name="IDOR → object enumeration → mass data exposure",
                steps=[src.endpoint, "swap the object id for another user's",
                       "enumerate ids to dump all records"],
                yield_flow=["data_read", "data_read", "data_read"],
                impact="Access other users' objects by changing the id, then enumerate ids to exfiltrate all records.",
                confidence=min(80, src.exploitability),
                priority=85,
            ))

        chains.sort(key=lambda c: c.priority, reverse=True)
        return chains

    def _plan_agents(
        self, steps: list[AttackStep], chains: list[ChainOpportunity], level: int
    ) -> list[AgentPlan]:
        """Decide which agents to run, order, and budget allocation."""
        agents: list[AgentPlan] = []

        # ── Recon agent ──
        # Recon ALWAYS runs, even when SAST mapped the surface: it's the only
        # agent that discovers endpoints SAST couldn't see (routes not in the
        # analyzed source, runtime-only endpoints) — the source of DAST-only
        # findings. When SAST already provided a map, recon runs lighter (less
        # budget) and focuses on discovering the gaps rather than re-mapping.
        light_recon = self._can_skip_recon()
        agents.append(AgentPlan(
            agent="recon_agent",
            should_run=True,
            reason=(
                "SAST mapped the known endpoints — light recon to DISCOVER what "
                "SAST missed (DAST-only surface)"
                if light_recon else
                "Verify endpoints and discover any SAST missed"
            ),
            priority=1,
            budget_share=0.10 if light_recon else 0.20,
            focus_endpoints=[s.endpoint for s in steps[:10]],
        ))

        # ── Application agent — always runs, gets the biggest share ──
        # More budget when there are many high-value targets
        high_value = [s for s in steps if s.exploitability >= 75]
        app_budget = 0.55 if chains else 0.65
        agents.append(AgentPlan(
            agent="application_agent",
            should_run=True,
            reason=(
                f"Exploit {len(steps)} endpoints ({len(high_value)} high-value). "
                f"Priority targets first."
            ),
            priority=2,
            budget_share=app_budget,
            focus_endpoints=[s.endpoint for s in steps[:15]],
        ))

        # ── Chaining agent — only run if there are chains to build ──
        has_chains = len(chains) > 0
        chain_budget = 0.35 if light_recon else 0.25
        agents.append(AgentPlan(
            agent="chaining_agent",
            should_run=has_chains,
            reason=(
                f"{len(chains)} chain opportunities detected — "
                f"{chains[0].name if chains else ''}"
                if has_chains else
                "No chain opportunities — single-step exploits only"
            ),
            priority=3,
            budget_share=chain_budget if has_chains else 0.0,
            focus_endpoints=[c.steps[0] for c in chains],
        ))

        # Normalize budget shares to sum to 1.0 across running agents
        running = [a for a in agents if a.should_run]
        total = sum(a.budget_share for a in running)
        if total > 0:
            for a in running:
                a.budget_share = round(a.budget_share / total, 3)

        return agents

    def _can_skip_recon(self) -> bool:
        """Recon can be skipped if SAST provided a rich endpoint map."""
        if not self.has_intel:
            return False
        # Skip recon if SAST gave us 3+ endpoints with tainted params
        endpoints_with_params = [
            ep for ep in self.intel.endpoints if ep.tainted_params
        ]
        return len(endpoints_with_params) >= 3

    def _blind_plan(self) -> AttackPlan:
        """Fallback plan when there's no SAST intel — discover from scratch."""
        agents = [
            AgentPlan("recon_agent", True, "No SAST intel — full discovery required", 1, 0.30),
            AgentPlan("application_agent", True, "Probe discovered endpoints with generic payloads", 2, 0.50),
            AgentPlan("chaining_agent", True, "Look for chains among any findings", 3, 0.20),
        ]
        return AttackPlan(
            agents=agents,
            steps=[],
            chains=[],
            skip_recon=False,
            summary="No SAST intel available — running full discovery-based scan.",
            total_exploitability=0,
            available_yields=[],
        )

    def _build_summary(
        self, steps: list[AttackStep], chains: list[ChainOpportunity], skip_recon: bool
    ) -> str:
        """Human-readable summary of the plan."""
        lines = [
            f"Intelligence Engine analyzed {len(steps)} attack targets.",
        ]
        if steps:
            top = steps[0]
            lines.append(
                f"Highest-value target: {top.endpoint} "
                f"({top.attack_class}, exploitability {top.exploitability}/100)."
            )
        if chains:
            lines.append(f"Detected {len(chains)} chain opportunities:")
            for c in chains[:3]:
                lines.append(f"  • {c.name} (confidence {c.confidence}%)")
        else:
            lines.append("No multi-step chains detected — single-step exploits.")
        if skip_recon:
            lines.append("Recon runs light — SAST mapped the known surface; recon focuses on discovering what SAST missed (DAST-only).")
        return "\n".join(lines)

    def for_application_agent(self, plan: AttackPlan, max_steps: int = 20) -> str:
        """Render the prioritized attack sequence for the application agent.

        This is the fix that makes the engine's ranking actually steer the
        exploitation phase: the agent attacks in the engine's order (surest wins
        and credential/file-yielding targets first, because those arm chains),
        with per-step payloads, tainted params, rationale, and a marker on any
        endpoint that starts a detected chain.
        """
        if not plan.steps:
            return (
                "No SAST-derived attack plan. Probe discovered endpoints with "
                "generic OWASP payloads, hardest-hitting classes first."
            )

        # Map chain-start endpoint -> the chain it kicks off, so we can tell the
        # agent to harvest the yield here before moving on.
        chain_start: dict[str, ChainOpportunity] = {}
        for c in plan.chains:
            if c.steps:
                chain_start.setdefault(c.steps[0], c)

        lines = [
            "The Intelligence Engine ranked the attack surface by exploitability and",
            "chain potential. ATTACK IN THIS EXACT ORDER. Early targets either give the",
            "surest wins or produce data (credentials, file contents) that ARMS later",
            "steps — when a step yields credentials/files, harvest them and carry them",
            "forward. Record every confirmed exploit immediately.",
            "",
        ]

        for step in plan.steps[:max_steps]:
            hv = "[HIGH-VALUE] " if step.exploitability >= 75 else ""
            lines.append(
                f"STEP {step.order} — {hv}{step.endpoint}  "
                f"(exploitability {step.exploitability}/100)"
            )
            lines.append(
                f"  Sink: {step.sink_type}   Attack: {step.attack_class}"
                + (f"   Params: {', '.join(step.tainted_params)}" if step.tainted_params else "")
            )
            if step.rationale:
                lines.append(f"  Why here: {step.rationale}")
            if step.yields:
                lines.append(f"  Yields if it works: {', '.join(step.yields)}")
            if step.payloads:
                lines.append("  Payloads to try (in order):")
                for p in step.payloads[:5]:
                    lines.append(f"    - {p}")
            chain = chain_start.get(step.endpoint)
            if chain:
                lines.append(
                    f"  ★ CHAIN START: \"{chain.name}\" (confidence {chain.confidence}%). "
                    f"Harvest {chain.yield_flow[0] if chain.yield_flow else 'the yield'} here, "
                    f"then feed it forward: {' → '.join(chain.steps)}."
                )
            lines.append("")

        if len(plan.steps) > max_steps:
            lines.append(f"  ... and {len(plan.steps) - max_steps} lower-priority targets (see full detail below).")
        return "\n".join(lines)

    def for_chaining_agent(self, plan: AttackPlan) -> str:
        """Generate targeted chaining instructions from detected chains.

        This feeds the chaining agent a specific, pre-analyzed set of
        chains to execute rather than asking it to discover them blind.
        """
        if not plan.chains:
            return "No pre-analyzed chains. Look for chaining opportunities among confirmed exploits."

        lines = [
            "The Intelligence Engine pre-analyzed these chain opportunities from SAST intel.",
            "Execute each chain that has a confirmed exploit at its starting point:",
            "",
        ]
        for i, chain in enumerate(plan.chains, 1):
            lines.append(f"CHAIN {i}: {chain.name} (confidence {chain.confidence}%, priority {chain.priority})")
            lines.append(f"  Steps: {' → '.join(chain.steps)}")
            lines.append(f"  Data flow: {' → '.join(chain.yield_flow)}")
            lines.append(f"  Impact: {chain.impact}")
            lines.append("")
        return "\n".join(lines)
