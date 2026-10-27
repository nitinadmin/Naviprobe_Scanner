"""Context Manager — keeps agent conversation history bounded.

The problem: every tool call appends the assistant message + the full tool
observation to the conversation. Over 25 iterations, this grows to hundreds of
KB, gets re-sent on every LLM call (cost + latency), and eventually overflows
the context window — at which point the model starts dropping earlier content
and hallucinating.

The solution: a sliding window over the conversation. Keep the system prompt and
the most recent N turns verbatim (the agent needs recent detail to act), and
compress everything older into a running digest of facts and findings. The agent
never loses the important conclusions, but stops carrying the full text of every
file it read ten steps ago.

This is deterministic compaction — no extra LLM calls. The digest is built from
what the agent already recorded (findings, key observations) rather than
re-summarizing with the model.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


# Rough token estimate: ~4 chars per token for English + code
CHARS_PER_TOKEN = 4


def estimate_tokens(text: str) -> int:
    """Cheap token estimate from character count."""
    return len(text) // CHARS_PER_TOKEN


def estimate_messages_tokens(messages: list[dict]) -> int:
    """Estimate total tokens across a message list."""
    return sum(estimate_tokens(m.get("content", "")) for m in messages)


@dataclass
class ContextConfig:
    """Configuration for context window management."""
    # Target ceiling for conversation tokens (leaves room for response).
    # Claude models have 200K context; we keep the working set well under.
    max_context_tokens: int = 120_000
    # Number of recent turn-pairs (assistant + tool result) to keep verbatim
    recent_turns_to_keep: int = 6
    # When to trigger compaction (fraction of max). Lower = compact sooner =
    # smaller per-call input, which matters because every turn re-sends the
    # whole conversation. 0.55 keeps the working set ~66k instead of ~90k.
    compact_threshold: float = 0.55
    # Max chars for a single tool observation before it's truncated. A single
    # file read or search rarely needs more than this to judge a vuln.
    max_observation_chars: int = 7_000


@dataclass
class ContextManager:
    """Manages an agent's conversation history to stay within context limits.

    Usage in the runner:
        ctx = ContextManager(config)
        # after each tool result:
        messages = ctx.compact_if_needed(messages)
    """
    config: ContextConfig = field(default_factory=ContextConfig)
    _digest_facts: list[str] = field(default_factory=list)
    _compaction_count: int = 0

    def record_fact(self, fact: str) -> None:
        """Record a durable fact that survives compaction.

        The agent's findings and key conclusions go here so they're never
        lost when older turns are compressed.
        """
        if fact and fact not in self._digest_facts:
            self._digest_facts.append(fact)

    def should_compact(self, messages: list[dict]) -> bool:
        """Check if the conversation needs compaction."""
        current = estimate_messages_tokens(messages)
        threshold = self.config.max_context_tokens * self.config.compact_threshold
        return current > threshold

    def compact_if_needed(self, messages: list[dict]) -> list[dict]:
        """Compact the conversation if it's approaching the context limit.

        Strategy:
          1. Always keep messages[0] (system prompt / task)
          2. Keep the most recent N turn-pairs verbatim
          3. Replace everything in between with a digest message

        Returns the (possibly compacted) message list.
        """
        if not self.should_compact(messages):
            return messages

        if len(messages) <= self.config.recent_turns_to_keep * 2 + 1:
            # Not enough history to compact meaningfully
            return messages

        self._compaction_count += 1
        before_tokens = estimate_messages_tokens(messages)

        # Keep the first message (system/task) and recent turns
        system_msg = messages[0]
        recent_count = self.config.recent_turns_to_keep * 2
        recent_msgs = messages[-recent_count:]
        middle_msgs = messages[1:-recent_count]

        # Build a digest of the middle section
        digest = self._build_digest(middle_msgs)
        digest_msg = {
            "role": "user",
            "content": (
                f"[CONTEXT SUMMARY — {len(middle_msgs)} earlier steps compacted "
                f"to save context]\n\n{digest}\n\n"
                f"[Continue from the most recent steps below.]"
            ),
        }

        compacted = [system_msg, digest_msg] + recent_msgs
        after_tokens = estimate_messages_tokens(compacted)

        logger.info(
            f"Context compaction #{self._compaction_count}: "
            f"{before_tokens:,} → {after_tokens:,} tokens "
            f"({len(messages)} → {len(compacted)} messages)"
        )

        return compacted

    def _build_digest(self, middle_msgs: list[dict]) -> str:
        """Build a digest of the compacted middle messages.

        Extracts what matters: which tools were called, which files were
        examined, and any findings — without the full observation text.
        """
        tools_used: dict[str, int] = {}
        files_examined: set[str] = set()
        findings_noted: list[str] = []

        for msg in middle_msgs:
            content = msg.get("content", "")

            # Track tool calls from assistant messages
            if msg.get("role") == "assistant":
                # Cheap extraction — look for action names in the JSON
                for tool in ("read_source_file", "search_code_pattern", "trace_data_flow",
                             "list_project_files", "record_finding", "http_request"):
                    if f'"{tool}"' in content or f"'{tool}'" in content:
                        tools_used[tool] = tools_used.get(tool, 0) + 1

            # Extract file paths mentioned (rough — looks for path-like strings)
            for token in content.split():
                if "/" in token and any(
                    token.endswith(ext) for ext in
                    (".py", ".js", ".ts", ".java", ".go", ".rb", ".php")
                ):
                    files_examined.add(token.strip("\"',:;()[]{}"))

            # Note recorded findings
            if "record_finding" in content and msg.get("role") == "assistant":
                # Try to pull the title
                import re
                m = re.search(r'"title"\s*:\s*"([^"]+)"', content)
                if m:
                    findings_noted.append(m.group(1))

        lines = []

        # Durable facts recorded via record_fact (findings, conclusions)
        if self._digest_facts:
            lines.append("Key facts established so far:")
            for fact in self._digest_facts[-15:]:
                lines.append(f"  - {fact}")
            lines.append("")

        if findings_noted:
            lines.append(f"Findings recorded in this section: {len(findings_noted)}")
            for title in findings_noted[:10]:
                lines.append(f"  - {title}")
            lines.append("")

        if tools_used:
            summary = ", ".join(f"{tool} ({n}×)" for tool, n in tools_used.items())
            lines.append(f"Tools used: {summary}")

        if files_examined:
            files_list = sorted(files_examined)[:20]
            lines.append(f"Files examined ({len(files_examined)} total): {', '.join(files_list)}")

        if not lines:
            lines.append("(Earlier exploration steps — no findings recorded in this section.)")

        return "\n".join(lines)

    @property
    def stats(self) -> dict:
        """Compaction statistics for debugging."""
        return {
            "compactions": self._compaction_count,
            "facts_retained": len(self._digest_facts),
        }
