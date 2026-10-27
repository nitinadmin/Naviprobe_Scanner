"""Metered LLM client — wraps any LLM client and records every call.

This is the single enforcement point for token metering. Every LLM
call in NAVIPROBE flows through this wrapper. Nothing bypasses it.

In production, this feeds into the phone-home billing pipeline.
In the prototype, it captures data for cost tracking and budget enforcement.
"""

from __future__ import annotations

import logging
import time

from naviprobe.llm.client import LLMClient, LLMMessage, LLMResponse
from naviprobe.shared.contracts import AgentUsage, LLMCallRecord

logger = logging.getLogger(__name__)


class MeteredLLMClient:
    """Wraps an LLMClient and records token usage for every call.

    Usage:
        llm = create_llm_client()
        metered = MeteredLLMClient(llm, agent_name="injection_tracer")
        response = await metered.generate(messages)  # tracked automatically
        usage = metered.get_usage()                   # structured billing data
    """

    def __init__(self, client: LLMClient, agent_name: str = "", budget_tracker=None) -> None:
        self._client = client
        self._agent_name = agent_name
        self._calls: list[LLMCallRecord] = []
        self._total_input = 0
        self._total_output = 0
        # Optional shared accumulator so a scan's parallel agents enforce one
        # global token/cost budget (see llm.resilient.BudgetTracker).
        self._budget_tracker = budget_tracker

    async def generate(
        self,
        messages: list[LLMMessage],
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        """Generate a response and record token usage."""
        t0 = time.monotonic()

        response = await self._client.generate(
            messages=messages,
            temperature=temperature,
            max_tokens=max_tokens,
            json_mode=json_mode,
        )

        latency_ms = int((time.monotonic() - t0) * 1000)
        # Effective input tokens for budgeting/cost: fresh input and cache
        # writes bill ~full price; cache reads bill ~0.1x. Counting cache reads
        # at 0.1x (instead of full or zero) keeps the budget an honest cost
        # proxy while letting prompt caching genuinely stretch it.
        effective_input = (
            response.input_tokens
            + response.cache_creation_tokens
            + int(response.cache_read_tokens * 0.1)
        )
        total = effective_input + response.output_tokens

        # Record the call
        record = LLMCallRecord(
            agent_name=self._agent_name,
            model=response.model,
            input_tokens=response.input_tokens,
            output_tokens=response.output_tokens,
            total_tokens=total,
            latency_ms=latency_ms,
        )
        self._calls.append(record)
        self._total_input += effective_input
        self._total_output += response.output_tokens
        if self._budget_tracker is not None:
            self._budget_tracker.add(effective_input, response.output_tokens)

        # Always log token usage at INFO level — this is billing data
        logger.info(
            f"[meter] agent={self._agent_name} model={response.model} "
            f"tokens={response.input_tokens}in/{response.output_tokens}out/{total}total "
            f"latency={latency_ms}ms cumulative={self._total_input}in/{self._total_output}out"
        )

        return response

    def get_usage(self, duration_secs: float = 0.0) -> AgentUsage:
        """Get structured usage data for this agent's session."""
        return AgentUsage(
            agent_name=self._agent_name,
            call_count=len(self._calls),
            input_tokens=self._total_input,
            output_tokens=self._total_output,
            total_tokens=self._total_input + self._total_output,
            duration_secs=duration_secs,
            calls=list(self._calls),
        )

    @property
    def total_tokens(self) -> int:
        return self._total_input + self._total_output

    @property
    def call_count(self) -> int:
        return len(self._calls)
