"""Resilient LLM client — retries, timeouts, and budget enforcement.

Wraps MeteredLLMClient with production-grade error handling:
  - Exponential backoff with jitter for transient failures
  - Per-call timeout enforcement
  - Token budget enforcement (hard stop before overspend)
  - Structured error classification (retryable vs fatal)

This is the layer that sits between the agent runner and the metered
client. Every agent should use ResilientLLMClient in production.
"""

from __future__ import annotations

import asyncio
import logging
import random
from dataclasses import dataclass
from enum import Enum

from naviprobe.llm.client import LLMMessage, LLMResponse
from naviprobe.llm.metered import MeteredLLMClient
from naviprobe.shared.contracts import AgentUsage

logger = logging.getLogger(__name__)


class ErrorClass(str, Enum):
    """Classifies LLM errors for retry decisions."""
    RETRYABLE = "retryable"       # rate limit, transient server error
    FATAL = "fatal"               # auth failure, invalid request, budget exceeded
    TIMEOUT = "timeout"           # call took too long


@dataclass
class RetryConfig:
    """Configuration for retry behavior."""
    max_retries: int = 3
    base_delay_secs: float = 1.0
    max_delay_secs: float = 30.0
    jitter_factor: float = 0.5        # ±50% randomization on delay
    timeout_secs: float = 120.0       # per-call timeout
    token_budget: int = 0             # 0 = unlimited
    cost_budget_usd: float = 0.0      # 0 = unlimited


class BudgetExceededError(Exception):
    """Raised when the token or cost budget is exhausted."""
    def __init__(self, message: str, tokens_used: int, budget: int) -> None:
        super().__init__(message)
        self.tokens_used = tokens_used
        self.budget = budget


# Cost rates must match AgentUsage.estimated_cost_usd (Sonnet-class default).
_COST_PER_INPUT_TOKEN = 3 / 1_000_000
_COST_PER_OUTPUT_TOKEN = 15 / 1_000_000


class BudgetTracker:
    """Thread-safe-enough shared accumulator of token/cost usage across agents.

    A single SAST/DAST scan runs many agents concurrently (asyncio.gather),
    each with its own MeteredLLMClient. Enforcing the budget off any one client
    only caps that agent, so N parallel agents could spend N× the budget. A
    shared BudgetTracker, consulted by every agent's ResilientLLMClient, makes
    --budget / --cost-budget a real scan-wide ceiling.

    asyncio runs these coroutines cooperatively on one thread, so the plain
    += accumulation here is safe without locks.
    """

    def __init__(self) -> None:
        self.total_input_tokens = 0
        self.total_output_tokens = 0

    def add(self, input_tokens: int, output_tokens: int) -> None:
        self.total_input_tokens += input_tokens
        self.total_output_tokens += output_tokens

    @property
    def total_tokens(self) -> int:
        return self.total_input_tokens + self.total_output_tokens

    @property
    def estimated_cost_usd(self) -> float:
        return (
            self.total_input_tokens * _COST_PER_INPUT_TOKEN
            + self.total_output_tokens * _COST_PER_OUTPUT_TOKEN
        )


class ResilientLLMClient:
    """Wraps MeteredLLMClient with retry, timeout, and budget enforcement.

    Usage:
        metered = MeteredLLMClient(llm, agent_name="injection_tracer")
        resilient = ResilientLLMClient(metered, config=RetryConfig(max_retries=3))
        response = await resilient.generate(messages)  # auto-retries on failure
    """

    def __init__(
        self,
        client: MeteredLLMClient,
        config: RetryConfig | None = None,
        budget_tracker: BudgetTracker | None = None,
    ) -> None:
        self._client = client
        self._config = config or RetryConfig()
        self._consecutive_failures = 0
        # When set, budgets are enforced against scan-wide totals rather than
        # this single agent's usage.
        self._budget_tracker = budget_tracker

    @property
    def metered_client(self) -> MeteredLLMClient:
        """Access the underlying metered client for usage data."""
        return self._client

    @property
    def total_tokens(self) -> int:
        return self._client.total_tokens

    @property
    def call_count(self) -> int:
        return self._client.call_count

    def get_usage(self, duration_secs: float = 0.0) -> AgentUsage:
        return self._client.get_usage(duration_secs)

    def _check_budget(self) -> None:
        """Raise BudgetExceededError if we've hit a budget limit.

        Enforced against the shared BudgetTracker (scan-wide) when one is
        wired in, otherwise against this agent's own metered usage.
        """
        cfg = self._config
        tracker = self._budget_tracker
        used_tokens = tracker.total_tokens if tracker else self._client.total_tokens
        used_cost = tracker.estimated_cost_usd if tracker else self._client.get_usage().estimated_cost_usd

        if cfg.token_budget > 0 and used_tokens >= cfg.token_budget:
            raise BudgetExceededError(
                f"Token budget exhausted: {used_tokens:,} / {cfg.token_budget:,}. "
                f"Raise the scan's token budget (leave it blank/0 to auto-size) "
                f"or lower max_iterations.",
                tokens_used=used_tokens,
                budget=cfg.token_budget,
            )

        if cfg.cost_budget_usd > 0 and used_cost >= cfg.cost_budget_usd:
            raise BudgetExceededError(
                f"Cost budget exhausted: ${used_cost:.4f} / ${cfg.cost_budget_usd:.4f}",
                tokens_used=used_tokens,
                budget=int(cfg.cost_budget_usd * 1_000_000),
            )

    @staticmethod
    def _classify_error(error: Exception) -> ErrorClass:
        """Classify an error to decide whether to retry."""
        error_str = str(error).lower()
        error_type = type(error).__name__.lower()

        # Timeouts
        if any(kw in error_type for kw in ("timeout", "timedout")):
            return ErrorClass.TIMEOUT
        if "timeout" in error_str or "timed out" in error_str:
            return ErrorClass.TIMEOUT

        # Rate limits — always retryable
        if "rate_limit" in error_str or "rate limit" in error_str or "429" in error_str:
            return ErrorClass.RETRYABLE

        # Transient server errors
        if any(code in error_str for code in ("500", "502", "503", "529", "overloaded")):
            return ErrorClass.RETRYABLE

        # Connection errors — usually transient
        if any(kw in error_type for kw in ("connection", "network", "dns")):
            return ErrorClass.RETRYABLE

        # Auth failures — never retry
        if any(kw in error_str for kw in ("401", "403", "authentication", "unauthorized")):
            return ErrorClass.FATAL

        # Bad request — never retry (prompt issue)
        if "400" in error_str or "invalid" in error_str:
            return ErrorClass.FATAL

        # Default: retry once in case it's transient
        return ErrorClass.RETRYABLE

    def _compute_delay(self, attempt: int) -> float:
        """Exponential backoff with jitter."""
        delay = min(
            self._config.base_delay_secs * (2 ** attempt),
            self._config.max_delay_secs,
        )
        jitter = delay * self._config.jitter_factor * (2 * random.random() - 1)
        return max(0.1, delay + jitter)

    async def generate(
        self,
        messages: list[LLMMessage],
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        """Generate with automatic retry, timeout, and budget enforcement."""
        # Pre-flight budget check
        self._check_budget()

        last_error: Exception | None = None

        for attempt in range(self._config.max_retries + 1):
            try:
                # Apply per-call timeout
                response = await asyncio.wait_for(
                    self._client.generate(
                        messages=messages,
                        temperature=temperature,
                        max_tokens=max_tokens,
                        json_mode=json_mode,
                    ),
                    timeout=self._config.timeout_secs,
                )

                # Success — reset failure counter
                self._consecutive_failures = 0

                # Post-call budget check (warn if close)
                if self._config.token_budget > 0:
                    used = (
                        self._budget_tracker.total_tokens
                        if self._budget_tracker
                        else self._client.total_tokens
                    )
                    remaining = self._config.token_budget - used
                    if remaining < self._config.token_budget * 0.1:
                        logger.warning(
                            f"Token budget nearly exhausted: "
                            f"{used:,} / {self._config.token_budget:,} "
                            f"({remaining:,} remaining)"
                        )

                return response

            except asyncio.TimeoutError:
                last_error = TimeoutError(
                    f"LLM call timed out after {self._config.timeout_secs}s"
                )
                error_class = ErrorClass.TIMEOUT
                logger.warning(
                    f"LLM call timeout (attempt {attempt + 1}/{self._config.max_retries + 1}): "
                    f"{self._config.timeout_secs}s"
                )

            except BudgetExceededError:
                raise  # never retry budget errors

            except Exception as e:
                last_error = e
                error_class = self._classify_error(e)

                if error_class == ErrorClass.FATAL:
                    logger.error(f"Fatal LLM error (no retry): {e}")
                    raise

                logger.warning(
                    f"LLM call failed (attempt {attempt + 1}/{self._config.max_retries + 1}, "
                    f"class={error_class.value}): {e}"
                )

            # Don't sleep after the last attempt
            if attempt < self._config.max_retries:
                delay = self._compute_delay(attempt)
                logger.info(f"Retrying in {delay:.1f}s...")
                await asyncio.sleep(delay)

            self._consecutive_failures += 1

        # All retries exhausted
        raise RuntimeError(
            f"LLM call failed after {self._config.max_retries + 1} attempts: {last_error}"
        ) from last_error
