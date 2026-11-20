"""LLM client abstraction.

Provides a unified interface for agent reasoning across providers.
Swap between Anthropic, OpenAI, and Ollama by changing one env var.
"""

from __future__ import annotations

import json
import logging
from abc import ABC, abstractmethod
from typing import Any

from pydantic import BaseModel

from naviprobe.shared.config import LLMProvider, settings

logger = logging.getLogger(__name__)


class LLMMessage(BaseModel):
    role: str  # "system", "user", "assistant"
    content: str


class LLMResponse(BaseModel):
    content: str
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0       # prompt-cache hits (billed ~0.1x)
    cache_creation_tokens: int = 0   # prompt-cache writes (billed ~1.25x, one-time)
    model: str = ""


class LLMClient(ABC):
    """Abstract LLM client. All agents talk through this interface."""

    @abstractmethod
    async def generate(
        self,
        messages: list[LLMMessage],
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        ...

    async def generate_structured(
        self,
        messages: list[LLMMessage],
        temperature: float = 0.0,
        max_tokens: int = 4096,
    ) -> dict[str, Any]:
        """Generate and parse JSON response."""
        resp = await self.generate(messages, temperature, max_tokens, json_mode=True)
        text = resp.content.strip()
        # Strip markdown fences if present
        if text.startswith("```"):
            text = text.split("\n", 1)[1] if "\n" in text else text[3:]
            if text.endswith("```"):
                text = text[:-3]
            text = text.strip()
        return json.loads(text)  # type: ignore[no-any-return]


class AnthropicClient(LLMClient):
    """Anthropic Claude client."""

    def __init__(self, model: str = "") -> None:
        import anthropic
        api_key = settings.anthropic_api_key
        if not api_key:
            raise RuntimeError(
                "ANTHROPIC_API_KEY is not set.\n\n"
                "Fix: create a .env file in the project root with:\n"
                "  ANTHROPIC_API_KEY=sk-ant-your-key-here\n\n"
                "Or set the environment variable:\n"
                "  export ANTHROPIC_API_KEY=sk-ant-your-key-here\n\n"
                "Get your key at: https://console.anthropic.com/settings/keys"
            )
        self.client = anthropic.AsyncAnthropic(api_key=api_key)
        self.model = model or settings.llm_model

    async def generate(
        self,
        messages: list[LLMMessage],
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        # Anthropic uses system as a top-level param, not a message
        system_parts = [m.content for m in messages if m.role == "system"]
        system = "\n\n".join(system_parts) if system_parts else ""
        chat_msgs = [{"role": m.role, "content": m.content} for m in messages if m.role != "system"]

        if json_mode and system:
            system += "\n\nRespond with valid JSON only. No markdown fences, no preamble."

        # ── Prompt caching (major token saver for ReAct loops) ──
        # The system prompt is identical on every iteration, and the conversation
        # is append-only, so the whole prefix up to the last turn repeats each
        # call. Marking the system block and the last message with cache_control
        # makes Anthropic serve that repeated prefix from cache (~0.1x cost /
        # excluded from billed input_tokens) instead of re-billing it every turn.
        system_param: Any = system or "You are a helpful assistant."
        if system:
            system_param = [{"type": "text", "text": system,
                             "cache_control": {"type": "ephemeral"}}]
        if chat_msgs:
            last = chat_msgs[-1]
            last["content"] = [{"type": "text", "text": last["content"],
                                "cache_control": {"type": "ephemeral"}}]

        # `temperature` is intentionally not forwarded: anthropic SDK 2.x (API
        # version 2026-10-21) removed the sampling parameters, so Claude always
        # runs at its default sampling. The argument stays for interface parity
        # with the OpenAI/Ollama clients.
        resp = await self.client.messages.create(
            model=self.model,
            system=system_param,
            messages=chat_msgs,
            max_tokens=max_tokens,
        )
        # Extract text defensively: an empty stop or a non-text first block
        # (e.g. a tool_use block) would otherwise raise. Mirrors the OpenAI
        # client's `content or ""` degradation rather than crashing.
        text = ""
        for block in resp.content or []:
            if getattr(block, "type", None) == "text":
                text = block.text
                break
        u = resp.usage
        return LLMResponse(
            content=text,
            input_tokens=u.input_tokens,
            output_tokens=u.output_tokens,
            cache_read_tokens=getattr(u, "cache_read_input_tokens", 0) or 0,
            cache_creation_tokens=getattr(u, "cache_creation_input_tokens", 0) or 0,
            model=self.model,
        )


class OpenAIClient(LLMClient):
    """OpenAI-compatible client (works with OpenAI, Azure, local servers)."""

    def __init__(self, model: str = "") -> None:
        import openai
        api_key = settings.openai_api_key
        if not api_key:
            raise RuntimeError(
                "OPENAI_API_KEY is not set.\n\n"
                "Fix: add to your .env file:\n"
                "  LLM_PROVIDER=openai\n"
                "  OPENAI_API_KEY=sk-your-key-here\n\n"
                "Or: export OPENAI_API_KEY=sk-your-key-here"
            )
        self.client = openai.AsyncOpenAI(api_key=api_key)
        self.model = model or settings.llm_model

    async def generate(
        self,
        messages: list[LLMMessage],
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        msgs = [{"role": m.role, "content": m.content} for m in messages]
        kwargs: dict[str, Any] = {}
        if json_mode:
            kwargs["response_format"] = {"type": "json_object"}

        resp = await self.client.chat.completions.create(
            model=self.model,
            messages=msgs,
            temperature=temperature,
            max_tokens=max_tokens,
            **kwargs,
        )
        choice = resp.choices[0]
        return LLMResponse(
            content=choice.message.content or "",
            input_tokens=resp.usage.prompt_tokens if resp.usage else 0,
            output_tokens=resp.usage.completion_tokens if resp.usage else 0,
            model=self.model,
        )


class OllamaClient(LLMClient):
    """Ollama client for local model inference."""

    def __init__(self, model: str = "") -> None:
        self.base_url = settings.ollama_base_url
        self.model = model or settings.llm_model

    async def generate(
        self,
        messages: list[LLMMessage],
        temperature: float = 0.0,
        max_tokens: int = 4096,
        json_mode: bool = False,
    ) -> LLMResponse:
        import aiohttp

        payload: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "stream": False,
            "options": {"temperature": temperature, "num_predict": max_tokens},
        }
        if json_mode:
            payload["format"] = "json"

        async with aiohttp.ClientSession() as session:
            async with session.post(f"{self.base_url}/api/chat", json=payload) as resp:
                data = await resp.json()

        return LLMResponse(
            content=data.get("message", {}).get("content", ""),
            input_tokens=data.get("prompt_eval_count", 0),
            output_tokens=data.get("eval_count", 0),
            model=self.model,
        )


def create_llm_client(provider: LLMProvider | None = None, model: str = "") -> LLMClient:
    """Factory: create the right LLM client from config."""
    p = provider or settings.llm_provider
    if p == LLMProvider.ANTHROPIC:
        return AnthropicClient(model)
    elif p == LLMProvider.OPENAI:
        return OpenAIClient(model)
    elif p == LLMProvider.OLLAMA:
        return OllamaClient(model)
    raise ValueError(f"Unknown LLM provider: {p}")
