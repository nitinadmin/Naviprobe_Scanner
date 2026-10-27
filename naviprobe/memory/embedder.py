"""Embedders — turn text into vectors for the memory store.

Anthropic doesn't offer an embeddings API, so we support:
  - Voyage AI (Anthropic's recommended embedding partner)
  - OpenAI (text-embedding-3-small/large)
  - A deterministic local hashing embedder (offline/testing, no API cost)

The embedder is swappable via config. The memory engine only depends on
the Embedder interface, not any specific provider.
"""

from __future__ import annotations

import hashlib
import logging
import math

from naviprobe.memory.store import Embedder

logger = logging.getLogger(__name__)

class VoyageEmbedder(Embedder):
    """Voyage AI embeddings — Anthropic's recommended partner.

    Uses voyage-3 (1024 dims) by default. Good quality for code + security text.
    """

    def __init__(self, api_key: str, model: str = "voyage-3"):
        self._api_key = api_key
        self._model = model
        self._dims = 1024 if "3" in model else 1024

    @property
    def dimensions(self) -> int:
        return self._dims

    async def embed(self, text: str) -> list[float]:
        result = await self.embed_batch([text])
        return result[0]

    async def embed_batch(self, texts: list[str]) -> list[list[float]]:
        import aiohttp
        url = "https://api.voyageai.com/v1/embeddings"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "Content-Type": "application/json",
        }
        payload = {"input": texts, "model": self._model, "input_type": "document"}
        async with aiohttp.ClientSession() as session:
            async with session.post(url, headers=headers, json=payload) as resp:
                if resp.status != 200:
                    body = await resp.text()
                    raise RuntimeError(f"Voyage embedding failed: {resp.status} {body}")
                data = await resp.json()
                return [item["embedding"] for item in data["data"]]

class OpenAIEmbedder(Embedder):
    """OpenAI embeddings — text-embedding-3-small (1536 dims) by default."""

    def __init__(self, api_key: str, model: str = "text-embedding-3-small"):
        self._api_key = api_key
        self._model = model
        self._dims = 1536 if "small" in model else 3072

    @property
    def dimensions(self) -> int:
        return self._dims

    async def embed(self, text: str) -> list[float]:
        result = await self.embed_batch([text])
        return result[0]

    async def embed_batch(self, texts: list[str]) -> list[list[float]]:
        import openai
        client = openai.AsyncOpenAI(api_key=self._api_key)
        resp = await client.embeddings.create(input=texts, model=self._model)
        return [item.embedding for item in resp.data]

class LocalHashEmbedder(Embedder):
    """Deterministic local embedder — no API, no cost, for testing/offline.

    Uses feature hashing over token n-grams into a fixed-dimension vector,
    then L2-normalizes. NOT semantically strong like a real model, but it's
    deterministic, free, and good enough for tests and air-gapped deploys.
    """

    def __init__(self, dimensions: int = 384):
        self._dims = dimensions

    @property
    def dimensions(self) -> int:
        return self._dims

    async def embed(self, text: str) -> list[float]:
        return self._hash_embed(text)

    async def embed_batch(self, texts: list[str]) -> list[list[float]]:
        return [self._hash_embed(t) for t in texts]

    def _hash_embed(self, text: str) -> list[float]:
        vec = [0.0] * self._dims
        tokens = self._tokenize(text.lower())
        # Unigrams + bigrams for a bit of context
        features = list(tokens)
        for i in range(len(tokens) - 1):
            features.append(f"{tokens[i]}_{tokens[i+1]}")

        for feat in features:
            h = int(hashlib.md5(feat.encode()).hexdigest(), 16)
            idx = h % self._dims
            sign = 1.0 if (h >> 8) % 2 == 0 else -1.0
            vec[idx] += sign

        # L2 normalize so cosine similarity works
        norm = math.sqrt(sum(v * v for v in vec))
        if norm > 0:
            vec = [v / norm for v in vec]
        return vec

    @staticmethod
    def _tokenize(text: str) -> list[str]:
        import re
        return re.findall(r"[a-z0-9_]+", text)

def create_embedder(provider: str = "local", api_key: str = "", model: str = "") -> Embedder:
    """Factory: create an embedder from config.

    provider: "voyage", "openai", or "local"
    """
    if provider == "voyage":
        if not api_key:
            raise ValueError("Voyage embedder requires an API key (VOYAGE_API_KEY)")
        return VoyageEmbedder(api_key, model or "voyage-3")
    elif provider == "openai":
        if not api_key:
            raise ValueError("OpenAI embedder requires an API key (OPENAI_API_KEY)")
        return OpenAIEmbedder(api_key, model or "text-embedding-3-small")
    elif provider == "local":
        return LocalHashEmbedder(dimensions=384)
    raise ValueError(f"Unknown embedder provider: {provider}")
