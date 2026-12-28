"""Application settings loaded from environment variables."""

from __future__ import annotations

import os
from enum import Enum

from pydantic_settings import BaseSettings, SettingsConfigDict


class LLMProvider(str, Enum):
    ANTHROPIC = "anthropic"
    OPENAI = "openai"
    OLLAMA = "ollama"


def _find_env_file() -> str:
    """Find the .env file — check CWD first, then walk up to project root."""
    # Check CWD
    if os.path.isfile(".env"):
        return ".env"
    # Walk up from this file to find pyproject.toml (project root)
    here = os.path.dirname(os.path.abspath(__file__))
    for parent in [here, os.path.dirname(here), os.path.dirname(os.path.dirname(here))]:
        candidate = os.path.join(parent, ".env")
        if os.path.isfile(candidate):
            return candidate
    return ".env"  # fallback — pydantic will just skip it


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=_find_env_file(),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # LLM
    llm_provider: LLMProvider = LLMProvider.ANTHROPIC
    llm_model: str = "claude-sonnet-4-6"
    anthropic_api_key: str = ""
    openai_api_key: str = ""
    ollama_base_url: str = "http://localhost:11434"

    # Database (local SQLite — a single file, nothing to provision)
    # Accepts sqlite:///relative.db, sqlite:////abs/path.db, or a bare path.
    database_url: str = "sqlite:///naviprobe.db"
    db_pool_min: int = 2            # kept for compatibility; ignored by SQLite
    db_pool_max: int = 10           # kept for compatibility; ignored by SQLite
    db_use_ssl: bool = False        # unused with SQLite
    db_ssl_ca_bundle: str = ""      # unused with SQLite
    db_enabled: bool = True         # persist scans/findings to the SQLite file
    default_customer_id: str = "default"   # tenant used when no X-Customer-Id is supplied

    # Phase 2 — job queue / sharded execution
    queue_enabled: bool = False            # True = API enqueues shards; workers execute
    shard_size: int = 40                   # files per SAST shard
    worker_poll_secs: float = 2.0          # queue poll interval
    job_stale_secs: int = 900              # reclaim a job if its worker goes silent this long

    # Redis
    redis_url: str = "redis://localhost:6379"

    # Memory (per-customer vector store)
    memory_enabled: bool = False           # enable cross-scan learning
    memory_backend: str = "sqlite_vec"     # sqlite_vec (default) or qdrant
    embedder_provider: str = "local"       # voyage, openai, or local
    voyage_api_key: str = ""
    embedder_model: str = ""               # provider default if empty
    qdrant_url: str = ""                   # required if backend=qdrant
    qdrant_api_key: str = ""

    # Scanner paths (optional — auto-discovered if not set)
    nmap_path: str = ""
    nuclei_path: str = ""
    nikto_path: str = ""
    sqlmap_path: str = ""
    ffuf_path: str = ""

    # ── API hardening ──
    # Bearer token required on every /api/* route except /api/health. If left
    # blank, a random token is generated at startup and printed to the log.
    naviprobe_api_token: str = ""
    # Where the auto-generated per-install token is persisted when
    # NAVIPROBE_API_TOKEN is not set. Lives on the data volume so it is unique
    # per install and stable across restarts. Blank = default (<data>/.api_token).
    naviprobe_token_file: str = ""
    # Comma-separated list of origins allowed to call the API cross-origin.
    # Blank (default) = same-origin only; no CORS headers are emitted at all.
    naviprobe_cors_origins: str = ""
    # Colon-separated list of directories the API may read repos/scope files
    # from and write intel files to. Blank = built-in defaults (/repos, /config,
    # /data, the project root, and the system temp dir).
    naviprobe_allowed_roots: str = ""

    # ── Target mode (which hosts a scan may reach) ──
    #   internal (default) — scan internal and external sites you are authorized
    #     to test. Private/LAN/intranet targets are allowed; a loopback target
    #     (localhost/127.0.0.1) is rewritten to host.docker.internal so you can
    #     reach an app on the Docker host. For an organization running NaviProbe
    #     locally against its own systems. (alias: "workstation")
    #   public_only — only public websites. Any target that resolves to a
    #     loopback/private/link-local/reserved IP (including cloud metadata
    #     169.254.169.254) is BLOCKED, so a user-supplied target can never reach
    #     the host or internal infrastructure (SSRF). For a shared / multi-tenant
    #     deployment driven by untrusted users. (alias: "hosted")
    # In BOTH modes the scanner refuses to scan its own loopback (itself).
    naviprobe_target_mode: str = "internal"

    # Logging
    log_level: str = "INFO"

    @property
    def target_mode(self) -> str:
        """Normalized mode: 'internal' or 'public_only' (accepts legacy aliases)."""
        m = (self.naviprobe_target_mode or "").strip().lower().replace("-", "_")
        if m in ("public_only", "hosted", "saas", "restricted", "multi_tenant"):
            return "public_only"
        # internal, workstation, local, standard, or anything unrecognized
        return "internal"

    @property
    def public_only_mode(self) -> bool:
        """True when only public targets are allowed (internal/private blocked)."""
        return self.target_mode == "public_only"

    @property
    def hosted_mode(self) -> bool:
        """Deprecated alias for public_only_mode (kept for backward compatibility)."""
        return self.public_only_mode


settings = Settings()
