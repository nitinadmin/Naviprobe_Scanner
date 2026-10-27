"""Preflight checks — run before a scan so failures surface loudly and early
instead of as a stack trace mid-scan.

Checks: the LLM key is configured for the selected provider, the SAST repo path
exists, the DAST target is actually reachable, and the scope covers the target.
Exposed via `naviprobe doctor` and run automatically before each scan.
"""

from __future__ import annotations

import socket
from dataclasses import dataclass
from urllib.parse import urlparse

from naviprobe.shared.config import LLMProvider


@dataclass
class CheckResult:
    name: str
    ok: bool
    detail: str
    fatal: bool = True          # a fatal failure should block the scan
    hint: str = ""              # how to fix it

    @property
    def icon(self) -> str:
        return "✓" if self.ok else ("✗" if self.fatal else "!")


def check_llm(settings) -> CheckResult:
    """The configured provider must have credentials (Ollama is local, no key)."""
    provider = settings.llm_provider
    if provider == LLMProvider.ANTHROPIC:
        ok = bool((settings.anthropic_api_key or "").strip())
        return CheckResult("LLM credentials", ok,
                           f"provider=anthropic, key={'set' if ok else 'MISSING'}",
                           hint="Set ANTHROPIC_API_KEY in your .env")
    if provider == LLMProvider.OPENAI:
        ok = bool((settings.openai_api_key or "").strip())
        return CheckResult("LLM credentials", ok,
                           f"provider=openai, key={'set' if ok else 'MISSING'}",
                           hint="Set OPENAI_API_KEY in your .env")
    # Ollama / local
    return CheckResult("LLM credentials", True,
                       f"provider={getattr(provider, 'value', provider)} (local, no key needed)")


def check_repo(repo_path: str) -> CheckResult:
    """The SAST target path must exist and be a directory."""
    import os
    if not repo_path:
        return CheckResult("repo path", False, "no repo path provided", hint="Pass --repo <path>")
    if not os.path.isdir(repo_path):
        return CheckResult("repo path", False, f"{repo_path} is not a directory",
                           hint="Check the --repo path exists")
    return CheckResult("repo path", True, f"{repo_path} exists")


def check_target_reachable(target_url: str, timeout: float = 4.0) -> CheckResult:
    """The DAST target host:port must accept a TCP connection."""
    parsed = urlparse(target_url)
    host = parsed.hostname
    if not host:
        return CheckResult("target reachable", False, f"could not parse host from '{target_url}'",
                           hint="Target should look like http://localhost:3001")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return CheckResult("target reachable", True, f"{host}:{port} is accepting connections")
    except OSError as e:
        return CheckResult(
            "target reachable", False,
            f"cannot connect to {host}:{port} ({e.__class__.__name__})",
            hint=(f"Is the app running on {host}:{port}? For the bundled demo app: "
                  f"`bash demo/run.sh` (port 3001). For Juice Shop: `docker compose up juice-shop` (port 3000)."),
        )


def check_scope(target_url: str, scope) -> CheckResult:
    """The scope must authorize the target's host/port/protocol."""
    try:
        from naviprobe.dast.scope import ScopeValidator
        verdict = ScopeValidator(scope).check(target_url, "GET")
        if verdict.allowed:
            return CheckResult("scope covers target", True, f"{target_url} is in scope")
        return CheckResult("scope covers target", False, f"{target_url} blocked: {verdict.reason}",
                           hint="Add the target's host/port/protocol to your scope.yaml")
    except Exception as e:  # never let a preflight check crash the run
        return CheckResult("scope covers target", False, f"scope check failed: {e}",
                           fatal=False, hint="Verify your scope.yaml is valid")


def run_dast_preflight(target_url: str, scope, settings) -> list[CheckResult]:
    return [
        check_llm(settings),
        check_scope(target_url, scope),
        check_target_reachable(target_url),
    ]


def run_sast_preflight(repo_path: str, settings) -> list[CheckResult]:
    return [check_llm(settings), check_repo(repo_path)]


def run_pipeline_preflight(repo_path: str, target_url: str, scope, settings) -> list[CheckResult]:
    return [
        check_llm(settings),
        check_repo(repo_path),
        check_scope(target_url, scope),
        check_target_reachable(target_url),
    ]


def has_fatal_failure(results: list[CheckResult]) -> bool:
    return any((not r.ok) and r.fatal for r in results)
