"""GitHub integration — PAT + App auth, file exclusions, branch scanning."""

from naviprobe.integrations.github.client import (
    AuthMode,
    GitHubBranch,
    GitHubClient,
    GitHubConnection,
    GitHubRepo,
)
from naviprobe.integrations.github.config import PRESET_PATTERNS, ExclusionPreset, GitHubScanConfig
from naviprobe.integrations.github.scanner import run_github_scan

__all__ = [
    "GitHubClient", "GitHubRepo", "GitHubBranch", "GitHubConnection", "AuthMode",
    "GitHubScanConfig", "ExclusionPreset", "PRESET_PATTERNS",
    "run_github_scan",
]
