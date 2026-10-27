"""GitHub scan configuration — branch selection + file exclusion.

Customers can exclude files using:
  - Preset exclusion groups (libraries, tests, docs, build artifacts)
  - Custom glob patterns (*.min.js, vendor/**, etc.)
  - A .naviprobeignore file in the repo root (like .gitignore syntax)

The config is applied AFTER cloning and BEFORE scanning — excluded files
are filtered from the file list passed to the SAST orchestrator.
"""

from __future__ import annotations

import fnmatch
import logging
import os
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from naviprobe.shared.constants import DEFAULT_MAX_ITERATIONS

logger = logging.getLogger(__name__)


class ExclusionPreset(str, Enum):
    """Pre-built file exclusion groups."""

    LIBRARIES = "libraries"
    TESTS = "tests"
    DOCS = "docs"
    BUILD = "build"
    CONFIG = "config"
    MEDIA = "media"


# Glob patterns for each preset
PRESET_PATTERNS: dict[ExclusionPreset, list[str]] = {
    ExclusionPreset.LIBRARIES: [
        "node_modules/**",
        "vendor/**",
        "third_party/**",
        "third-party/**",
        "bower_components/**",
        ".venv/**",
        "venv/**",
        "env/**",
        "__pypackages__/**",
        "site-packages/**",
        "Pods/**",
        "Carthage/**",
        ".bundle/**",
        "*.min.js",
        "*.min.css",
        "*.bundle.js",
        "*.chunk.js",
        "dist/**",
        "*.map",
    ],
    ExclusionPreset.TESTS: [
        "test/**",
        "tests/**",
        "spec/**",
        "__tests__/**",
        "test_*.py",
        "*_test.py",
        "*_test.go",
        "*.test.ts",
        "*.test.js",
        "*.spec.ts",
        "*.spec.js",
        "**/__mocks__/**",
        "fixtures/**",
        "testdata/**",
    ],
    ExclusionPreset.DOCS: [
        "docs/**",
        "doc/**",
        "documentation/**",
        "*.md",
        "*.rst",
        "*.txt",
        "CHANGELOG*",
        "LICENSE*",
        "CONTRIBUTING*",
    ],
    ExclusionPreset.BUILD: [
        "build/**",
        "out/**",
        "target/**",
        "bin/**",
        ".next/**",
        ".nuxt/**",
        ".output/**",
        "__pycache__/**",
        "*.pyc",
        "*.pyo",
        "*.class",
        "*.o",
        "*.so",
        "*.dylib",
        "*.wasm",
        "*.exe",
    ],
    ExclusionPreset.CONFIG: [
        ".github/**",
        ".circleci/**",
        ".gitlab-ci.yml",
        "Dockerfile*",
        "docker-compose*",
        "*.toml",
        "*.cfg",
        "*.ini",
        ".editorconfig",
        ".prettierrc*",
        ".eslintrc*",
        "tsconfig*.json",
        "jest.config*",
        "webpack.config*",
    ],
    ExclusionPreset.MEDIA: [
        "*.png",
        "*.jpg",
        "*.jpeg",
        "*.gif",
        "*.svg",
        "*.ico",
        "*.webp",
        "*.mp4",
        "*.mp3",
        "*.woff*",
        "*.ttf",
        "*.eot",
        "*.pdf",
    ],
}

# Always excluded — never scan these regardless of config
ALWAYS_EXCLUDED = [
    ".git/**",
    ".hg/**",
    ".svn/**",
    "*.lock",
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "Cargo.lock",
    "Gemfile.lock",
    "poetry.lock",
    "composer.lock",
]


@dataclass
class GitHubScanConfig:
    """Full configuration for a GitHub-triggered SAST scan."""

    # Repository
    repo_full_name: str           # owner/repo
    branch: str = ""              # empty = default branch
    clone_depth: int = 1          # shallow clone depth

    # Exclusions
    preset_exclusions: list[str] = field(default_factory=lambda: ["libraries", "build", "media"])
    custom_exclusions: list[str] = field(default_factory=list)
    use_naviprobeignore: bool = True   # read .naviprobeignore from repo root

    # Scan config
    budget: int = 200000
    max_iterations: int = DEFAULT_MAX_ITERATIONS
    agents: list[str] | None = None
    export_intel: bool = True     # auto-export intel for DAST

    @property
    def owner(self) -> str:
        return self.repo_full_name.split("/")[0] if "/" in self.repo_full_name else ""

    @property
    def repo(self) -> str:
        return self.repo_full_name.split("/")[1] if "/" in self.repo_full_name else self.repo_full_name

    def get_exclusion_patterns(self) -> list[str]:
        """Build the full list of glob exclusion patterns.

        Combines: always-excluded + presets + custom + .naviprobeignore.
        """
        patterns = list(ALWAYS_EXCLUDED)

        for preset_name in self.preset_exclusions:
            try:
                preset = ExclusionPreset(preset_name)
                patterns.extend(PRESET_PATTERNS.get(preset, []))
            except ValueError:
                logger.warning(f"Unknown exclusion preset: {preset_name}")

        patterns.extend(self.custom_exclusions)
        return patterns

    @staticmethod
    def from_dict(data: dict[str, Any]) -> GitHubScanConfig:
        """Build config from a dict (API request body)."""
        return GitHubScanConfig(
            repo_full_name=data.get("repo_full_name", data.get("repo", "")),
            branch=data.get("branch", ""),
            clone_depth=data.get("clone_depth", 1),
            preset_exclusions=data.get("preset_exclusions", ["libraries", "build", "media"]),
            custom_exclusions=data.get("custom_exclusions", []),
            use_naviprobeignore=data.get("use_naviprobeignore", True),
            budget=data.get("budget", 200000),
            max_iterations=data.get("max_iterations", 25),
            agents=data.get("agents"),
            export_intel=data.get("export_intel", True),
        )


def load_naviprobeignore(repo_dir: str) -> list[str]:
    """Read .naviprobeignore from the repo root.

    Syntax is identical to .gitignore — one glob pattern per line,
    # comments, ! negation (negation not implemented yet).
    """
    ignore_path = os.path.join(repo_dir, ".naviprobeignore")
    if not os.path.isfile(ignore_path):
        # Backward compatibility: honour the pre-rename filename so repos
        # configured before the NaviProbe rename keep working.
        legacy_path = os.path.join(repo_dir, ".vanguardignore")
        if os.path.isfile(legacy_path):
            logger.warning(
                ".vanguardignore is deprecated; rename it to .naviprobeignore"
            )
            ignore_path = legacy_path
        else:
            return []

    patterns = []
    with open(ignore_path, "r") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            if line.startswith("!"):
                continue  # negation not yet supported
            patterns.append(line)

    logger.info(f"Loaded {len(patterns)} patterns from .naviprobeignore")
    return patterns


def apply_exclusions(repo_dir: str, patterns: list[str]) -> list[str]:
    """Walk the repo directory and return files NOT matching any exclusion pattern.

    Returns a list of relative file paths that should be scanned.
    """
    included = []
    excluded_count = 0

    for root, dirs, files in os.walk(repo_dir):
        # Skip .git directory entirely
        dirs[:] = [d for d in dirs if d != ".git"]

        for filename in files:
            abs_path = os.path.join(root, filename)
            rel_path = os.path.relpath(abs_path, repo_dir)

            if _matches_any(rel_path, patterns):
                excluded_count += 1
                continue

            included.append(rel_path)

    logger.info(
        f"File filter: {len(included)} files to scan, "
        f"{excluded_count} excluded by {len(patterns)} patterns"
    )
    return included


def _matches_any(rel_path: str, patterns: list[str]) -> bool:
    """Check if a relative path matches any exclusion pattern.

    Supports:
      - Simple glob: *.min.js, *.pyc
      - Directory glob: node_modules/**, vendor/**
      - Path glob: test_*.py, *_test.go
    """
    # Normalize separators
    rel_path = rel_path.replace("\\", "/")

    for pattern in patterns:
        pattern = pattern.replace("\\", "/")

        # Directory pattern: node_modules/** matches node_modules/anything
        if pattern.endswith("/**"):
            dir_prefix = pattern[:-3]
            if rel_path.startswith(dir_prefix + "/") or rel_path == dir_prefix:
                return True
            # Also match if any directory component matches
            parts = rel_path.split("/")
            if dir_prefix in parts[:-1]:
                return True
            continue

        # File pattern: match against the filename or full path
        if fnmatch.fnmatch(rel_path, pattern):
            return True
        # Also try matching just the filename
        if fnmatch.fnmatch(os.path.basename(rel_path), pattern):
            return True

    return False
