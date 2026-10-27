"""Repo Map — pre-scan triage for large codebases.

Built ONCE before any agent runs, shared across all SAST agents. Solves the
"30,000 files, where do I start" problem by ranking files by security relevance
so agents attack the high-value targets first and never blindly walk the tree.

For a 5M LOC repo, the full file list is useless to an agent — it's 500KB of
paths. The repo map instead provides:
  - A ranked list of security-relevant files (routes, handlers, auth, db)
  - Directory-level summaries (so the agent knows what exists without listing all)
  - File metadata (size, language, why it's relevant) without reading contents

This is deterministic and cheap — pure filename/path heuristics plus a light
content peek for the top candidates. No LLM cost.
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass, field
from pathlib import Path

logger = logging.getLogger(__name__)


# ─── Security-relevance heuristics ───────────────────────────────────────────
# Path/filename signals that a file is worth an agent's attention.

# High-value: request handlers, routes, where user input enters
ROUTE_SIGNALS = [
    "route", "router", "handler", "controller", "view", "endpoint",
    "api", "rest", "graphql", "resolver", "middleware", "app.py",
    "server", "urls.py", "views.py", "main.py", "index.js", "index.ts",
]

# Auth & access control
AUTH_SIGNALS = [
    "auth", "login", "session", "token", "jwt", "oauth", "permission",
    "access", "acl", "rbac", "guard", "credential", "password",
]

# Data layer — where sinks live
DATA_SIGNALS = [
    "model", "query", "repository", "dao", "database", "db", "sql",
    "orm", "schema", "migration", "store",
]

# Config & secrets
CONFIG_SIGNALS = [
    "config", "settings", "env", "secret", "credential", ".env",
    "constants", "vault",
]

# Deprioritize: tests, docs, generated, vendored
NOISE_SIGNALS = [
    "test", "spec", "mock", "fixture", "__tests__", "doc", "example",
    "sample", "vendor", "node_modules", "migration", "generated",
    ".min.", ".bundle.", ".map",
]

# Source file extensions we care about, by language
SOURCE_EXTENSIONS = {
    ".py": "python", ".js": "javascript", ".ts": "typescript",
    ".jsx": "javascript", ".tsx": "typescript", ".java": "java",
    ".go": "go", ".rb": "ruby", ".php": "php", ".cs": "csharp",
    ".rs": "rust", ".kt": "kotlin", ".scala": "scala", ".c": "c",
    ".cpp": "cpp", ".h": "c", ".hpp": "cpp",
}

# Directories never worth scanning
SKIP_DIRS = {
    ".git", "__pycache__", "node_modules", ".venv", "venv", "env",
    ".tox", "dist", "build", ".mypy_cache", ".pytest_cache", ".eggs",
    "vendor", "third_party", "bower_components", ".next", ".nuxt",
    "target", "bin", "obj", "Pods", "Carthage",
}


@dataclass
class FileEntry:
    """Metadata about a single file — no contents."""
    path: str
    language: str
    size_bytes: int
    line_count: int
    relevance_score: int           # 0-100, higher = more security-relevant
    signals: list[str] = field(default_factory=list)   # why it's relevant

    @property
    def category(self) -> str:
        """Human-readable relevance category."""
        if self.relevance_score >= 70:
            return "high"
        if self.relevance_score >= 40:
            return "medium"
        return "low"


@dataclass
class DirSummary:
    """Directory-level summary so agents know what exists without listing all."""
    path: str
    file_count: int
    languages: dict[str, int]      # language → file count
    top_files: list[str]           # highest-relevance files in this dir
    total_lines: int


@dataclass
class RepoMap:
    """The complete repo map — the shared triage index for all agents."""
    root: str
    total_files: int
    scanned_files: int             # source files only
    total_lines: int
    languages: dict[str, int]      # language → file count
    high_value_files: list[FileEntry]
    dir_summaries: list[DirSummary]
    skipped_dirs: int
    truncated: bool = False        # True if repo exceeded scan limits

    def top_files(self, limit: int = 50) -> list[FileEntry]:
        """The N most security-relevant files, ranked."""
        return self.high_value_files[:limit]

    def summary_text(self) -> str:
        """A compact text summary for injecting into agent prompts.

        This replaces "here are 30,000 file paths" with a digestible
        map an agent can actually reason about.
        """
        lines = [
            f"REPO MAP: {self.scanned_files:,} source files, {self.total_lines:,} lines.",
            f"Languages: {', '.join(f'{lang} ({n})' for lang, n in sorted(self.languages.items(), key=lambda x: -x[1])[:5])}",
            "",
            "HIGH-VALUE FILES (start here — ranked by security relevance):",
        ]
        for f in self.high_value_files[:30]:
            signals = ", ".join(f.signals[:3])
            lines.append(f"  [{f.relevance_score}] {f.path} ({f.line_count} lines) — {signals}")

        if self.truncated:
            lines.append("")
            lines.append("NOTE: Repo is large — showing top files only. Use search_code_pattern to find specific sinks.")

        return "\n".join(lines)


# ─── Repo map builder ────────────────────────────────────────────────────────

# Hard limits to prevent the mapper itself from choking on huge repos
MAX_FILES_TO_SCAN = 50_000        # stop walking after this many source files
MAX_FILE_SIZE_BYTES = 2_000_000   # skip files larger than 2MB (generated/minified)
CONTENT_PEEK_LIMIT = 200          # only peek content for the top N candidates


def build_repo_map(root: str) -> RepoMap:
    """Build the repo map for a codebase. Deterministic, no LLM.

    Walks the tree once, scores each source file by security relevance
    using path heuristics, and returns a ranked triage index.
    """
    root_path = Path(root)
    if not root_path.is_dir():
        raise ValueError(f"Not a directory: {root}")

    all_files: list[FileEntry] = []
    languages: dict[str, int] = {}
    dir_data: dict[str, dict] = {}
    total_lines = 0
    total_file_count = 0
    skipped_dirs = 0
    truncated = False

    for dirpath, dirnames, filenames in os.walk(root_path, followlinks=False):
        # Prune skip dirs in place
        before = len(dirnames)
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        skipped_dirs += before - len(dirnames)

        for filename in filenames:
            total_file_count += 1
            ext = os.path.splitext(filename)[1].lower()
            language = SOURCE_EXTENSIONS.get(ext)
            if not language:
                continue  # not a source file we care about

            if len(all_files) >= MAX_FILES_TO_SCAN:
                truncated = True
                break

            abs_path = os.path.join(dirpath, filename)
            try:
                size = os.path.getsize(abs_path)
            except OSError:
                continue

            if size > MAX_FILE_SIZE_BYTES:
                continue  # skip generated/minified/vendored blobs

            rel_path = os.path.relpath(abs_path, root_path).replace("\\", "/")

            # Score relevance from path heuristics (cheap — no content read)
            score, signals = _score_file(rel_path)

            # Estimate line count (cheap — count newlines only for scored files)
            line_count = _quick_line_count(abs_path, size)
            total_lines += line_count

            entry = FileEntry(
                path=rel_path,
                language=language,
                size_bytes=size,
                line_count=line_count,
                relevance_score=score,
                signals=signals,
            )
            all_files.append(entry)
            languages[language] = languages.get(language, 0) + 1

            # Accumulate directory summary
            dir_key = os.path.dirname(rel_path) or "."
            if dir_key not in dir_data:
                dir_data[dir_key] = {"files": [], "languages": {}, "lines": 0}
            dir_data[dir_key]["files"].append(entry)
            dir_data[dir_key]["languages"][language] = dir_data[dir_key]["languages"].get(language, 0) + 1
            dir_data[dir_key]["lines"] += line_count

        if truncated:
            break

    # Rank by relevance
    all_files.sort(key=lambda f: f.relevance_score, reverse=True)
    high_value = [f for f in all_files if f.relevance_score >= 40]

    # Build directory summaries
    dir_summaries = []
    for dpath, data in dir_data.items():
        files_in_dir = sorted(data["files"], key=lambda f: f.relevance_score, reverse=True)
        dir_summaries.append(DirSummary(
            path=dpath,
            file_count=len(data["files"]),
            languages=data["languages"],
            top_files=[f.path for f in files_in_dir[:5]],
            total_lines=data["lines"],
        ))
    dir_summaries.sort(key=lambda d: d.file_count, reverse=True)

    logger.info(
        f"Repo map: {len(all_files):,} source files, {total_lines:,} lines, "
        f"{len(high_value)} high-value targets"
        + (" (truncated)" if truncated else "")
    )

    return RepoMap(
        root=str(root_path),
        total_files=total_file_count,
        scanned_files=len(all_files),
        total_lines=total_lines,
        languages=languages,
        high_value_files=high_value,
        dir_summaries=dir_summaries,
        skipped_dirs=skipped_dirs,
        truncated=truncated,
    )


def _score_file(rel_path: str) -> tuple[int, list[str]]:
    """Score a file's security relevance from its path. Returns (score, signals)."""
    path_lower = rel_path.lower()
    score = 20  # baseline for any source file
    signals: list[str] = []

    # Noise penalty — tests, docs, generated
    for noise in NOISE_SIGNALS:
        if noise in path_lower:
            score -= 25
            signals.append(f"noise:{noise}")
            break

    # Route/handler signals — highest value (user input entry points)
    for sig in ROUTE_SIGNALS:
        if sig in path_lower:
            score += 40
            signals.append("route/handler")
            break

    # Auth signals
    for sig in AUTH_SIGNALS:
        if sig in path_lower:
            score += 30
            signals.append("auth/access")
            break

    # Data layer signals
    for sig in DATA_SIGNALS:
        if sig in path_lower:
            score += 25
            signals.append("data/query")
            break

    # Config/secrets signals
    for sig in CONFIG_SIGNALS:
        if sig in path_lower:
            score += 20
            signals.append("config/secrets")
            break

    # Shallow files (near repo root) tend to be more important
    depth = rel_path.count("/")
    if depth <= 1:
        score += 10
        signals.append("top-level")

    return max(0, min(100, score)), signals


def _quick_line_count(abs_path: str, size: int) -> int:
    """Estimate line count cheaply. For large files, estimate from size."""
    # For small files, count exactly. For large, estimate (avg 40 bytes/line).
    if size > 500_000:
        return size // 40
    try:
        with open(abs_path, "rb") as f:
            return f.read().count(b"\n") + 1
    except OSError:
        return 0
