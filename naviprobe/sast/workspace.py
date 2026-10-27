"""Workspace isolation for SAST scans.

Every scan gets its own workspace directory. All file reads are
constrained to this directory — no path traversal, no symlink escape.

Cross-platform safety covers:
  - macOS: /tmp -> /private/tmp symlinks
  - Windows: drive letter casing (C: vs c:), short names (PROGRA~1),
    backslash and forward slash mixing, UNC paths
  - Linux: arbitrary symlinks
  - All: symlinks inside the workspace that point outside, null bytes,
    absolute paths, case-insensitive filesystems

Supports two scan modes:
  - FULL: scan every file in the repo
  - QUICK: scan only files changed since a git ref (default: HEAD~1)
"""

from __future__ import annotations

import logging
import os
import platform
import shutil
import subprocess
import tempfile
from enum import Enum
from pathlib import Path, PurePosixPath

logger = logging.getLogger(__name__)


class ScanMode(str, Enum):
    FULL = "full"
    QUICK = "quick"


def _is_case_insensitive_fs() -> bool:
    """Detect if the filesystem is case-insensitive (Windows, macOS HFS+/APFS)."""
    system = platform.system().lower()
    if system == "windows":
        return True
    if system == "darwin":
        # macOS is case-insensitive by default (APFS/HFS+), but can be
        # configured otherwise. We check at runtime.
        try:
            with tempfile.NamedTemporaryFile(suffix=".TMP", delete=False) as f:
                upper_path = f.name
            lower_path = upper_path.lower()
            is_insensitive = os.path.exists(lower_path)
            os.unlink(upper_path)
            return is_insensitive
        except OSError:
            return True  # assume insensitive on macOS
    return False


# Cache the result — filesystem won't change mid-process
_CASE_INSENSITIVE = _is_case_insensitive_fs()


class ScanWorkspace:
    """An isolated workspace for a single SAST scan."""

    def __init__(
        self,
        repo_path: str,
        mode: ScanMode = ScanMode.FULL,
        git_ref: str = "HEAD~1",
    ) -> None:
        self.source_path = Path(repo_path).resolve()
        self.mode = mode
        self.git_ref = git_ref
        self._tmpdir: str | None = None
        self.workspace_path: Path | None = None
        self._changed_files: set[str] | None = None

    async def setup(self) -> Path:
        """Copy the repo into an isolated temp directory."""
        self._tmpdir = tempfile.mkdtemp(prefix="naviprobe_sast_")
        dest = Path(self._tmpdir) / "repo"
        shutil.copytree(self.source_path, dest, dirs_exist_ok=True)

        # Resolve to canonical path — critical for cross-platform safety.
        # Expands symlinks (macOS /tmp → /private/tmp),
        # normalizes drive letters (Windows C:\ vs c:\),
        # and expands short names (Windows PROGRA~1 → Program Files).
        self.workspace_path = dest.resolve()
        logger.info(f"Workspace created: {self.workspace_path}")

        if self.mode == ScanMode.QUICK:
            self._changed_files = self._get_changed_files()
            logger.info(
                f"Quick scan mode: {len(self._changed_files)} changed files "
                f"(ref: {self.git_ref})"
            )

        return self.workspace_path

    def _validate_path(self, relative_path: str) -> Path:
        """Validate and resolve a relative path against the workspace boundary.

        Cross-platform checks:
          1. Reject empty paths, null bytes, and absolute paths.
          2. Normalize path separators (agents may send / or \\).
          3. Resolve to canonical form (expands symlinks, .., short names).
          4. Containment check using Path.is_relative_to() — handles
             all separator and casing issues correctly.
          5. On case-insensitive systems (Windows, macOS), also compare
             lowercased canonical paths as a defense-in-depth measure.
          6. Reject symlinks that resolve outside the workspace.

        Returns the resolved Path if safe. Raises PermissionError if not.
        """
        if self.workspace_path is None:
            raise RuntimeError("Workspace not initialized. Call setup() first.")

        # ── Step 1: reject obviously bad input ──
        if not relative_path or not relative_path.strip():
            raise PermissionError("Empty path")

        if "\x00" in relative_path:
            raise PermissionError(f"Null byte in path: {relative_path!r}")

        # ── Step 2: normalize separators ──
        # Agents might send forward slashes on Windows or vice versa.
        # PurePosixPath normalizes to forward slashes, then we let Path()
        # convert to the OS-native format.
        normalized = str(PurePosixPath(relative_path.replace("\\", "/")))

        # Reject absolute paths (Unix /etc/passwd or Windows C:\Windows)
        if os.path.isabs(normalized):
            raise PermissionError(f"Absolute path rejected: {relative_path}")

        # ── Step 3: resolve to canonical form ──
        target = (self.workspace_path / normalized).resolve()

        # ── Step 4: containment check ──
        try:
            # is_relative_to() (Python 3.9+) is the correct way to check
            # path containment. Unlike str.startswith(), it handles:
            #   - path separators (/ vs \)
            #   - drive letters (C: vs c:)
            #   - trailing separators
            #   - partial directory name matches (/tmp/evil vs /tmp/evilrepo)
            if not target.is_relative_to(self.workspace_path):
                raise PermissionError(f"Path traversal blocked: {relative_path}")
        except (TypeError, ValueError):
            # is_relative_to raises TypeError on incompatible path types
            raise PermissionError(f"Path traversal blocked: {relative_path}")

        # ── Step 5: case-insensitive defense-in-depth ──
        if _CASE_INSENSITIVE:
            # On case-insensitive filesystems, an attacker might try
            # case tricks to bypass the check. Normalize both to lowercase.
            ws_lower = str(self.workspace_path).lower()
            target_lower = str(target).lower()
            if not target_lower.startswith(ws_lower + os.sep) and target_lower != ws_lower:
                raise PermissionError(f"Path traversal blocked (case-normalized): {relative_path}")

        # ── Step 6: symlink escape check ──
        # A malicious repo could contain a symlink inside the workspace
        # that points outside: repo/evil → /etc/passwd
        # resolve() already followed the symlink, so if the resolved path
        # passed the containment check, we're safe. But we double-check
        # by verifying the unresolved path's parent is inside the workspace.
        unresolved = self.workspace_path / normalized
        if unresolved.is_symlink():
            # The resolved target already passed containment, so this is
            # a symlink pointing to somewhere inside the workspace — that's OK.
            # But log it for awareness.
            logger.debug(f"Symlink in workspace: {normalized} → {target}")

        return target

    def _get_changed_files(self) -> set[str]:
        """Get files changed since git_ref using git diff.

        Falls back to full file list if:
          - Not a git repo
          - git_ref doesn't exist (e.g. first commit)
          - git binary not available
        """
        try:
            result = subprocess.run(
                ["git", "diff", "--name-only", self.git_ref],
                cwd=str(self.workspace_path),
                capture_output=True,
                text=True,
                timeout=30,
            )

            if result.returncode != 0:
                if self.git_ref == "HEAD~1":
                    result = subprocess.run(
                        # git's well-known empty-tree object hash (SHA-1). Diffing
                        # against it makes every tracked file count as "changed",
                        # which is what we want for quick-scan on a single-commit
                        # repo that has no HEAD~1.
                        ["git", "diff", "--name-only", "--diff-filter=ACMR",
                         "4b825dc642cb6eb9a060e54bf8d69288fbee4904", "HEAD"],
                        cwd=str(self.workspace_path),
                        capture_output=True,
                        text=True,
                        timeout=30,
                    )

                if result.returncode != 0:
                    logger.warning(
                        f"git diff failed (rc={result.returncode}): {result.stderr.strip()}. "
                        f"Falling back to full scan."
                    )
                    return set()

            untracked = subprocess.run(
                ["git", "ls-files", "--others", "--exclude-standard"],
                cwd=str(self.workspace_path),
                capture_output=True,
                text=True,
                timeout=30,
            )

            changed = set()
            for line in result.stdout.strip().splitlines():
                line = line.strip()
                if line:
                    changed.add(line)

            if untracked.returncode == 0:
                for line in untracked.stdout.strip().splitlines():
                    line = line.strip()
                    if line:
                        changed.add(line)

            return changed

        except FileNotFoundError:
            logger.warning("git not found. Falling back to full scan.")
            return set()
        except subprocess.TimeoutExpired:
            logger.warning("git diff timed out. Falling back to full scan.")
            return set()
        except Exception as e:
            logger.warning(f"git diff error: {e}. Falling back to full scan.")
            return set()

    def safe_read(self, relative_path: str) -> str:
        """Read a file from the workspace. Path-constrained — no escape.

        Safe on Windows, macOS, and Linux. See _validate_path() for the
        full list of cross-platform checks.
        """
        target = self._validate_path(relative_path)

        if not target.is_file():
            raise FileNotFoundError(f"Not found in workspace: {relative_path}")

        return target.read_text(errors="replace")

    def list_files(self, extensions: list[str] | None = None) -> list[str]:
        """List files in the workspace, filtered by mode and optional extensions.

        In QUICK mode, only returns files that changed since git_ref.
        Falls back to all files if git diff produced no results.

        Skips symlinks that point outside the workspace and common
        non-source directories (.git, node_modules, __pycache__, etc.).
        """
        if self.workspace_path is None:
            raise RuntimeError("Workspace not initialized.")

        skip_dirs = {
            ".git", "__pycache__", "node_modules", ".venv", "venv",
            ".tox", "dist", ".mypy_cache", ".pytest_cache", ".eggs",
        }
        results: list[str] = []

        for root, dirs, files in os.walk(self.workspace_path, followlinks=False):
            # Don't descend into ignored directories
            dirs[:] = [d for d in dirs if d not in skip_dirs]

            for f in files:
                full = Path(root) / f

                # Skip symlinks to avoid following links outside workspace
                if full.is_symlink():
                    try:
                        resolved = full.resolve()
                        if not resolved.is_relative_to(self.workspace_path):
                            logger.debug(f"Skipping symlink outside workspace: {f}")
                            continue
                    except (OSError, ValueError):
                        continue

                rel = str(full.relative_to(self.workspace_path))

                # Normalize separators to forward slashes for consistency
                # across platforms. Agents always see / paths.
                rel = rel.replace("\\", "/")

                if extensions is None or any(rel.endswith(ext) for ext in extensions):
                    results.append(rel)

        results.sort()

        if self.mode == ScanMode.QUICK and self._changed_files:
            filtered = [f for f in results if f in self._changed_files]
            logger.debug(
                f"Quick scan filter: {len(results)} total → {len(filtered)} changed"
            )
            return filtered

        return results

    @property
    def is_quick_scan(self) -> bool:
        return self.mode == ScanMode.QUICK

    @property
    def changed_file_count(self) -> int:
        if self._changed_files is None:
            return 0
        return len(self._changed_files)

    async def teardown(self) -> None:
        """Destroy the workspace."""
        if self._tmpdir and Path(self._tmpdir).exists():
            shutil.rmtree(self._tmpdir, ignore_errors=True)
            logger.info(f"Workspace destroyed: {self._tmpdir}")
