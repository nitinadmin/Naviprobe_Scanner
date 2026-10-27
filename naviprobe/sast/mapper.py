"""Project mapper — interactive directory selection before scanning.

Analyzes the repository structure and lets the user pick which
directories to scan. This runs BEFORE any LLM calls, saving tokens
by excluding libraries, tests, assets, and generated code.

Usage:
    mapper = ProjectMapper(repo_path)
    tree = mapper.analyze()          # fast, no LLM
    selected = mapper.interactive()  # shows tree, user picks
    files = mapper.get_files(selected)  # only files in selected dirs
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path


class DirCategory(str, Enum):
    """How a directory is classified for scan prioritization."""
    SOURCE = "source"           # first-party application code
    ROUTES = "routes"           # HTTP handlers — highest priority
    CONFIG = "config"           # configuration files
    TEST = "test"               # test files
    LIBRARY = "library"         # third-party dependencies (node_modules, vendor)
    GENERATED = "generated"     # build output, compiled, minified
    ASSETS = "assets"           # images, fonts, static files
    DOCS = "docs"               # documentation
    UNKNOWN = "unknown"         # unclassified


# Patterns for auto-classification
_CATEGORY_PATTERNS: dict[DirCategory, list[str]] = {
    DirCategory.ROUTES: [
        "routes", "route", "handlers", "handler", "controllers", "controller",
        "views", "endpoints", "api",
    ],
    DirCategory.CONFIG: [
        "config", "configs", "configuration", "settings", "env",
    ],
    DirCategory.TEST: [
        "test", "tests", "spec", "specs", "__tests__", "__test__",
        "e2e", "cypress", "jest", "mocha", "pytest", "unittest",
        "fixtures", "mocks", "snapshots",
    ],
    DirCategory.LIBRARY: [
        "node_modules", "vendor", "third_party", "third-party",
        "bower_components", ".yarn", "packages",
        "venv", ".venv", "env", "site-packages",
    ],
    DirCategory.GENERATED: [
        "dist", "build", "out", "output", "target", "bin",
        ".next", ".nuxt", ".cache", "coverage",
        "__pycache__", ".mypy_cache", ".pytest_cache",
        ".tox", ".eggs", "*.egg-info",
    ],
    DirCategory.ASSETS: [
        "assets", "static", "public", "images", "img", "icons",
        "fonts", "media", "uploads", "resources",
        "css", "styles", "scss", "less",
        "frontend", "client", "web",
    ],
    DirCategory.DOCS: [
        "docs", "doc", "documentation", "wiki", "guides",
    ],
}

# File extensions for source code (vs binary/asset)
_SOURCE_EXTENSIONS = {
    ".py", ".ts", ".tsx", ".js", ".jsx", ".java", ".kt", ".go",
    ".rb", ".php", ".cs", ".rs", ".swift", ".scala", ".clj",
    ".vue", ".svelte", ".html", ".sql", ".graphql", ".proto",
    ".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".env",
    ".xml", ".properties", ".sh", ".bash", ".zsh", ".ps1",
    ".tf", ".hcl", ".dockerfile",
}


@dataclass
class DirInfo:
    """Information about a single directory in the project."""
    path: str                              # relative path from repo root
    category: DirCategory = DirCategory.UNKNOWN
    file_count: int = 0                    # total files (recursive)
    source_count: int = 0                  # source code files only
    total_lines: int = 0                   # estimated total lines
    depth: int = 0                         # nesting depth
    recommended: bool = True               # should this be scanned?
    children: list[str] = field(default_factory=list)


@dataclass
class ProjectMap:
    """Complete project structure analysis."""
    repo_path: str
    directories: dict[str, DirInfo] = field(default_factory=dict)
    total_files: int = 0
    total_source_files: int = 0
    total_lines: int = 0
    framework: str = ""                    # detected framework


class ProjectMapper:
    """Analyzes repository structure for interactive scan targeting."""

    # Directories to never even enter
    HARD_SKIP = {
        ".git", "node_modules", ".venv", "venv", "__pycache__",
        ".mypy_cache", ".pytest_cache", ".tox", ".eggs",
        "dist", "build", ".next", ".nuxt", "coverage",
        "bower_components", ".yarn", "site-packages",
    }

    def __init__(self, repo_path: str) -> None:
        self.repo_path = Path(repo_path).resolve()

    def analyze(self) -> ProjectMap:
        """Scan the directory tree and classify each directory."""
        project = ProjectMap(repo_path=str(self.repo_path))

        for root, dirs, files in os.walk(self.repo_path):
            # Skip hard-skip directories
            dirs[:] = [d for d in dirs if d not in self.HARD_SKIP]

            rel = os.path.relpath(root, self.repo_path)
            if rel == ".":
                rel = "."

            depth = 0 if rel == "." else rel.count(os.sep) + 1

            # Only map top 2 levels of directories
            if depth > 2:
                continue

            # Count files
            source_count = 0
            total_lines = 0
            for f in files:
                ext = os.path.splitext(f)[1].lower()
                if ext in _SOURCE_EXTENSIONS:
                    source_count += 1
                    # Estimate lines (avoid reading every file)
                    try:
                        size = os.path.getsize(os.path.join(root, f))
                        total_lines += size // 40  # rough estimate: 40 bytes/line
                    except OSError:
                        pass

            # Count recursive files for this directory
            recursive_count = 0
            recursive_source = 0
            for sub_root, sub_dirs, sub_files in os.walk(root):
                sub_dirs[:] = [d for d in sub_dirs if d not in self.HARD_SKIP]
                recursive_count += len(sub_files)
                for f in sub_files:
                    if os.path.splitext(f)[1].lower() in _SOURCE_EXTENSIONS:
                        recursive_source += 1

            # Classify (with parent inheritance for nested dirs)
            parent_path = str(Path(rel).parent)
            parent_info = project.directories.get(parent_path)
            parent_category = parent_info.category if parent_info else None

            # If parent is test/library/generated/assets, children inherit
            if parent_category in (DirCategory.TEST, DirCategory.LIBRARY, DirCategory.GENERATED, DirCategory.ASSETS):
                category = parent_category
            else:
                category = self._classify_dir(rel, files)
            recommended = category in (
                DirCategory.SOURCE, DirCategory.ROUTES, DirCategory.CONFIG, DirCategory.UNKNOWN,
            )

            # Collect child directory names
            children = sorted(dirs)

            info = DirInfo(
                path=rel,
                category=category,
                file_count=recursive_count,
                source_count=recursive_source,
                total_lines=total_lines,
                depth=depth,
                recommended=recommended,
                children=children,
            )

            project.directories[rel] = info
            project.total_files += len(files)

        # Detect framework
        project.framework = self._detect_framework()

        # Calculate totals
        root_info = project.directories.get(".")
        if root_info:
            project.total_files = root_info.file_count
            project.total_source_files = root_info.source_count

        return project

    def _classify_dir(self, rel_path: str, files: list[str]) -> DirCategory:
        """Classify a directory based on its name and contents."""
        dir_name = os.path.basename(rel_path).lower() if rel_path != "." else ""

        for category, patterns in _CATEGORY_PATTERNS.items():
            if dir_name in patterns:
                return category

        # Check for route-like files
        file_names = {f.lower() for f in files}
        if any(kw in " ".join(file_names) for kw in ["route", "handler", "controller", "endpoint"]):
            return DirCategory.ROUTES

        # Check if it has mostly source files
        source_files = sum(1 for f in files if os.path.splitext(f)[1].lower() in _SOURCE_EXTENSIONS)
        if source_files > 0:
            return DirCategory.SOURCE

        return DirCategory.UNKNOWN

    def _detect_framework(self) -> str:
        """Detect the project framework from manifest files."""
        root = self.repo_path

        # Node.js
        pkg_json = root / "package.json"
        if pkg_json.exists():
            try:
                import json
                data = json.loads(pkg_json.read_text())
                deps = {**data.get("dependencies", {}), **data.get("devDependencies", {})}
                if "express" in deps:
                    return "Express.js"
                if "next" in deps:
                    return "Next.js"
                if "fastify" in deps:
                    return "Fastify"
                if "koa" in deps:
                    return "Koa"
                if "react" in deps:
                    return "React"
                if "vue" in deps:
                    return "Vue.js"
                if "angular" in deps or "@angular/core" in deps:
                    return "Angular"
                return "Node.js"
            except Exception:
                return "Node.js"

        # Python
        if (root / "requirements.txt").exists() or (root / "pyproject.toml").exists():
            for f in ["requirements.txt", "pyproject.toml", "setup.py"]:
                p = root / f
                if p.exists():
                    try:
                        content = p.read_text().lower()
                        if "django" in content:
                            return "Django"
                        if "flask" in content:
                            return "Flask"
                        if "fastapi" in content:
                            return "FastAPI"
                    except Exception:
                        pass
            return "Python"

        # Ruby
        if (root / "Gemfile").exists():
            return "Ruby on Rails" if (root / "config" / "routes.rb").exists() else "Ruby"

        # Go
        if (root / "go.mod").exists():
            return "Go"

        # Java
        if (root / "pom.xml").exists():
            return "Java (Maven)"
        if (root / "build.gradle").exists():
            return "Java (Gradle)"

        return "Unknown"

    def get_files(
        self,
        selected_dirs: list[str],
        extensions: list[str] | None = None,
    ) -> list[str]:
        """Get files only from selected directories."""
        files: list[str] = []

        for dir_path in selected_dirs:
            if dir_path == ".":
                full_path = self.repo_path
            else:
                full_path = self.repo_path / dir_path

            if not full_path.is_dir():
                continue

            for root, dirs, filenames in os.walk(full_path):
                dirs[:] = [d for d in dirs if d not in self.HARD_SKIP]
                for f in filenames:
                    rel = os.path.relpath(os.path.join(root, f), self.repo_path)
                    rel = rel.replace("\\", "/")
                    if extensions is None or any(rel.endswith(ext) for ext in extensions):
                        files.append(rel)

        files.sort()
        return files
