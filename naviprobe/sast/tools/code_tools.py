"""Typed SAST tools — 6 tools matching the architecture spec.

Agents call these — never raw file operations. Each tool has a clear
schema, validates inputs, and operates within the workspace boundary.

Tools:
  1. read_source_file       — read a file from the workspace
  2. search_code_pattern    — regex search across files
  3. list_project_files     — list files by extension
  4. trace_data_flow        — AST-based taint tracing (source → sink)
  5. parse_dependency_manifest — structured dependency parsing
  6. record_finding         — record a security finding
"""

from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path
from typing import Any

from naviprobe.sast.workspace import ScanWorkspace
from naviprobe.shared.tool_types import ToolDef, ToolResult

# ─── AST-based data flow tracing ─────────────────────────────────────────────

DANGEROUS_SINKS = {
    # SQL injection
    "execute": "sql_query",
    "executemany": "sql_query",
    "executescript": "sql_query",
    "raw": "sql_query",
    # OS command injection
    "system": "os_command",
    "popen": "os_command",
    "run": "os_command",
    "call": "os_command",
    "check_output": "os_command",
    "check_call": "os_command",
    "exec": "os_command",
    "eval": "code_eval",
    # File operations
    "open": "file_read",
    "read_text": "file_read",
    "read_bytes": "file_read",
    "write_text": "file_write",
    # HTML/template rendering
    "render_template_string": "html_output",
    "Markup": "html_output",
    "format_html": "html_output",
    # HTTP requests (SSRF)
    "get": "http_request",
    "post": "http_request",
    "put": "http_request",
    "delete": "http_request",
    "request": "http_request",
}

DANGEROUS_PATTERNS = {
    "f-string in execute/query": "sql_query",
    "format() in execute/query": "sql_query",
    "% formatting in execute/query": "sql_query",
    "shell=True": "os_command",
    "HTMLResponse with f-string": "html_output",
}


def _trace_function_flow(source: str, file_path: str) -> list[dict[str, Any]]:
    """Trace data flow through a Python file using AST analysis.

    Finds HTTP handler parameters and traces them through:
    - Direct use in dangerous calls (string interpolation into SQL, etc.)
    - Variable assignments that carry tainted data
    - Function calls that pass tainted data as arguments
    """
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    traces: list[dict[str, Any]] = []

    for node in ast.walk(tree):
        # Find async/sync function definitions (potential HTTP handlers)
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue

        func_name = node.name
        # Collect parameter names (these are potential tainted inputs)
        param_names = set()
        for arg in node.args.args:
            param_names.add(arg.arg)
        # Skip self/cls
        param_names.discard("self")
        param_names.discard("cls")

        if not param_names:
            continue

        # Walk the function body looking for tainted data reaching sinks
        tainted_vars: dict[str, str] = {}  # var_name → source_param
        for param in param_names:
            tainted_vars[param] = param

        for child in ast.walk(node):
            # Track assignments that propagate taint
            if isinstance(child, ast.Assign):
                for target in child.targets:
                    if isinstance(target, ast.Name):
                        # Check if the value references any tainted variable
                        value_src = ast.dump(child.value)
                        for tvar, origin in list(tainted_vars.items()):
                            if tvar in value_src:
                                tainted_vars[target.id] = origin
                                break

            # Check for f-strings or format() using tainted data
            if isinstance(child, ast.JoinedStr):  # f-string
                fstring_vars = set()
                for val in child.values:
                    if isinstance(val, ast.FormattedValue):
                        if isinstance(val.value, ast.Name) and val.value.id in tainted_vars:
                            fstring_vars.add(tainted_vars[val.value.id])
                        elif isinstance(val.value, ast.Attribute):
                            name_parts = []
                            n = val.value
                            while isinstance(n, ast.Attribute):
                                name_parts.append(n.attr)
                                n = n.value
                            if isinstance(n, ast.Name) and n.id in tainted_vars:
                                fstring_vars.add(tainted_vars[n.id])

                if fstring_vars:
                    # Check if this f-string is used in a dangerous context
                    # Walk up to find the call site
                    for parent in ast.walk(node):
                        if isinstance(parent, ast.Call):
                            call_name = _get_call_name(parent)
                            sink_type = DANGEROUS_SINKS.get(call_name, "")
                            if sink_type:
                                traces.append({
                                    "file": file_path,
                                    "function": func_name,
                                    "line": child.lineno,
                                    "sink_type": sink_type,
                                    "sink_call": call_name,
                                    "sink_line": parent.lineno,
                                    "tainted_params": list(fstring_vars),
                                    "flow": f"{', '.join(fstring_vars)} → f-string → {call_name}()",
                                    "evidence": "f-string interpolation into dangerous sink",
                                })

            # Check for direct calls with tainted arguments
            if isinstance(child, ast.Call):
                call_name = _get_call_name(child)
                sink_type = DANGEROUS_SINKS.get(call_name, "")
                if not sink_type:
                    continue

                # Check if any argument is tainted
                for arg in child.args:
                    if isinstance(arg, ast.Name) and arg.id in tainted_vars:
                        traces.append({
                            "file": file_path,
                            "function": func_name,
                            "line": child.lineno,
                            "sink_type": sink_type,
                            "sink_call": call_name,
                            "sink_line": child.lineno,
                            "tainted_params": [tainted_vars[arg.id]],
                            "flow": f"{tainted_vars[arg.id]} → {call_name}()",
                            "evidence": "tainted parameter passed directly to dangerous sink",
                        })

                # Check keyword arguments
                for kw in child.keywords:
                    if isinstance(kw.value, ast.Name) and kw.value.id in tainted_vars:
                        traces.append({
                            "file": file_path,
                            "function": func_name,
                            "line": child.lineno,
                            "sink_type": sink_type,
                            "sink_call": call_name,
                            "sink_line": child.lineno,
                            "tainted_params": [tainted_vars[kw.value.id]],
                            "flow": f"{tainted_vars[kw.value.id]} → {call_name}({kw.arg}=...)",
                            "evidence": "tainted parameter in keyword argument to dangerous sink",
                        })

                # Check for shell=True in subprocess calls
                if call_name in ("run", "call", "check_output", "Popen"):
                    for kw in child.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            # Check if the command arg is tainted
                            if child.args:
                                cmd_arg = child.args[0]
                                if isinstance(cmd_arg, ast.JoinedStr):
                                    # f-string command with shell=True
                                    for val in cmd_arg.values:
                                        if isinstance(val, ast.FormattedValue):
                                            if isinstance(val.value, ast.Name) and val.value.id in tainted_vars:
                                                traces.append({
                                                    "file": file_path,
                                                    "function": func_name,
                                                    "line": child.lineno,
                                                    "sink_type": "os_command",
                                                    "sink_call": call_name,
                                                    "sink_line": child.lineno,
                                                    "tainted_params": [tainted_vars[val.value.id]],
                                                    "flow": f"{tainted_vars[val.value.id]} → f-string → {call_name}(shell=True)",
                                                    "evidence": "tainted parameter in shell command via f-string",
                                                })

    return traces


def _get_call_name(node: ast.Call) -> str:
    """Extract the function name from a Call node."""
    if isinstance(node.func, ast.Name):
        return node.func.id
    if isinstance(node.func, ast.Attribute):
        return node.func.attr
    return ""


def _parse_requirements_txt(content: str) -> list[dict[str, str]]:
    """Parse a requirements.txt file into structured dependencies."""
    deps = []
    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("-"):
            continue
        # Handle various specifiers: pkg==1.0, pkg>=1.0, pkg~=1.0, pkg
        match = re.match(r"^([a-zA-Z0-9_.-]+)\s*([<>=!~]+)?\s*([a-zA-Z0-9_.*-]*)", line)
        if match:
            deps.append({
                "package": match.group(1),
                "version_spec": (match.group(2) or "") + (match.group(3) or ""),
                "version": match.group(3) or "",
                "source": "requirements.txt",
            })
    return deps


def _parse_package_json(content: str) -> list[dict[str, str]]:
    """Parse a package.json file into structured dependencies."""
    deps = []
    try:
        data = json.loads(content)
    except json.JSONDecodeError:
        return []

    for section in ("dependencies", "devDependencies"):
        for pkg, version in data.get(section, {}).items():
            deps.append({
                "package": pkg,
                "version_spec": version,
                "version": re.sub(r"[^0-9.]", "", version),
                "source": f"package.json ({section})",
            })
    return deps


def _parse_pyproject_toml(content: str) -> list[dict[str, str]]:
    """Parse dependencies from pyproject.toml (simple regex, no toml lib needed)."""
    deps = []
    in_deps = False
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("dependencies") and "=" in stripped:
            in_deps = True
            continue
        if in_deps:
            if stripped == "]":
                in_deps = False
                continue
            match = re.match(r'"([a-zA-Z0-9_.-]+)([<>=!~\[\]a-zA-Z0-9_., ]*)"', stripped)
            if match:
                deps.append({
                    "package": match.group(1),
                    "version_spec": match.group(2).strip(),
                    "version": re.search(r"[\d]+\.[\d]+", match.group(2) or "").group() if re.search(r"[\d]+\.[\d]+", match.group(2) or "") else "",
                    "source": "pyproject.toml",
                })
    return deps


# ─── Tool implementations ────────────────────────────────────────────────────


def _build_file_outline(content: str, path: str) -> str:
    """Build a structural outline of a file — functions, classes, routes.

    Lets an agent see a large file's structure without reading all of it,
    then read specific ranges. Language-agnostic via regex.
    """
    outline_lines = []
    patterns = [
        (r"^\s*(?:async\s+)?def\s+(\w+)", "def"),          # Python functions
        (r"^\s*class\s+(\w+)", "class"),                    # Python/JS classes
        (r"^\s*(?:export\s+)?(?:async\s+)?function\s+(\w+)", "function"),  # JS
        (r"^\s*(?:public|private|protected).*\s+(\w+)\s*\(", "method"),    # Java/C#
        (r'@\w+\.(?:route|get|post|put|delete)\s*\(\s*["\']([^"\']+)', "route"),  # Flask/FastAPI
        (r'(?:app|router)\.(?:get|post|put|delete)\s*\(\s*["\']([^"\']+)', "route"),  # Express
        (r"^\s*func\s+(\w+)", "func"),                      # Go
    ]
    compiled = [(re.compile(pat), label) for pat, label in patterns]

    for i, line in enumerate(content.splitlines(), 1):
        for regex, label in compiled:
            m = regex.search(line)
            if m:
                outline_lines.append(f"  L{i}: {label} {m.group(1)}")
                break
        if len(outline_lines) >= 100:
            outline_lines.append("  ... (outline truncated)")
            break

    if not outline_lines:
        return "  (no functions/classes/routes detected)"
    return "\n".join(outline_lines)


class SASTTools:
    """All typed code analysis tools, bound to a workspace."""

    def __init__(self, workspace: ScanWorkspace, repo_map=None) -> None:
        self.workspace = workspace
        self.findings_buffer: list[dict[str, Any]] = []
        # Optional pre-built repo map for large-codebase triage
        self.repo_map = repo_map
        # Content cache so repeated whole-repo searches read each file at most
        # once (keeps large-repo scanning fast without a ripgrep dependency).
        self._content_cache: dict[str, str] = {}

    @staticmethod
    def definitions() -> list[ToolDef]:
        """Tool definitions for the LLM system prompt."""
        return [
            ToolDef(
                name="read_source_file",
                description=(
                    "Read the contents of a source file from the scan workspace. "
                    "For large files, use the 'start_line' and 'end_line' params to "
                    "read a specific range instead of the whole file."
                ),
                parameters={
                    "path": "Relative path to the file within the repo",
                    "start_line": "First line to read (optional, 1-indexed)",
                    "end_line": "Last line to read (optional)",
                },
            ),
            ToolDef(
                name="search_code_pattern",
                description=(
                    "Search a regex pattern across the WHOLE repository (fast, cached). "
                    "Returns matching lines with file paths and line numbers. On large "
                    "codebases, pass `directory` to scope to a module and `max_results` "
                    "to page through matches."
                ),
                parameters={
                    "pattern": "Regex pattern to search for (case-insensitive)",
                    "file_extensions": "Optional comma-separated extensions, e.g. '.py,.ts'",
                    "directory": "Optional subdirectory to scope the search (recommended on big repos)",
                    "max_results": "Max matches to return (default 100, up to 500)",
                },
            ),
            ToolDef(
                name="list_project_files",
                description=(
                    "List source files in the project. For large codebases, returns "
                    "the highest-priority security-relevant files first (routes, handlers, "
                    "auth, data layer) rather than every file. Use 'all=true' to get the "
                    "full list, or 'directory' to list a specific directory."
                ),
                parameters={
                    "extensions": "Comma-separated extensions, e.g. '.py,.js,.ts' (optional)",
                    "directory": "List files under a specific directory (optional)",
                    "all": "Set 'true' to return the full file list instead of the ranked top files (optional)",
                },
            ),
            ToolDef(
                name="trace_data_flow",
                description=(
                    "Trace tainted data flow from function parameters to dangerous sinks "
                    "using AST analysis. Finds where user input reaches SQL queries, OS commands, "
                    "file operations, or HTML output. Returns structured taint chains."
                ),
                parameters={
                    "path": "Relative path to the Python source file to analyze",
                },
            ),
            ToolDef(
                name="parse_dependency_manifest",
                description=(
                    "Parse a dependency manifest (requirements.txt, package.json, pyproject.toml) "
                    "into structured data: package name, version, and source file."
                ),
                parameters={
                    "path": "Relative path to the manifest file",
                },
            ),
            ToolDef(
                name="record_finding",
                description=(
                    "Record a security finding. Call this when you've identified a vulnerability. "
                    "Include your reasoning, the evidence, and remediation advice."
                ),
                parameters={
                    "title": "Short title of the vulnerability",
                    "description": "Detailed description of what you found",
                    "severity": "critical, high, medium, low, or info",
                    "confidence": "0.0 to 1.0 — how confident are you?",
                    "cwe_id": "CWE identifier, e.g. CWE-89",
                    "cwe_name": "CWE name, e.g. SQL Injection",
                    "file_path": "File where the vulnerability exists",
                    "line_number": "Line number (integer)",
                    "code_snippet": "The vulnerable code",
                    "sink_type": "Type of dangerous sink: sql_query, os_command, file_read, etc.",
                    "tainted_params": "Comma-separated HTTP parameters that flow into the sink",
                    "endpoint": "HTTP endpoint, e.g. POST /api/login",
                    "suggested_payloads": "Comma-separated test payloads for DAST",
                    "remediation": "How to fix this vulnerability",
                    "reasoning": "Your full reasoning chain — why this is vulnerable",
                },
            ),
        ]

    async def execute(self, tool_name: str, params: dict[str, str]) -> ToolResult:
        """Execute a tool call. Returns a standardized result."""
        try:
            if tool_name == "read_source_file":
                return await self._read_source_file(params)
            elif tool_name == "search_code_pattern":
                return await self._search_code_pattern(params)
            elif tool_name == "list_project_files":
                return await self._list_project_files(params)
            elif tool_name == "trace_data_flow":
                return await self._trace_data_flow(params)
            elif tool_name == "parse_dependency_manifest":
                return await self._parse_dependency_manifest(params)
            elif tool_name == "record_finding":
                return await self._record_finding(params)
            else:
                return ToolResult(tool=tool_name, success=False, error=f"Unknown tool: {tool_name}")
        except Exception as e:
            return ToolResult(tool=tool_name, success=False, error=str(e))

    async def _read_source_file(self, params: dict[str, str]) -> ToolResult:
        path = str(params.get("path", ""))
        if not path:
            return ToolResult(tool="read_source_file", success=False, error="path is required")
        content = self.workspace.safe_read(path)

        # Support line-range reads for large files
        start_line = params.get("start_line")
        end_line = params.get("end_line")
        if start_line or end_line:
            lines = content.splitlines()
            try:
                s = max(0, int(start_line) - 1) if start_line else 0
                e = int(end_line) if end_line else len(lines)
                selected = lines[s:e]
                numbered = "\n".join(f"{s + i + 1}: {line}" for i, line in enumerate(selected))
                return ToolResult(
                    tool="read_source_file",
                    success=True,
                    data=f"[{path} lines {s + 1}-{min(e, len(lines))} of {len(lines)}]\n{numbered}",
                )
            except (ValueError, TypeError):
                pass  # fall through to full read

        if len(content) > 50_000:
            # Instead of blind truncation, give an outline + first chunk
            outline = _build_file_outline(content, path)
            head = content[:40_000]
            return ToolResult(
                tool="read_source_file",
                success=True,
                data=(
                    f"[{path} is large ({len(content):,} chars). Showing outline + first chunk. "
                    f"Use start_line/end_line to read specific ranges.]\n\n"
                    f"── OUTLINE ──\n{outline}\n\n── FIRST CHUNK ──\n{head}\n\n... [truncated] ..."
                ),
            )
        return ToolResult(tool="read_source_file", success=True, data=content)

    async def _search_code_pattern(self, params: dict[str, str]) -> ToolResult:
        pattern = str(params.get("pattern", ""))
        if not pattern:
            return ToolResult(tool="search_code_pattern", success=False, error="pattern is required")

        ext_str = str(params.get("file_extensions", ""))
        extensions = [e.strip() for e in ext_str.split(",") if e.strip()] or None
        directory = str(params.get("directory", "")).strip().rstrip("/")
        try:
            max_results = int(params.get("max_results", 100))
        except (ValueError, TypeError):
            max_results = 100
        max_results = max(1, min(max_results, 500))

        try:
            compiled = re.compile(pattern, re.IGNORECASE)
        except re.error as e:
            return ToolResult(tool="search_code_pattern", success=False, error=f"invalid regex: {e}")

        files = self.workspace.list_files(extensions)
        if directory:
            files = [f for f in files if f == directory or f.startswith(directory + "/")]

        # ripgrep scans the whole tree natively and fast, so when it's available
        # we use it BY DEFAULT and give it the full file set — no file cap, so a
        # 500k-LOC / >12k-file repo gets complete search coverage. Set
        # NAVIPROBE_DISABLE_RIPGREP=1 to force the deterministic Python scanner.
        import shutil
        use_rg = bool(shutil.which("rg")) and not os.environ.get("NAVIPROBE_DISABLE_RIPGREP")

        matches = None
        files_truncated = False
        files_searched = len(files)

        if use_rg:
            matches = self._ripgrep_search(pattern, files, max_results)  # full set, no cap

        if matches is None:
            # Python fallback: bound memory/time by capping the file set. ripgrep
            # (auto-detected above) is preferred for large repos precisely to
            # avoid this cap; scope by `directory` to search other modules fully.
            FILE_SCAN_CAP = 12000
            scanned_files = files[:FILE_SCAN_CAP]
            files_truncated = len(files) > FILE_SCAN_CAP
            files_searched = len(scanned_files)
            matches = []
            for fpath in scanned_files:
                content = self._content_cache.get(fpath)
                if content is None:
                    try:
                        content = self.workspace.safe_read(fpath)
                    except (PermissionError, FileNotFoundError, OSError, UnicodeDecodeError):
                        content = ""
                    self._content_cache[fpath] = content
                if not content:
                    continue
                for i, line in enumerate(content.splitlines(), 1):
                    if compiled.search(line):
                        matches.append({"file": fpath, "line": i, "content": line.strip()[:300]})
                        if len(matches) >= max_results:
                            break
                if len(matches) >= max_results:
                    break

        note = ""
        if len(matches) >= max_results:
            note = (f"Result cap ({max_results}) reached — refine the pattern or pass a "
                    f"`directory` to search a specific module.")
        elif files_truncated:
            note = (f"Repo exceeds {FILE_SCAN_CAP} files and ripgrep isn't installed; searched "
                    f"the first {FILE_SCAN_CAP}. Install ripgrep (rg) for full coverage, or pass "
                    f"a `directory` to search other modules.")

        return ToolResult(
            tool="search_code_pattern",
            success=True,
            data={
                "pattern": pattern,
                "match_count": len(matches),
                "files_searched": files_searched,
                "matches": matches,
                "note": note,
            },
        )

    def _ripgrep_search(self, pattern: str, files: list[str], max_results: int):
        """Fast path: use ripgrep if installed. Returns matches, or None to fall
        back to the Python scanner (rg missing, error, or nothing usable)."""
        import shutil
        import subprocess
        rg = shutil.which("rg")
        root = getattr(self.workspace, "workspace_path", None)
        if not rg or root is None:
            return None
        allowed = set(files)
        try:
            proc = subprocess.run(
                [rg, "--no-heading", "--line-number", "--ignore-case", "--color", "never",
                 "-e", pattern, str(root)],
                capture_output=True, text=True, timeout=30,
            )
        except (subprocess.SubprocessError, OSError):
            return None
        if proc.returncode not in (0, 1):   # 1 = no matches (fine); other = error
            return None
        matches: list[dict[str, Any]] = []
        root_str = str(root).rstrip("/") + "/"
        for raw in proc.stdout.splitlines():
            parts = raw.split(":", 2)
            if len(parts) < 3:
                continue
            path, lineno, content = parts
            rel = path[len(root_str):] if path.startswith(root_str) else path
            rel = rel.replace("\\", "/")
            if allowed and rel not in allowed:
                continue
            try:
                ln = int(lineno)
            except ValueError:
                continue
            matches.append({"file": rel, "line": ln, "content": content.strip()[:300]})
            if len(matches) >= max_results:
                break
        return matches

    async def _list_project_files(self, params: dict[str, str]) -> ToolResult:
        ext_str = str(params.get("extensions", ""))
        extensions = [e.strip() for e in ext_str.split(",") if e.strip()] or None
        directory = str(params.get("directory", ""))
        return_all = str(params.get("all", "")).lower() in ("true", "1", "yes")

        all_files = self.workspace.list_files(extensions)

        # Directory filter
        if directory:
            directory = directory.rstrip("/")
            filtered = [f for f in all_files if f.startswith(directory + "/") or f == directory]
            return ToolResult(
                tool="list_project_files",
                success=True,
                data={"directory": directory, "file_count": len(filtered), "files": filtered[:200]},
            )

        # For large codebases, return the ranked repo map instead of a raw dump
        if self.repo_map and not return_all and len(all_files) > 100:
            top = self.repo_map.top_files(limit=60)
            return ToolResult(
                tool="list_project_files",
                success=True,
                data={
                    "note": (
                        f"Large codebase: {len(all_files):,} files total. Showing the "
                        f"{len(top)} highest-priority security-relevant files (ranked). "
                        f"Use 'all=true' for the full list, or 'directory' to browse."
                    ),
                    "total_files": len(all_files),
                    "ranked_files": [
                        {"path": f.path, "score": f.relevance_score, "lines": f.line_count,
                         "signals": f.signals[:3]}
                        for f in top
                    ],
                    "top_directories": [
                        {"path": d.path, "files": d.file_count}
                        for d in self.repo_map.dir_summaries[:15]
                    ],
                },
            )

        # Small repo or explicit 'all' — return the full list (capped)
        return ToolResult(
            tool="list_project_files",
            success=True,
            data={"file_count": len(all_files), "files": all_files[:500]},
        )

    async def _trace_data_flow(self, params: dict[str, str]) -> ToolResult:
        path = str(params.get("path", ""))
        if not path:
            return ToolResult(tool="trace_data_flow", success=False, error="path is required")

        content = self.workspace.safe_read(path)

        from naviprobe.sast.tracers.registry import (
            detect_language,
            sink_hint_message,
        )
        language = detect_language(path)

        traces = None
        if language == "python":
            traces = _trace_function_flow(content, path)
        elif language in ("javascript", "typescript"):
            from naviprobe.sast.tracers.treesitter import trace_js_ts
            traces = trace_js_ts(content, path, language)

        # Languages without a deterministic backend get an actionable hint
        # (likely sinks to grep for) instead of a silent empty result.
        if traces is None:
            return ToolResult(
                tool="trace_data_flow",
                success=True,
                data={
                    "file": path,
                    "language": language,
                    "trace_count": 0,
                    "traces": [],
                    "deterministic": False,
                    "summary": sink_hint_message(language, path),
                },
            )

        return ToolResult(
            tool="trace_data_flow",
            success=True,
            data={
                "file": path,
                "language": language,
                "trace_count": len(traces),
                "traces": traces,
                "deterministic": True,
                "summary": (
                    f"Found {len(traces)} tainted data flows in {path}"
                    if traces
                    else f"No tainted data flows detected in {path}"
                ),
            },
        )

    async def _parse_dependency_manifest(self, params: dict[str, str]) -> ToolResult:
        path = str(params.get("path", ""))
        if not path:
            return ToolResult(tool="parse_dependency_manifest", success=False, error="path is required")

        content = self.workspace.safe_read(path)
        filename = Path(path).name.lower()

        if filename == "requirements.txt":
            deps = _parse_requirements_txt(content)
        elif filename == "package.json":
            deps = _parse_package_json(content)
        elif filename == "pyproject.toml":
            deps = _parse_pyproject_toml(content)
        elif filename == "pipfile":
            deps = _parse_requirements_txt(content)  # similar enough
        else:
            return ToolResult(
                tool="parse_dependency_manifest",
                success=False,
                error=f"Unsupported manifest format: {filename}",
            )

        return ToolResult(
            tool="parse_dependency_manifest",
            success=True,
            data={
                "file": path,
                "format": filename,
                "dependency_count": len(deps),
                "dependencies": deps,
            },
        )

    async def _record_finding(self, params: dict[str, str]) -> ToolResult:
        # Safe type coercion — LLM may send int/float/list instead of string
        try:
            confidence = float(params.get("confidence", 0.8))
        except (ValueError, TypeError):
            confidence = 0.8
        try:
            line_number = int(params.get("line_number", 0))
        except (ValueError, TypeError):
            line_number = 0

        finding = {
            "title": str(params.get("title", "")),
            "description": str(params.get("description", "")),
            "severity": str(params.get("severity", "medium")),
            "confidence": confidence,
            "cwe_id": str(params.get("cwe_id", "")),
            "cwe_name": str(params.get("cwe_name", "")),
            "file_path": str(params.get("file_path", "")),
            "line_number": line_number,
            "code_snippet": str(params.get("code_snippet", "")),
            "sink_type": str(params.get("sink_type", "")),
            "tainted_params": str(params.get("tainted_params", "")),
            "endpoint": str(params.get("endpoint", "")),
            "suggested_payloads": str(params.get("suggested_payloads", "")),
            "remediation": str(params.get("remediation", "")),
            "reasoning": str(params.get("reasoning", "")),
        }
        self.findings_buffer.append(finding)
        return ToolResult(
            tool="record_finding",
            success=True,
            data=f"Finding recorded: {finding['title']} ({finding['severity']})",
        )
