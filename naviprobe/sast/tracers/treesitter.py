"""Tree-sitter taint tracer for JavaScript / TypeScript.

Produces the same trace dicts as the Python AST tracer, so the rest of the
pipeline (agent, converter, intel export) treats them identically. This is an
intraprocedural, heuristic tracer: it finds request-derived sources, propagates
taint through simple assignments/destructuring, and flags dangerous sinks that
receive tainted data. The LLM agent verifies and the SAST validator prunes false
positives — the tracer's job is to focus attention, not be a perfect engine.
"""

from __future__ import annotations

from typing import Any

# Express/Node request sources: req.body, req.query, req.params, etc.
_SOURCE_OBJECTS = ("req", "request", "ctx")
_SOURCE_MEMBERS = ("body", "query", "params", "headers", "cookies", "url",
                   "originalUrl", "hostname", "ip", "files", "file")
_SOURCE_PREFIXES = tuple(f"{o}.{m}" for o in _SOURCE_OBJECTS for m in _SOURCE_MEMBERS)

_MAX_TRACES = 200

_parser_cache: dict[str, Any] = {}


class TreeSitterUnavailable(RuntimeError):
    """Raised when no tree-sitter backend is installed.

    The backend is an optional extra (`pip install -e ".[treesitter]"`); when it
    is missing, SAST degrades to LLM-driven tracing with per-language sink hints
    rather than falsely reporting a file as deterministically clean.
    """


def _load_get_parser():
    """Return a get_parser(lang) callable from whichever backend is installed.

    Tries `tree-sitter-language-pack` first (prebuilt wheels on Python 3.12+),
    then the older `tree-sitter-languages`. Raises TreeSitterUnavailable if
    neither is importable.
    """
    try:
        from tree_sitter_language_pack import get_parser  # type: ignore
        return get_parser
    except ImportError:
        pass
    try:
        from tree_sitter_languages import get_parser  # type: ignore
        return get_parser
    except ImportError as e:
        raise TreeSitterUnavailable(
            "No tree-sitter backend installed. Install the optional extra: "
            'pip install -e ".[treesitter]"'
        ) from e


def _get_parser(lang: str):
    if lang not in _parser_cache:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            get_parser = _load_get_parser()
            _parser_cache[lang] = get_parser(lang)
    return _parser_cache[lang]


def _walk(node):
    """Pre-order traversal of a tree-sitter node."""
    stack = [node]
    while stack:
        n = stack.pop()
        yield n
        # push children in reverse so traversal is left-to-right
        stack.extend(reversed(n.children))


def _text(node) -> str:
    try:
        return node.text.decode("utf-8", "ignore")
    except Exception:
        return ""


def _is_source_member(text: str) -> bool:
    return any(text.startswith(p) for p in _SOURCE_PREFIXES)


def _refs_source_or_tainted(node, tainted: set[str]) -> bool:
    """True if the subtree references a request source or a tainted variable."""
    for d in _walk(node):
        if d.type == "identifier" and _text(d) in tainted:
            return True
        if d.type in ("member_expression", "subscript_expression") and _is_source_member(_text(d)):
            return True
    return False


def _collect_pattern_names(node) -> list[str]:
    """Identifiers bound by a destructuring pattern (const {a,b} = ...)."""
    names = []
    for d in _walk(node):
        if d.type in ("identifier", "shorthand_property_identifier_pattern"):
            names.append(_text(d))
    return names


def _collect_tainted(root) -> set[str]:
    """Variable names that carry request-derived data (few passes for chains)."""
    tainted: set[str] = set()
    for _ in range(4):
        changed = False
        for n in _walk(root):
            name_node = value_node = None
            if n.type == "variable_declarator":
                name_node = n.child_by_field_name("name")
                value_node = n.child_by_field_name("value")
            elif n.type == "assignment_expression":
                name_node = n.child_by_field_name("left")
                value_node = n.child_by_field_name("right")
            if not name_node or not value_node:
                continue
            if not _refs_source_or_tainted(value_node, tainted):
                continue
            targets = ([_text(name_node)] if name_node.type == "identifier"
                       else _collect_pattern_names(name_node))
            for t in targets:
                if t and t not in tainted:
                    tainted.add(t)
                    changed = True
        if not changed:
            break
    return tainted


def _sink_type_for(callee: str) -> str:
    """Map a call target's text to a sink type, or '' if not a sink."""
    last = callee.split(".")[-1].split("(")[0]
    if last in ("query", "raw", "execute", "prepare") or callee.endswith(".query"):
        return "sql_query"
    if last in ("exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync"):
        return "os_command"
    if callee in ("eval", "Function") or last in ("runInContext", "compileFunction"):
        return "code_eval"
    if last in ("readFile", "readFileSync", "createReadStream", "sendFile",
                "readdir", "readdirSync", "readlink", "openSync"):
        return "file_read"
    if last in ("send", "render"):          # res.send / res.render of user data → XSS candidate
        return "html_output"
    if callee == "fetch" or callee.startswith("axios") or callee in (
        "http.get", "https.get", "http.request", "https.request"
    ):
        return "http_request"   # SSRF — canonical sink type across Python tracer + intel engine
    return ""


def _enclosing_function(node) -> str:
    p = node.parent
    while p is not None:
        if p.type in ("function_declaration", "method_definition",
                      "function", "generator_function_declaration"):
            name = p.child_by_field_name("name")
            if name:
                return _text(name)
            return "<function>"
        if p.type in ("arrow_function", "function_expression"):
            return "<handler>"
        p = p.parent
    return "<module>"


def trace_js_ts(source: str, file_path: str, language: str = "javascript") -> list[dict[str, Any]] | None:
    """Trace request-derived taint to dangerous sinks in a JS/TS file.

    Returns a list of traces on success (possibly empty = genuinely no taint
    found), or ``None`` when the tree-sitter backend is unavailable or the file
    couldn't be parsed. ``None`` signals the caller to fall back to sink hints
    rather than report the file as deterministically clean.
    """
    lang = "tsx" if file_path.endswith(".tsx") else ("typescript" if language == "typescript" else "javascript")
    try:
        parser = _get_parser(lang)
        tree = parser.parse(source.encode("utf-8", "ignore"))
    except TreeSitterUnavailable:
        return None
    except Exception:
        # Parse failure / grammar load error — we can't assert the file is clean.
        return None

    root = tree.root_node
    tainted = _collect_tainted(root)
    traces: list[dict[str, Any]] = []

    for n in _walk(root):
        if len(traces) >= _MAX_TRACES:
            break

        # ── Call-expression sinks ──
        if n.type == "call_expression":
            fn = n.child_by_field_name("function")
            args = n.child_by_field_name("arguments")
            if not fn or not args:
                continue
            sink_type = _sink_type_for(_text(fn))
            if not sink_type:
                continue
            if not _refs_source_or_tainted(args, tainted):
                continue
            callee = _text(fn)
            traces.append({
                "file": file_path,
                "function": _enclosing_function(n),
                "line": n.start_point[0] + 1,
                "sink_type": sink_type,
                "sink_call": callee,
                "sink_line": n.start_point[0] + 1,
                "tainted_params": _tainted_in(args, tainted),
                "flow": f"request input → {callee}()",
                "evidence": "request-derived data reaches a dangerous sink (tree-sitter)",
            })

        # ── Assignment sinks: element.innerHTML = tainted ──
        elif n.type == "assignment_expression":
            left = n.child_by_field_name("left")
            right = n.child_by_field_name("right")
            if not left or not right:
                continue
            ltext = _text(left)
            if (ltext.endswith(".innerHTML") or ltext.endswith(".outerHTML")) and \
                    _refs_source_or_tainted(right, tainted):
                traces.append({
                    "file": file_path,
                    "function": _enclosing_function(n),
                    "line": n.start_point[0] + 1,
                    "sink_type": "html_output",
                    "sink_call": ltext,
                    "sink_line": n.start_point[0] + 1,
                    "tainted_params": _tainted_in(right, tainted),
                    "flow": f"request input → {ltext}",
                    "evidence": "request-derived data assigned to innerHTML/outerHTML (XSS)",
                })

    return traces


def _tainted_in(node, tainted: set[str]) -> list[str]:
    found = []
    for d in _walk(node):
        if d.type == "identifier" and _text(d) in tainted and _text(d) not in found:
            found.append(_text(d))
        if d.type in ("member_expression", "subscript_expression") and _is_source_member(_text(d)):
            t = _text(d)
            if t not in found:
                found.append(t)
    return found[:5] or ["request input"]
