"""Language detection + dispatch for the SAST taint tracer.

The deterministic tracer (`_trace_function_flow` in code_tools) parses Python
with the `ast` module, so it only works on Python. For any other language this
registry supplies an actionable hint — the likely sinks to grep for — so the
LLM agent can trace taint manually via read_source_file + search_code_pattern
instead of receiving a silent empty result.

When the tree-sitter backend lands (roadmap: multi-language SAST), it registers
its languages in DETERMINISTIC_LANGUAGES and the tool dispatches to it here.
"""

from __future__ import annotations

import os

# Extension → language name.
LANGUAGE_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
    ".ts": "typescript", ".tsx": "typescript",
    ".java": "java",
    ".go": "go",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".rs": "rust",
    ".kt": "kotlin",
    ".scala": "scala",
}

# Languages that currently have a deterministic taint backend.
# Tree-sitter backends get added here as they land.
DETERMINISTIC_LANGUAGES: set[str] = {"python", "javascript", "typescript"}

# Focused source→sink hints per language for LLM-driven tracing. Not exhaustive —
# the highest-signal dangerous patterns an agent should grep for and then verify.
SINK_HINTS: dict[str, list[str]] = {
    "javascript": [
        "SQLi: db.query / connection.query / sequelize.query / knex.raw built with `+` or template literals",
        "Command: child_process.exec / execSync / spawn with user input",
        "Code eval: eval(...), new Function(...), vm.runInContext, setTimeout('string')",
        "XSS: res.send/res.write of user data, element.innerHTML, dangerouslySetInnerHTML",
        "Path/LFI: fs.readFile / fs.createReadStream / res.sendFile / path.join with user input",
        "SSRF: axios / fetch / http.get / request with a user-controlled URL",
    ],
    "java": [
        "SQLi: Statement.executeQuery/createStatement with string concat (use PreparedStatement)",
        "Command: Runtime.getRuntime().exec(...), new ProcessBuilder(...)",
        "Code eval: ScriptEngine.eval(...)",
        "Deserialization: ObjectInputStream.readObject()",
        "Path/LFI: new File(userInput), Files.readAllBytes(...)",
        "SSRF: new URL(userInput).openConnection(), HttpClient with user URL",
    ],
    "go": [
        "SQLi: db.Query/db.Exec built with fmt.Sprintf (use parameter placeholders)",
        "Command: exec.Command / exec.CommandContext with user input",
        "Path/LFI: os.ReadFile / ioutil.ReadFile / http.ServeFile with user path",
        "SSRF: http.Get / http.NewRequest with a user-controlled URL",
        "Template XSS: text/template rendering user data (use html/template)",
    ],
    "ruby": [
        "SQLi: .where(\"...#{user}\"), execute(...), find_by_sql with interpolation",
        "Command: backticks, system(...), exec(...), %x[...], Open3 with user input",
        "Code eval: eval / instance_eval / send with user-controlled names",
        "Path/LFI: File.read(...), send_file(...) with user path",
        "SSRF: Net::HTTP / open(...) with a user-controlled URL",
    ],
    "php": [
        "SQLi: mysqli_query / ->query / PDO::query built with concatenation",
        "Command: system/exec/shell_exec/passthru/popen and backticks",
        "Code eval: eval, assert, create_function, preg_replace with /e",
        "Path/LFI: include/require/file_get_contents/fopen with user input",
        "XSS: echo/print of user data without htmlspecialchars",
        "SSRF: curl_exec / file_get_contents($url) with a user-controlled URL",
    ],
}
# TypeScript shares JavaScript's sinks.
SINK_HINTS["typescript"] = SINK_HINTS["javascript"]


def detect_language(path: str) -> str:
    """Return the language name for a file path, or 'unknown'."""
    ext = os.path.splitext(path)[1].lower()
    return LANGUAGE_BY_EXT.get(ext, "unknown")


def has_deterministic_tracer(language: str) -> bool:
    """True if a deterministic (non-LLM) taint backend exists for this language."""
    return language in DETERMINISTIC_LANGUAGES


def sink_hint_message(language: str, path: str) -> str:
    """Actionable guidance for tracing taint in a language with no deterministic backend."""
    hints = SINK_HINTS.get(language)
    header = (
        f"No deterministic taint traces for '{language}' — deterministic tracing covers "
        f"Python, JavaScript, and TypeScript today (Java/Go/PHP via tree-sitter are on the "
        f"roadmap). Trace taint yourself in {path}: read the request handler with "
        f"read_source_file, follow each request parameter with search_code_pattern, and "
        f"check whether it reaches a sink unescaped/unparameterized."
    )
    if not hints:
        return header + " Look for SQL, command, file, template, and outbound-HTTP sinks."
    bullets = "\n".join(f"  - {h}" for h in hints)
    return f"{header}\nLikely {language} sinks to grep for:\n{bullets}"
